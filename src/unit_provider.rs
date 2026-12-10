//! Proxmox [`UnitProvider`] — exposes cluster guests on the five-verb surface.
//!
//! Every VM (`qemu`) and container (`lxc`) across every registered + enabled
//! Proxmox endpoint is a unit. One `UnitId::manager` per endpoint
//! (`proxmox@<endpoint>`) so a multi-endpoint fleet fans out cleanly; the kind
//! (`vm` / `lxc`) is a first-class declared kind — no kind is owned by orca.
//!
//! Verb map (both kinds):
//! - [`Verb::List`]   → guests across all enabled endpoints (`/cluster/resources`)
//! - [`Verb::Detail`] → one guest's cluster-resource row (state, node, cpu, mem)
//! - [`Verb::Update`] → lifecycle action `start` / `stop` / `shutdown` / `reboot`
//! - [`Verb::Create`] → action `provision` (typed [`ProvisionPayload`] → PVE create)
//! - [`Verb::Delete`] → destroy the guest
//! - [`Verb::Upsert`] → action `set`: ensure-present (provision if absent, else no-op)
//!
//! Endpoint credentials live in the plugin's endpoint registry
//! (`proxmox.{list,create,…}`); this provider reads them through the same
//! `endpoint_db` the tool surface owns, so registering a host once lights up
//! both the tool surface and the unit surface.

use plugin_toolkit::anyhow::{Context, Result, anyhow, bail};
use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::contract::unit::{
    ACTION_BACKUP, ACTION_RESTORE, ActionDecl, ActionOutcome, CreateArgs, DeleteArgs, DetailArgs,
    ItemOutcome, ItemsOutcome, KindDeclaration, ListArgs, UnitDescriptor, UnitId, UnitProvider,
    UpdateArgs, UpsertArgs, Verb, VerbArgs, VerbDecl, VerbOutcome,
};
use plugin_toolkit::contract::{
    BackupRef, GuardViolation, RestorePayload, UnitFacts, UnitGuard, partition_violations,
};
use plugin_toolkit::schemars::{JsonSchema, schema_for};
use plugin_toolkit::serde::{Deserialize, Serialize};
use plugin_toolkit::serde_json::{self, json};

use std::net::IpAddr;

use crate::GuestKind;
use crate::execute::Change;
use crate::pve_config::{self as pve, PveStr};
use crate::responses::{ResourceType, cluster_resources};
use plugin_toolkit::api;

const KIND_VM: &str = "vm";
const KIND_LXC: &str = "lxc";
/// Unit action that backs an LXC up, then runs its updater.
const ACTION_GUEST_UPDATE: &str = "update";

/// Upper bound orca waits for a vzdump / restore task before giving up. A minimal
/// state backup is small, but a large qemu restore can run long; generous so a
/// legitimately-slow task is not aborted, bounded so a wedged one cannot hang the
/// guarded mutation forever.
const BACKUP_TASK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30 * 60);
const RESTORE_TASK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// Stateless — every call re-reads the endpoint registry so newly-registered
/// hosts show up without a reload.
pub struct ProxmoxUnitProvider;

impl ProxmoxUnitProvider {
    pub fn new() -> Self {
        ProxmoxUnitProvider
    }
}

impl Default for ProxmoxUnitProvider {
    fn default() -> Self {
        Self::new()
    }
}

/// One guest row, endpoint-scoped. The typed `payload` for list/detail items.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct GuestSummary {
    /// Registered endpoint name this guest was enumerated from.
    pub endpoint: String,
    /// Cluster name this endpoint belongs to, when clustered. Drives the
    /// canonical id so the same guest seen from every member node collapses to
    /// one unit. `None` for a standalone host (falls back to the endpoint name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<String>,
    /// Proxmox node the guest currently runs on.
    pub node: String,
    /// `vm` (qemu) or `lxc`.
    pub kind: String,
    pub vmid: u64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<f64>,
    /// Configured CPU cores (`maxcpu`), used to check the kind's [`UnitGuard`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maxcpu: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem: Option<u64>,
    /// Configured memory in bytes (`maxmem`); the guard floor is compared in MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maxmem: Option<i64>,
    /// This guest's config-standard [`UnitGuard`] violations (empty = compliant),
    /// surfaced on every list/detail so the unit surface shows which guests
    /// breach their kind's provisioning floors.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guard_violations: Vec<String>,
    /// Console and update-gate facts, probed by `detail` for a running LXC on
    /// this plugin's node. With them present the guard also requires both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standard: Option<crate::guest_standard::StandardFacts>,
}

/// Typed payload for `Create { action: "provision" }`. Shared by both kinds;
/// `ostemplate` is required for `lxc`, `iso`/`disk_gb` shape a `vm`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct ProvisionPayload {
    /// Registered endpoint to create the guest on.
    pub endpoint: String,
    /// Target Proxmox node.
    pub node: String,
    /// `vm` (qemu) or `lxc`.
    pub kind: String,
    /// Explicit VMID; omitted → allocated via `/cluster/nextid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmid: Option<u64>,
    /// Guest name (`hostname` for lxc, `name` for vm).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// CPU cores.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cores: Option<u64>,
    /// Memory in MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<i64>,
    /// Storage pool for the root volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<String>,
    // ── lxc ──
    /// LXC template volume id (e.g. `local:vztmpl/debian-12-standard_*.tar.zst`). Required for lxc.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ostemplate: Option<String>,
    /// Root password / initial credential for the lxc.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Root volume size in GiB, allocated on `storage` (`rootfs = <storage>:<gb>`). Requires `storage`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_gb: Option<u64>,
    /// Swap in MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap: Option<u64>,
    /// Run the container unprivileged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unprivileged: Option<bool>,
    /// Container features (`nesting`/`keyctl` are what Docker needs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub features: Option<LxcFeatures>,
    /// Network interfaces, rendered in order as `net0`, `net1`, ...
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub net: Vec<LxcNet>,
    /// Space-separated DNS server IPs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nameserver: Option<String>,
    /// DNS search domains.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub searchdomain: Option<String>,
    /// Start the container when the node boots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onboot: Option<bool>,
    /// Boot ordering relative to other guests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup: Option<StartupOrder>,
    /// Container timezone (e.g. `America/Denver`, or `host`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    /// Mount points, rendered in order as `mp0`, `mp1`, ...
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<LxcMount>,
    /// Hookscript volume id (e.g. `local:snippets/hook.sh`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hookscript: Option<String>,
    /// Authorized SSH public keys for root, newline-separated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_public_keys: Option<String>,
    // ── vm ──
    /// Install ISO volume id for a vm (mapped to `cdrom`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iso: Option<String>,
    /// RAM held back for the host by the over-allocation guard; default 4096.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_reserve_mib: Option<u64>,
    /// Role tag (media, backup, infra, ci, ai, network, storage, home); derived from `name` when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// What the service is, for the orca-managed description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// Orca stack, tagged `stack-<stack>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack: Option<String>,
    /// Extra tags added to the default scheme.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// LXC `features` flags; unset flags are omitted.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct LxcFeatures {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nesting: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyctl: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fuse: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mknod: Option<bool>,
    /// Allowed mount fs types, `;`-separated (e.g. `nfs;cifs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount: Option<String>,
}

/// One LXC network interface (`netN`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct LxcNet {
    /// Interface name inside the container; omitted → `eth<N>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub bridge: String,
    /// IPv4 CIDR, `dhcp`, or `manual`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gw: Option<String>,
    /// IPv6 CIDR, `auto`, `dhcp`, or `manual`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip6: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gw6: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hwaddr: Option<String>,
    /// VLAN tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u64>,
}

/// One LXC mount point (`mpN`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct LxcMount {
    /// Host path (bind mount), existing volume id, or `<storage>:<gb>` to allocate.
    pub volume: String,
    /// Path inside the container.
    pub mp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ro: Option<bool>,
    /// Include in vzdump backups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<bool>,
}

/// PVE `startup` order spec (`order=<n>,up=<s>,down=<s>`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct StartupOrder {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order: Option<u64>,
    /// Seconds to wait after starting before the next guest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up: Option<u64>,
    /// Seconds to wait for shutdown before the next guest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down: Option<u64>,
}

fn flag(b: bool) -> u8 {
    u8::from(b)
}

/// `field` failed its `pve_config` validator.
fn invalid(field: impl std::fmt::Display) -> impl FnOnce(pve::Invalid) -> anyhow::Error {
    move |why| anyhow!("provision: '{field}' {why}")
}

fn parsed<T: PveStr>(field: impl std::fmt::Display, v: &str) -> Result<T> {
    T::parse_str(v).map_err(invalid(field))
}

fn small<T: TryFrom<u64>>(field: &str, v: u64) -> Result<T> {
    T::try_from(v).map_err(|_| anyhow!("provision: '{field}' {v} is out of range"))
}

impl LxcFeatures {
    fn typed(&self) -> Result<pve::Features> {
        Ok(pve::Features {
            nesting: self.nesting,
            keyctl: self.keyctl,
            fuse: self.fuse,
            mknod: self.mknod,
            mount: self
                .mount
                .as_deref()
                .map(|m| parsed("features.mount", m))
                .transpose()?,
            force_rw_sys: None,
        })
    }
}

impl LxcNet {
    fn typed(&self, index: usize) -> Result<pve::LxcNet> {
        let f = |name: &str| format!("net{index}.{name}");
        let name = self.name.clone().unwrap_or_else(|| format!("eth{index}"));
        let opt = |name: &str, v: &Option<String>| -> Result<Option<pve::IpConfig>> {
            v.as_deref().map(|v| parsed(f(name), v)).transpose()
        };
        let addr = |name: &str, v: &Option<String>| -> Result<Option<IpAddr>> {
            v.as_deref().map(|v| parsed(f(name), v)).transpose()
        };
        Ok(pve::LxcNet {
            name: Some(parsed(f("name"), &name)?),
            bridge: Some(parsed(f("bridge"), &self.bridge)?),
            ip: opt("ip", &self.ip)?,
            gw: addr("gw", &self.gw)?,
            ip6: opt("ip6", &self.ip6)?,
            gw6: addr("gw6", &self.gw6)?,
            hwaddr: self
                .hwaddr
                .as_deref()
                .map(|v| parsed(f("hwaddr"), v))
                .transpose()?,
            tag: self.tag.map(|t| small(&f("tag"), t)).transpose()?,
            firewall: self.firewall,
            mtu: self.mtu.map(|m| small(&f("mtu"), m)).transpose()?,
            ..Default::default()
        })
    }
}

impl LxcMount {
    fn typed(&self, index: usize, bind: &BindCheck) -> Result<pve::MountPoint> {
        let mut volume: pve::MountSource = parsed(format!("mp{index}.volume"), &self.volume)?;
        if let pve::MountSource::Path(p) = &volume {
            let source = bind(p).map_err(|e| anyhow!("provision: mp{index}: {e}"))?;
            volume = pve::MountSource::Path(source.path().clone());
        }
        let mut m = pve::MountPoint::new(volume);
        m.mp = Some(parsed(format!("mp{index}.mp"), &self.mp)?);
        m.ro = self.ro;
        m.backup = self.backup;
        Ok(m)
    }
}

impl StartupOrder {
    fn typed(&self) -> Result<pve::PropText> {
        let parts: Vec<String> = [("order", self.order), ("up", self.up), ("down", self.down)]
            .into_iter()
            .filter_map(|(k, v)| v.map(|v| format!("{k}={v}")))
            .collect();
        parsed("startup", &parts.join(","))
    }
}

/// Whitespace-separated values, each through `T`'s validator, re-joined.
fn word_list<T: PveStr>(field: &str, raw: &str) -> Result<String> {
    let words = raw
        .split_whitespace()
        .map(|w| parsed::<T>(field, w).map(|v| v.render()))
        .collect::<Result<Vec<_>>>()?;
    if words.is_empty() {
        bail!("provision: '{field}' is empty");
    }
    Ok(words.join(" "))
}

/// Newline-separated authorized keys, each a single printable line.
fn ssh_keys(raw: &str) -> Result<String> {
    let keys = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| parsed::<pve::Text>("ssh_public_keys", l.trim()).map(|t| t.render()))
        .collect::<Result<Vec<_>>>()?;
    Ok(keys.join("\n"))
}

/// Typed response for a successful `provision` / `destroy`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct ProvisionResponse {
    pub endpoint: String,
    pub node: String,
    pub kind: String,
    pub vmid: u64,
    /// Proxmox task UPID for the async operation, when returned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upid: Option<String>,
    /// Root-only settings left out of the create: the operator's follow-up
    /// steps, which orca keeps as a pending action item.
    #[serde(
        default,
        rename = "actionRequired",
        skip_serializing_if = "Option::is_none"
    )]
    pub action_required: Option<serde_json::Value>,
}

/// Optional payload for `Update { action: "backup" }`. Every field defaults, so
/// the core pre-mutation guard (which dispatches `backup` with no payload) drives
/// a minimal snapshot vzdump to the node's default backup storage.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct BackupPayload {
    /// PVE storage to write the archive to. `None` → the first backup-content
    /// storage on the guest's node (a system-owned WHERE, per the storage layer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<String>,
    /// vzdump mode: `snapshot` (default, no downtime) | `suspend` | `stop`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Optional notes-template recorded on the backup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

// ── helpers ────────────────────────────────────────────────────────────────

pub(crate) fn canonical_id(cluster: Option<&str>, endpoint: &str, kind: &str, vmid: u64) -> String {
    match cluster {
        Some(c) => format!("cluster:{c}/{kind}/{vmid}"),
        None => format!("endpoint:{endpoint}/{kind}/{vmid}"),
    }
}

fn manager_for(endpoint: &str) -> String {
    UnitId::scoped_manager("proxmox", endpoint)
}

/// Extract the endpoint name from a `proxmox@<endpoint>` manager string, using
/// the core `<base>@<scope>` convention so the split lives in one place.
fn endpoint_of(id: &UnitId) -> Result<String> {
    match id.manager_scope() {
        ("proxmox", Some(endpoint)) => Ok(endpoint.to_string()),
        _ => Err(anyhow!("not a proxmox unit manager: {}", id.manager)),
    }
}

fn kind_from_str(s: &str) -> Result<GuestKind> {
    match s {
        KIND_VM | "qemu" => Ok(GuestKind::Qemu),
        KIND_LXC | "container" => Ok(GuestKind::Lxc),
        other => Err(anyhow!(
            "unknown proxmox kind '{other}' (expected vm | lxc)"
        )),
    }
}

fn kind_str(k: GuestKind) -> &'static str {
    match k {
        GuestKind::Qemu => KIND_VM,
        GuestKind::Lxc => KIND_LXC,
    }
}

// ── config-standard guards (MINIMAL-BACKUP.md §4.4) ──────────────────────────

/// Baseline provisioning invariants per guest kind — conservative, universal
/// floors a well-formed guest must clear. orca refuses to create (or auto-raises)
/// a guest below these, the typed replacement for a guest updater's ad-hoc
/// "under-provisioned / may cause data loss" prompt. Fleet-specific tightening
/// (higher floors, console/update requirements) layers on later via config.
/// A guest's declared minimal state. proxmox's backup is `vzdump`, which images
/// the whole guest — its definition plus its rootfs — so the spec reflects that
/// (both strategies, no explicit include: the whole guest is the archive). Bulk
/// data kept on separate mounts is excluded by keeping it off the guest's disks,
/// not by this spec; narrowing to a paths-only minimal is future work.
fn guest_backup_spec() -> plugin_toolkit::contract::backup::BackupSpec {
    use plugin_toolkit::contract::backup::{BackupSpec, BackupStrategy};
    BackupSpec {
        include: Vec::new(),
        exclude: Vec::new(),
        strategies: vec![BackupStrategy::Definition, BackupStrategy::Rootfs],
    }
}

fn guest_guard(kind: GuestKind) -> UnitGuard {
    match kind {
        GuestKind::Lxc => UnitGuard::min_resources(KIND_LXC, 1, 512),
        GuestKind::Qemu => UnitGuard::min_resources(KIND_VM, 1, 1024),
    }
}

/// Observed facts for a live guest: resources from its cluster-resource row,
/// console and update command from its probe when it has one.
fn facts_of(g: &GuestSummary) -> UnitFacts {
    crate::guest_standard::unit_facts(
        g.maxcpu.map(|c| c.round() as u32),
        g.maxmem.map(|b| (b.max(0) as u64) / (1024 * 1024)),
        g.standard.as_ref(),
    )
}

/// The guard a live guest is held to: the guest standard once probed, the
/// resource floor otherwise.
fn live_guard(kind: GuestKind, g: &GuestSummary) -> UnitGuard {
    match g.standard {
        Some(_) => crate::guest_standard::standard_guard(guest_guard(kind)),
        None => guest_guard(kind),
    }
}

/// Facts a provision request *will* produce, so the guard can auto-raise or
/// refuse an under-provisioned guest before it is created.
fn facts_of_provision(p: &ProvisionPayload) -> UnitFacts {
    UnitFacts {
        cpu: p.cores.map(|c| c as u32),
        mem_mb: p.memory.map(|m| m.max(0) as u64),
        has_root_console: false,
        has_update_command: false,
    }
}

/// Enumerate qemu + lxc guests for one endpoint via `/cluster/resources`.
fn guests_for_endpoint(endpoint: &str) -> Result<Vec<GuestSummary>> {
    let items = cluster_resources(endpoint, Some("vm"))?;
    let mut out = Vec::new();
    for r in items {
        let kind = match r.type_ {
            ResourceType::Qemu => GuestKind::Qemu,
            ResourceType::Lxc => GuestKind::Lxc,
            _ => continue,
        };
        let (Some(node), Some(vmid)) = (r.node, r.vmid) else {
            continue;
        };
        if node.is_empty() || vmid <= 0 {
            continue;
        }
        let vmid = vmid as u64;
        out.push(GuestSummary {
            endpoint: endpoint.to_string(),
            cluster: None,
            node,
            kind: kind_str(kind).to_string(),
            vmid,
            name: r
                .name
                .unwrap_or_else(|| format!("{}-{}", kind_str(kind), vmid)),
            status: r.status,
            cpu: r.cpu,
            maxcpu: r.maxcpu,
            mem: r.mem,
            maxmem: r.maxmem,
            guard_violations: Vec::new(),
            standard: None,
        });
    }
    // Stamp each guest's guard compliance so the unit surface shows breaches.
    for g in &mut out {
        if let Ok(k) = kind_from_str(&g.kind) {
            g.guard_violations = live_guard(k, g)
                .check(&facts_of(g))
                .iter()
                .map(GuardViolation::reason)
                .collect();
        }
    }
    Ok(out)
}

/// All guests across every enabled endpoint. A failing endpoint is logged and
/// skipped so one bad host doesn't blank the whole fleet's units.
async fn all_guests() -> Result<Vec<GuestSummary>> {
    Ok(
        crate::tools::for_each_enabled_endpoint("units", |cfg, ep| async move {
            let mut v = guests_for_endpoint(&cfg.endpoint)?;
            // One cluster-status probe per endpoint stamps the cluster name onto
            // every guest, so the canonical id collapses the same guest seen from
            // all member nodes. A standalone host (or a probe failure) leaves it
            // None → canonical falls back to the endpoint.
            let cluster = match crate::cluster::fetch_cluster_status(&cfg.endpoint) {
                Ok(s) => s.name,
                Err(e) => {
                    tracing::debug!(endpoint = %ep.name, error = %e, "proxmox units: cluster_status probe failed; canonical falls back to endpoint");
                    None
                }
            };
            for g in &mut v {
                g.cluster = cluster.clone();
            }
            Ok(v)
        })
        .await,
    )
}

/// Resolve the node a `(kind, vmid)` currently runs on for one endpoint.
fn resolve_node(endpoint: &str, kind: GuestKind, vmid: u64) -> Result<String> {
    let guests = guests_for_endpoint(endpoint)?;
    guests
        .into_iter()
        .find(|g| g.vmid == vmid && g.kind == kind_str(kind))
        .map(|g| g.node)
        .ok_or_else(|| anyhow!("{} vmid {vmid} not found in cluster", kind_str(kind)))
}

/// The storage a `backup` writes to when the payload names none: the first
/// enabled backup-content storage on `node`. Errors (rather than guessing) if the
/// node exposes no backup storage — a clear signal to configure one or pass it.
pub(crate) fn default_backup_storage(endpoint: &str, node: &str) -> Result<String> {
    #[derive(serde::Deserialize)]
    struct StorageRow {
        storage: String,
        #[serde(default)]
        content: String,
    }
    let storages: Vec<StorageRow> = api::call(
        "proxmox.get_index_nodes_node_storage",
        endpoint,
        json!({ "node": node, "content": "backup", "enabled": true }),
    )
    .with_context(|| format!("list backup storages on {node}"))?;
    storages
        .into_iter()
        .find(|s| s.content.split(',').any(|c| c.trim() == "backup"))
        .map(|s| s.storage)
        .ok_or_else(|| {
            anyhow!("no backup-content storage on node {node}; pass storage in the backup payload")
        })
}

/// Poll a PVE task (vzdump / restore) to completion. A backup is a prerequisite
/// of the mutation it guards, so orca must *wait* for it and fail loudly on a
/// non-`OK` exit — a silently-running or failed task must never let a mutation
/// proceed. Bounded by `deadline`; returns the terminal exit status text.
async fn wait_for_task(
    endpoint: &str,
    node: &str,
    upid: &str,
    deadline: plugin_toolkit::time::Deadline,
) -> Result<String> {
    #[derive(serde::Deserialize)]
    struct TaskStatus {
        status: String,
        exitstatus: Option<String>,
    }
    loop {
        let status: TaskStatus = api::call(
            "proxmox.get_read_task_status_nodes_node_tasks_upid_status",
            endpoint,
            json!({ "node": node, "upid": upid }),
        )
        .with_context(|| format!("task status {upid} on {node}"))?;
        if status.status != "running" {
            let exit = status.exitstatus.unwrap_or_default();
            if exit == "OK" {
                return Ok(exit);
            }
            return Err(anyhow!("task {upid} on {node} failed: {exit}"));
        }
        if deadline.reached() {
            return Err(anyhow!(
                "task {upid} on {node} did not finish before deadline"
            ));
        }
        plugin_toolkit::time::sleep(std::time::Duration::from_secs(3)).await;
    }
}

/// Wait for a restore task to finish OK.
pub(crate) async fn wait_for_restore(endpoint: &str, node: &str, upid: &str) -> Result<()> {
    let deadline = plugin_toolkit::time::Deadline::after(RESTORE_TASK_DEADLINE);
    wait_for_task(endpoint, node, upid, deadline)
        .await
        .map(drop)
}

/// Resolve a completed vzdump task to the archive it produced by scanning its
/// log for the `creating … archive '<path>'` line PVE emits. This turns the
/// task UPID into a concrete restore locator (an absolute archive path the
/// restore create call accepts as `archive` / `ostemplate`).
fn archive_from_task_log(endpoint: &str, node: &str, upid: &str) -> Result<String> {
    #[derive(serde::Deserialize)]
    struct LogLine {
        #[serde(default)]
        t: String,
    }
    let lines: Vec<LogLine> = api::call(
        "proxmox.get_read_task_log_nodes_node_tasks_upid_log",
        endpoint,
        json!({ "node": node, "upid": upid }),
    )
    .with_context(|| format!("task log {upid} on {node}"))?;
    lines
        .iter()
        .find_map(|l| parse_archive_line(&l.t))
        .ok_or_else(|| anyhow!("no archive path in vzdump log for task {upid}"))
}

/// Extract the archive path from a vzdump log line, e.g.
/// `INFO: creating vzdump archive '/mnt/pve/backup/dump/vzdump-lxc-100-….tar.zst'`.
/// Split out from the async fetch so it is unit-testable without a client.
fn parse_archive_line(text: &str) -> Option<String> {
    let rest = text.split_once("archive '")?.1;
    let path = rest.split_once('\'')?.0;
    (!path.is_empty()).then(|| path.to_string())
}

impl ProxmoxUnitProvider {
    fn unit_id(g: &GuestSummary) -> UnitId {
        UnitId {
            manager: manager_for(&g.endpoint),
            kind: g.kind.clone(),
            id: g.vmid.to_string(),
            name: g.name.clone(),
        }
    }

    /// Stable cross-endpoint identity: `cluster:<name>/<kind>/<vmid>` when the
    /// endpoint is clustered (so every member node's sighting of the guest
    /// collapses to one unit), else `endpoint:<name>/<kind>/<vmid>` for a
    /// standalone host. Consumed by core's `merge_by_canonical`.
    fn canonical(g: &GuestSummary) -> String {
        canonical_id(g.cluster.as_deref(), &g.endpoint, &g.kind, g.vmid)
    }

    /// Build the list/detail item for a guest: canonical id (for dedup) plus the
    /// discovered datacenter (the PVE cluster name) when clustered, so
    /// `unit.list` consumers can group guests by datacenter.
    fn list_item(g: &GuestSummary) -> ItemOutcome {
        let item = ItemOutcome::new(
            Self::unit_id(g),
            serde_json::to_string(g).unwrap_or_default(),
        )
        .with_canonical(Self::canonical(g));
        match &g.cluster {
            Some(dc) => item.with_datacenter(dc.clone()),
            None => item,
        }
    }

    async fn do_list(&self, args: ListArgs) -> Result<VerbOutcome> {
        let mut guests = all_guests().await?;
        // Kind filter: query.kind == "vm" | "lxc" narrows the fan-out.
        if let Some(k) = args.query.kind.as_deref() {
            guests.retain(|g| g.kind == k);
        }
        // Free-text search over name.
        if let Some(q) = args.query.search.as_deref() {
            let q = q.to_ascii_lowercase();
            guests.retain(|g| g.name.to_ascii_lowercase().contains(&q));
        }
        let items = guests.iter().map(Self::list_item).collect::<Vec<_>>();
        let total = items.len() as u64;
        Ok(VerbOutcome::Items(ItemsOutcome {
            items,
            total: Some(total),
        }))
    }

    async fn do_detail(&self, args: DetailArgs) -> Result<VerbOutcome> {
        let endpoint = endpoint_of(&args.id)?;
        let kind = kind_from_str(&args.id.kind)?;
        let vmid: u64 = args
            .id
            .id
            .parse()
            .map_err(|_| anyhow!("vmid '{}' is not a u64", args.id.id))?;
        let mut guest = guests_for_endpoint(&endpoint)?
            .into_iter()
            .find(|g| g.vmid == vmid && g.kind == kind_str(kind))
            .ok_or_else(|| anyhow!("{} vmid {vmid} not found on {endpoint}", kind_str(kind)))?;
        // Match the canonical id List produces (cluster-scoped when clustered).
        guest.cluster = crate::cluster::fetch_cluster_status(&endpoint)
            .ok()
            .and_then(|s| s.name);
        Ok(VerbOutcome::Item(Self::list_item(&guest)))
    }

    async fn do_update(&self, args: UpdateArgs) -> Result<VerbOutcome> {
        if !Self::is_pre_mutation_guard_backup(&args) {
            crate::execute::require_admin(
                &format!("unit.update action={}", args.action),
                args.caller.as_ref(),
            )?;
        }
        // Backup is a first-class managed-unit action (the pre-mutation guard and
        // scheduler both dispatch it) — route it before lifecycle transitions.
        if args.action == ACTION_BACKUP {
            return self.do_backup(&args.id, args.payload).await;
        }
        if args.action == ACTION_RESTORE {
            return self.do_restore(&args.id, args.payload).await;
        }
        if args.action == ACTION_GUEST_UPDATE {
            return self.do_guest_update(&args).await;
        }
        let endpoint = endpoint_of(&args.id)?;
        let kind = kind_from_str(&args.id.kind)?;
        let vmid: u64 = args
            .id
            .id
            .parse()
            .map_err(|_| anyhow!("vmid '{}' is not a u64", args.id.id))?;
        let node = resolve_node(&endpoint, kind, vmid)?;
        lifecycle(&endpoint, &node, vmid, kind, &args.action)?;
        Ok(VerbOutcome::Action(ActionOutcome {
            changed: true,
            message: format!("{} {} {vmid} on {node}", args.action, kind_str(kind)),
        }))
    }

    /// orca's pre-mutation guard sends `backup` with no caller and no payload
    /// (orca#704), so that exact shape is let through without an admin caller.
    fn is_pre_mutation_guard_backup(args: &UpdateArgs) -> bool {
        args.action == ACTION_BACKUP
            && args.caller.is_none()
            && args.payload.as_deref().is_none_or(|p| p.trim().is_empty())
    }

    /// Take the guest's minimal backup via `vzdump` and return a [`BackupRef`].
    /// The unit's manager routes this to the owning endpoint over the mesh, so a
    /// backup runs wherever the guest actually lives. Because a backup gates the
    /// mutation that triggered it, this *waits* for the vzdump task and fails on a
    /// non-`OK` exit; the returned locator is the concrete archive path (resolved
    /// from the task log), so a later `restore` can consume it directly.
    async fn do_backup(&self, id: &UnitId, payload: Option<String>) -> Result<VerbOutcome> {
        let endpoint = endpoint_of(id)?;
        let kind = kind_from_str(&id.kind)?;
        let vmid: u64 = id
            .id
            .parse()
            .map_err(|_| anyhow!("vmid '{}' is not a u64", id.id))?;
        let p: BackupPayload = match payload {
            Some(raw) => serde_json::from_str(&raw).map_err(|e| anyhow!("backup payload: {e}"))?,
            None => BackupPayload::default(),
        };
        let node = resolve_node(&endpoint, kind, vmid)?;
        let storage = match p.storage {
            Some(s) => s,
            None => default_backup_storage(&endpoint, &node)?,
        };

        let mut body = serde_json::Map::new();
        // vzdump's `vmid` is a string on the wire (it accepts a list).
        body.insert("vmid".into(), json!(vmid.to_string()));
        body.insert("storage".into(), json!(storage));
        body.insert(
            "mode".into(),
            json!(p.mode.as_deref().unwrap_or("snapshot")),
        );
        if let Some(notes) = &p.notes {
            body.insert("notes-template".into(), json!(notes));
        }
        let upid: String =
            api::call(VZDUMP_OP, &endpoint, json!({ "node": node, "body": body }))
                .with_context(|| format!("vzdump {} {vmid} on {node}", kind_str(kind)))?;

        // A backup gates a mutation — wait for it and fail loudly if it errors.
        let deadline = plugin_toolkit::time::Deadline::after(BACKUP_TASK_DEADLINE);
        wait_for_task(&endpoint, &node, &upid, deadline).await?;
        let archive = archive_from_task_log(&endpoint, &node, &upid)?;

        let backup = BackupRef {
            locator: archive,
            manager: manager_for(&endpoint),
            timestamp: plugin_toolkit::time::now().unix_seconds(),
            checksum: None,
        };
        Ok(VerbOutcome::Item(ItemOutcome::new(
            id.clone(),
            serde_json::to_string(&backup).unwrap_or_default(),
        )))
    }

    pub(crate) async fn backup_lxc(
        &self,
        endpoint: &str,
        ctid: u64,
        storage: Option<&str>,
    ) -> Result<BackupRef> {
        self.backup_lxc_mode(endpoint, ctid, storage, "snapshot")
            .await
    }

    /// [`Self::backup_lxc`] with an explicit vzdump `mode`.
    pub(crate) async fn backup_lxc_mode(
        &self,
        endpoint: &str,
        ctid: u64,
        storage: Option<&str>,
        mode: &str,
    ) -> Result<BackupRef> {
        let id = UnitId {
            manager: manager_for(endpoint),
            kind: KIND_LXC.to_string(),
            id: ctid.to_string(),
            name: String::new(),
        };
        let payload = BackupPayload {
            storage: storage.map(str::to_string),
            mode: Some(mode.to_string()),
            ..Default::default()
        };
        match self
            .do_backup(&id, Some(serde_json::to_string(&payload)?))
            .await?
        {
            VerbOutcome::Item(item) => serde_json::from_str(&item.payload)
                .map_err(|e| anyhow!("backup ref from vzdump: {e}")),
            _ => Err(anyhow!("backup of lxc {ctid} returned no backup ref")),
        }
    }

    /// `update` on an LXC: a plan unless the payload sets `execute`; then, for
    /// an admin caller, back up and run the in-container updater. Node-local.
    async fn do_guest_update(&self, args: &UpdateArgs) -> Result<VerbOutcome> {
        const TOOL: &str = "unit.update action=update";
        crate::execute::require_admin(TOOL, args.caller.as_ref())?;
        let id = &args.id;
        endpoint_of(id)?;
        if kind_from_str(&id.kind)? != GuestKind::Lxc {
            return Err(anyhow!("the update action is LXC-only"));
        }
        let ctid: u64 = id
            .id
            .parse()
            .map_err(|_| anyhow!("vmid '{}' is not a u64", id.id))?;
        let p: crate::guest_standard::GuestUpdatePayload = match &args.payload {
            Some(raw) => serde_json::from_str(raw).map_err(|e| anyhow!("update payload: {e}"))?,
            None => Default::default(),
        };
        let out: Change<crate::guest_standard::GuestApplied> = if !p.execute {
            Change::Plan(crate::guest_standard::plan_update(
                TOOL, &p, ctid, &p, None,
            )?)
        } else {
            crate::execute::authorize_execute(TOOL, args.caller.as_ref())?;
            return Err(crate::lxc_guest::unsupported(ctid));
        };
        Ok(VerbOutcome::Item(ItemOutcome::new(
            id.clone(),
            serde_json::to_string(&out)?,
        )))
    }

    /// Restore the guest in place from a prior [`BackupRef`]. Recreates the same
    /// vmid on its current node from the backup archive, overwriting the existing
    /// guest (`force`); waits for the restore task and fails loudly on error.
    /// Restore-to-a-new-vmid/node is a follow-up — this is the in-place inverse of
    /// [`do_backup`], which the RFC pairs it with.
    async fn do_restore(&self, id: &UnitId, payload: Option<String>) -> Result<VerbOutcome> {
        let endpoint = endpoint_of(id)?;
        let kind = kind_from_str(&id.kind)?;
        let vmid: u64 = id
            .id
            .parse()
            .map_err(|_| anyhow!("vmid '{}' is not a u64", id.id))?;
        let raw = payload.ok_or_else(|| anyhow!("restore requires a payload"))?;
        let p: RestorePayload =
            serde_json::from_str(&raw).map_err(|e| anyhow!("restore payload: {e}"))?;
        if let Some(component) = &p.component {
            // A guest is a single unit; there is no sub-component to scope to.
            return Err(anyhow!(
                "proxmox restore has no component scope (got '{component}')"
            ));
        }
        let archive = p.from.locator;
        if archive.is_empty() {
            return Err(anyhow!("restore backup ref has an empty locator"));
        }
        let node = resolve_node(&endpoint, kind, vmid)?;

        let mut body = serde_json::Map::new();
        body.insert("vmid".into(), json!(vmid));
        body.insert("force".into(), json!(1));
        body.insert("restore".into(), json!(1));
        let upid = match kind {
            // LXC restore reuses the create endpoint: the archive rides in
            // `ostemplate` with `restore=1`.
            GuestKind::Lxc => {
                body.insert("ostemplate".into(), json!(archive));
                api::call::<String>(
                    CREATE_LXC_OP,
                    &endpoint,
                    json!({ "node": node, "body": body }),
                )
                .with_context(|| format!("lxc restore {vmid} on {node}"))?
            }
            // QEMU restore rides in `archive`.
            GuestKind::Qemu => {
                body.insert("archive".into(), json!(archive));
                api::call::<String>(
                    CREATE_QEMU_OP,
                    &endpoint,
                    json!({ "node": node, "body": body }),
                )
                .with_context(|| format!("qemu restore {vmid} on {node}"))?
            }
        };
        if !upid.is_empty() {
            let deadline = plugin_toolkit::time::Deadline::after(RESTORE_TASK_DEADLINE);
            wait_for_task(&endpoint, &node, &upid, deadline).await?;
        }
        Ok(VerbOutcome::Item(ItemOutcome::new(
            id.clone(),
            json!({ "restored": vmid, "node": node }).to_string(),
        )))
    }

    /// Not admin-checked here: `CreateArgs` carries no caller identity yet
    /// (orca#788), so this relies on orca's central role gate.
    async fn do_create(&self, args: CreateArgs) -> Result<VerbOutcome> {
        if args.action != "provision" {
            return Err(anyhow!("unknown proxmox create action: {}", args.action));
        }
        let raw = args
            .payload
            .ok_or_else(|| anyhow!("provision requires a payload"))?;
        let p: ProvisionPayload =
            serde_json::from_str(&raw).map_err(|e| anyhow!("provision payload: {e}"))?;
        let name = p.name.clone();
        let resp = self.provision_guest(p).await?;
        Ok(VerbOutcome::Item(ItemOutcome::new(
            UnitId {
                manager: manager_for(&resp.endpoint),
                kind: resp.kind.clone(),
                id: resp.vmid.to_string(),
                name: name.unwrap_or_else(|| format!("{}-{}", resp.kind, resp.vmid)),
            },
            serde_json::to_string(&resp).unwrap_or_default(),
        )))
    }

    /// Provision one guest from a typed [`ProvisionPayload`], returning the
    /// [`ProvisionResponse`]. This is the shared core of `create`/`upsert` AND
    /// the generic `deploy_target` adapter (`crate::deploy`), so the config-guard
    /// auto-raise, nextid allocation, and PVE create call live in exactly one
    /// place — the deploy front door delegates here rather than duplicating the
    /// create path.
    pub(crate) async fn provision_guest(
        &self,
        mut p: ProvisionPayload,
    ) -> Result<ProvisionResponse> {
        let kind = kind_from_str(&p.kind)?;

        // Config-standard guard (§4.4): auto-raise under-min resources to the
        // kind's floor, refuse on anything that can't be fixed by editing the
        // spec. Prevents provisioning an under-provisioned guest in the first
        // place — the orca-owned version of the guest updater's warning.
        let (fixable, refuse) =
            partition_violations(guest_guard(kind).check(&facts_of_provision(&p)));
        if !refuse.is_empty() {
            let reasons = refuse
                .iter()
                .map(GuardViolation::reason)
                .collect::<Vec<_>>()
                .join("; ");
            return Err(anyhow!(
                "provision of {} refused by guard: {reasons}",
                kind_str(kind)
            ));
        }
        for v in &fixable {
            match v {
                GuardViolation::UnderCpu { min, .. } => {
                    p.cores = Some(p.cores.unwrap_or(0).max(*min as u64));
                }
                GuardViolation::UnderMem { min, .. } => {
                    p.memory = Some(p.memory.unwrap_or(0).max(*min as i64));
                }
                _ => {}
            }
        }

        crate::memory::guard_create(
            &p.endpoint,
            &p.node,
            p.memory
                .map_or(crate::memory::PVE_DEFAULT_MEMORY_MIB, |m| m.max(0) as u64),
            p.host_reserve_mib
                .unwrap_or(crate::memory::MemoryThresholds::default().reserve_mib),
        )
        .await
        .map_err(|e| anyhow!("provision refused: {e}"))?;

        let cfg = crate::tools::resolve_config(&p.endpoint).await?;

        let vmid = match p.vmid {
            Some(v) => v,
            None => {
                let next: serde_json::Value =
                    api::call("proxmox.get_nextid_cluster_nextid", &p.endpoint, json!({}))
                        .context("nextid")?;
                next.as_u64()
                    .or_else(|| next.as_str()?.parse().ok())
                    .ok_or_else(|| anyhow!("nextid: not a vmid: {next}"))?
            }
        };

        let cluster = crate::cluster::fetch_cluster_status(&p.endpoint)
            .ok()
            .and_then(|s| s.name);
        let (upid, action_required) = provision(&cfg, &p, kind, vmid, cluster.as_deref()).await?;
        Ok(ProvisionResponse {
            endpoint: p.endpoint.clone(),
            node: p.node.clone(),
            kind: kind_str(kind).to_string(),
            vmid,
            upid,
            action_required,
        })
    }

    /// Run a lifecycle transition against the guest identified by `name` on
    /// `endpoint`. The generic `deploy_target` surface addresses a workload by
    /// its stable name, whereas PVE lifecycle is keyed by `(node, vmid)`; this
    /// resolves the name → the live guest's `(node, vmid)` on that endpoint and
    /// drives [`lifecycle`], returning the resolved `(vmid, node)`. Fails loudly
    /// when no guest of that kind+name exists on the endpoint.
    pub(crate) async fn lifecycle_by_name(
        &self,
        endpoint: &str,
        kind: GuestKind,
        name: &str,
        action: &str,
    ) -> Result<(u64, String)> {
        let guest = guests_for_endpoint(endpoint)?
            .into_iter()
            .find(|g| g.name == name && g.kind == kind_str(kind))
            .ok_or_else(|| anyhow!("{} named '{name}' not found on {endpoint}", kind_str(kind)))?;
        lifecycle(endpoint, &guest.node, guest.vmid, kind, action)?;
        Ok((guest.vmid, guest.node))
    }

    /// Resolve the guest named `name` (kind-filtered) on `endpoint` to its full
    /// summary, or `None` when absent. The name→guest resolution the generic
    /// deploy-target `status`/`adopt` paths share: they observe rather than
    /// transition, so they need the whole summary (including its `status`), not
    /// just the `(vmid, node)` [`lifecycle_by_name`](Self::lifecycle_by_name) returns.
    pub(crate) async fn find_guest_by_name(
        &self,
        endpoint: &str,
        kind: GuestKind,
        name: &str,
    ) -> Result<Option<GuestSummary>> {
        Ok(guests_for_endpoint(endpoint)?
            .into_iter()
            .find(|g| g.name == name && g.kind == kind_str(kind)))
    }

    /// Resolve a guest by its native `vmid` (kind-filtered) on `endpoint`. The
    /// vmid-keyed counterpart of [`find_guest_by_name`](Self::find_guest_by_name)
    /// for `adopt`, whose native id is a PVE vmid.
    pub(crate) async fn find_guest_by_vmid(
        &self,
        endpoint: &str,
        kind: GuestKind,
        vmid: u64,
    ) -> Result<Option<GuestSummary>> {
        Ok(guests_for_endpoint(endpoint)?
            .into_iter()
            .find(|g| g.vmid == vmid && g.kind == kind_str(kind)))
    }

    /// Destroy the guest named `name` (kind-filtered) on `endpoint`: resolve
    /// name→`(node, vmid)` then issue the PVE destroy. Fails loudly when absent —
    /// the retire-half of a transfer must never silently no-op. Returns the
    /// resolved `(vmid, node)`. Mirrors [`do_delete`](Self::do_delete)'s destroy
    /// call, keyed by name instead of a `UnitId`.
    pub(crate) async fn destroy_by_name(
        &self,
        endpoint: &str,
        kind: GuestKind,
        name: &str,
    ) -> Result<(u64, String)> {
        let guest = guests_for_endpoint(endpoint)?
            .into_iter()
            .find(|g| g.name == name && g.kind == kind_str(kind))
            .ok_or_else(|| anyhow!("{} named '{name}' not found on {endpoint}", kind_str(kind)))?;
        destroy(endpoint, &guest.node, kind, guest.vmid)?;
        Ok((guest.vmid, guest.node))
    }

    /// Idempotent create-or-ensure for a guest keyed by vmid. Per the `Upsert`
    /// contract an upsert succeeds whether or not the item already exists. A
    /// running VM/LXC must never be silently destroyed to "replace" it, so the
    /// safe interpretation is *ensure present*: provision when the guest is
    /// absent, no-op (unchanged) when it already exists. The payload is the same
    /// [`ProvisionPayload`] `create`/provision consumes.
    async fn do_upsert(&self, args: UpsertArgs) -> Result<VerbOutcome> {
        crate::execute::require_admin("unit.upsert", args.caller.as_ref())?;
        let raw = args
            .payload
            .ok_or_else(|| anyhow!("upsert requires a payload"))?;
        let p: ProvisionPayload =
            serde_json::from_str(&raw).map_err(|e| anyhow!("upsert payload: {e}"))?;
        let kind = kind_from_str(&p.kind)?;

        // Target vmid: explicit in the payload, else the unit key.
        let vmid = p.vmid.or_else(|| args.id.id.parse::<u64>().ok());

        // Already present → ensure-present is a no-op (idempotent success).
        if let Some(v) = vmid
            && resolve_node(&p.endpoint, kind, v).is_ok()
        {
            return Ok(VerbOutcome::Action(ActionOutcome {
                changed: false,
                message: format!("{} {v} already present", kind_str(kind)),
            }));
        }

        // Absent → provision through the same path as `create`.
        self.do_create(CreateArgs {
            action: "provision".to_string(),
            payload: Some(raw),
            caller: args.caller,
        })
        .await
    }

    async fn do_delete(&self, args: DeleteArgs) -> Result<VerbOutcome> {
        crate::execute::require_admin("unit.delete", args.caller.as_ref())?;
        let endpoint = endpoint_of(&args.id)?;
        let kind = kind_from_str(&args.id.kind)?;
        let vmid: u64 = args
            .id
            .id
            .parse()
            .map_err(|_| anyhow!("vmid '{}' is not a u64", args.id.id))?;
        let node = resolve_node(&endpoint, kind, vmid)?;
        destroy(&endpoint, &node, kind, vmid)?;
        Ok(VerbOutcome::Action(ActionOutcome {
            changed: true,
            message: format!("destroyed {} {vmid} on {node}", kind_str(kind)),
        }))
    }
}

pub const VZDUMP_OP: &str = "proxmox.post_vzdump_nodes_node_vzdump";
pub const CREATE_LXC_OP: &str = "proxmox.post_create_vm_nodes_node_lxc";
pub const CREATE_QEMU_OP: &str = "proxmox.post_create_vm_nodes_node_qemu";
pub const DESTROY_OPS: [&str; 2] = [
    "proxmox.delete_destroy_vm_nodes_node_qemu_vmid",
    "proxmox.delete_destroy_vm_nodes_node_lxc_vmid",
];
pub const LIFECYCLE_OPS: [&str; 8] = [
    "proxmox.post_vm_start_nodes_node_qemu_vmid_status_start",
    "proxmox.post_vm_stop_nodes_node_qemu_vmid_status_stop",
    "proxmox.post_vm_shutdown_nodes_node_qemu_vmid_status_shutdown",
    "proxmox.post_vm_reboot_nodes_node_qemu_vmid_status_reboot",
    "proxmox.post_vm_start_nodes_node_lxc_vmid_status_start",
    "proxmox.post_vm_stop_nodes_node_lxc_vmid_status_stop",
    "proxmox.post_vm_shutdown_nodes_node_lxc_vmid_status_shutdown",
    "proxmox.post_vm_reboot_nodes_node_lxc_vmid_status_reboot",
];

pub fn reaches() -> Vec<String> {
    [VZDUMP_OP, CREATE_LXC_OP, CREATE_QEMU_OP]
        .into_iter()
        .chain(DESTROY_OPS)
        .chain(LIFECYCLE_OPS)
        .map(String::from)
        .collect()
}

pub(crate) fn lifecycle(
    endpoint: &str,
    node: &str,
    vmid: u64,
    kind: GuestKind,
    action: &str,
) -> Result<()> {
    let action: crate::ProxmoxAction = action.parse().map_err(|_| {
        anyhow!("unknown lifecycle action '{action}' (expected start | stop | shutdown | reboot)")
    })?;
    crate::run_lifecycle(endpoint, node, kind, vmid, action).map(|_| ())
}

fn destroy(endpoint: &str, node: &str, kind: GuestKind, vmid: u64) -> Result<()> {
    api::call::<serde_json::Value>(
        &crate::destroy_op(kind),
        endpoint,
        json!({ "node": node, "vmid": vmid }),
    )
    .with_context(|| format!("destroy {} {vmid}", kind_str(kind)))?;
    Ok(())
}

/// Every created VM gets the guest agent channel: it cannot be hot-added to a
/// running VM, and without it the guest can't be exec'd into or fstrim its disks.
const QEMU_AGENT_DEFAULT: &str = "enabled=1";

/// Clears a host-path mount source through [`pve::check_bind_source`].
type BindCheck<'a> = dyn Fn(&pve::AbsPath) -> Result<pve::BindSource, String> + 'a;

/// The endpoint's bind roots and this host's view of `src`, which is the target
/// node's only with `on_node`'s proof.
fn bind_on_target_node(
    p: &ProvisionPayload,
    on_node: &Result<(), String>,
    src: &pve::AbsPath,
) -> Result<pve::BindSource, String> {
    on_node.clone()?;
    let row = crate::tools::endpoint_db::require(&p.endpoint)
        .map_err(|e| format!("read endpoint '{}' config: {e:#}", p.endpoint))?;
    let roots = crate::guest_mount::endpoint_bind_roots(&row)?;
    pve::check_bind_source(&pve::ResolvedBind::on_this_host(src)?, &roots)
}

fn create_body(
    p: &ProvisionPayload,
    kind: GuestKind,
    vmid: u64,
    bind: &BindCheck,
) -> Result<serde_json::Map<String, serde_json::Value>> {
    let mut body = serde_json::Map::new();
    let mut put = |k: &str, v: serde_json::Value| {
        body.insert(k.to_string(), v);
    };
    put("vmid", json!(vmid));
    if let Some(cores) = p.cores {
        put("cores", json!(cores));
    }
    if let Some(memory) = p.memory {
        if memory <= 0 {
            bail!("provision: 'memory' must be positive");
        }
        put("memory", json!(memory));
    }
    let storage: Option<pve::StorageId> = p
        .storage
        .as_deref()
        .map(|s| parsed("storage", s))
        .transpose()?;
    if let Some(s) = &storage {
        put("storage", json!(s.render()));
    }
    match kind {
        GuestKind::Lxc => {
            let ostemplate = p
                .ostemplate
                .as_deref()
                .ok_or_else(|| anyhow!("lxc provision requires 'ostemplate'"))?;
            put(
                "ostemplate",
                json!(parsed::<pve::VolumeId>("ostemplate", ostemplate)?.render()),
            );
            if let Some(name) = &p.name {
                put(
                    "hostname",
                    json!(parsed::<pve::DnsName>("name", name)?.render()),
                );
            }
            if let Some(password) = &p.password {
                put(
                    "password",
                    json!(parsed::<pve::Secret>("password", password)?.expose()),
                );
            }
            if let Some(gb) = p.rootfs_gb {
                let storage = storage
                    .as_ref()
                    .ok_or_else(|| anyhow!("lxc 'rootfs_gb' requires 'storage'"))?;
                let vol: pve::VolumeId = parsed("rootfs", &format!("{storage}:{gb}"))?;
                put(
                    "rootfs",
                    json!(pve::MountPoint::new(pve::MountSource::Volume(vol)).render()),
                );
            }
            if let Some(swap) = p.swap {
                put("swap", json!(swap));
            }
            if let Some(unprivileged) = p.unprivileged {
                put("unprivileged", json!(flag(unprivileged)));
            }
            if let Some(features) = &p.features {
                put("features", json!(features.typed()?.render()));
            }
            for (i, net) in p.net.iter().enumerate() {
                put(&format!("net{i}"), json!(net.typed(i)?.render()));
            }
            if let Some(nameserver) = &p.nameserver {
                put(
                    "nameserver",
                    json!(word_list::<IpAddr>("nameserver", nameserver)?),
                );
            }
            if let Some(searchdomain) = &p.searchdomain {
                put(
                    "searchdomain",
                    json!(word_list::<pve::DnsName>("searchdomain", searchdomain)?),
                );
            }
            if let Some(onboot) = p.onboot {
                put("onboot", json!(flag(onboot)));
            }
            if let Some(startup) = &p.startup {
                put("startup", json!(startup.typed()?.render()));
            }
            if let Some(timezone) = &p.timezone {
                put(
                    "timezone",
                    json!(parsed::<pve::Timezone>("timezone", timezone)?.render()),
                );
            }
            for (i, mount) in p.mounts.iter().enumerate() {
                put(&format!("mp{i}"), json!(mount.typed(i, bind)?.render()));
            }
            if let Some(hookscript) = &p.hookscript {
                put(
                    "hookscript",
                    json!(parsed::<pve::VolumeId>("hookscript", hookscript)?.render()),
                );
            }
            if let Some(keys) = &p.ssh_public_keys {
                put("ssh-public-keys", json!(ssh_keys(keys)?));
            }
        }
        GuestKind::Qemu => {
            if let Some(name) = &p.name {
                put(
                    "name",
                    json!(parsed::<pve::DnsName>("name", name)?.render()),
                );
            }
            if let Some(iso) = &p.iso {
                put(
                    "cdrom",
                    json!(parsed::<pve::VolumeId>("iso", iso)?.render()),
                );
            }
            put("agent", json!(QEMU_AGENT_DEFAULT));
        }
    }
    Ok(body)
}

fn create_labels(
    p: &ProvisionPayload,
    kind: GuestKind,
    vmid: u64,
    cluster: Option<&str>,
) -> serde_json::Map<String, serde_json::Value> {
    let name = p
        .name
        .clone()
        .unwrap_or_else(|| format!("{}-{vmid}", kind_str(kind)));
    let role = p
        .role
        .as_deref()
        .and_then(crate::guest_label::normalize_tag);
    let labels = crate::guest_label::labels_for(
        kind,
        &name,
        &crate::guest_label::unit_id(cluster, &p.endpoint, kind, vmid),
        role.as_deref(),
        p.service.as_deref(),
        p.stack.as_deref(),
        &p.tags,
        &[],
    );
    let mut map = serde_json::Map::new();
    map.insert("tags".into(), json!(labels.tags.join(";")));
    map.insert("description".into(), json!(labels.description));
    map
}

fn is_host_bind(key: &str, value: &serde_json::Value) -> bool {
    key.starts_with("mp") && value.as_str().is_some_and(|m| m.starts_with('/'))
}

/// Whether the create body carries anything only root@pam may set.
fn needs_root(body: &serde_json::Map<String, serde_json::Value>) -> bool {
    body.contains_key("hookscript")
        || body
            .get("features")
            .and_then(|f| f.as_str())
            .is_some_and(|f| crate::remediation::split_lxc_features(f).1.is_some())
        || body.iter().any(|(k, v)| is_host_bind(k, v))
}

/// Remove the settings only root@pam may set and that may follow the create
/// (root-only features, host bind mounts) and return them, so the guest is
/// created with the runtime token and the operator applies them afterwards.
/// Nesting stays in the create.
fn take_root_only(body: &mut serde_json::Map<String, serde_json::Value>) -> Vec<(String, String)> {
    let mut taken = Vec::new();
    if let Some(serde_json::Value::String(features)) = body.get("features").cloned() {
        let (anyone, root) = crate::remediation::split_lxc_features(&features);
        if root.is_some() {
            match anyone {
                Some(kept) => body.insert("features".into(), json!(kept)),
                None => body.remove("features"),
            };
            taken.push(("features".to_string(), features));
        }
    }
    let root_keys: Vec<String> = body
        .iter()
        .filter(|(k, v)| is_host_bind(k, v))
        .map(|(k, _)| k.clone())
        .collect();
    for k in root_keys {
        if let Some(v) = body.remove(&k) {
            taken.push((k, v.as_str().unwrap_or_default().to_string()));
        }
    }
    taken
}

fn upid_of(data: serde_json::Value) -> Result<String> {
    match data {
        serde_json::Value::String(upid) => Ok(upid),
        other => Err(anyhow!(
            "lxc create: expected task UPID string, got {other}"
        )),
    }
}

/// Build the typed create body from the typed payload and POST it. Root-only
/// LXC settings go through a `root@pam` session when a root password is
/// stored; otherwise they are left out and come back as the operator's
/// follow-up steps (a hookscript refuses the create).
async fn provision(
    cfg: &crate::Config,
    p: &ProvisionPayload,
    kind: GuestKind,
    vmid: u64,
    cluster: Option<&str>,
) -> Result<(Option<String>, Option<serde_json::Value>)> {
    let on_node = crate::bind_host::prove_node(&p.node);
    let mut map = create_body(p, kind, vmid, &|src| bind_on_target_node(p, &on_node, src))?;
    map.extend(create_labels(p, kind, vmid, cluster));
    let mut follow_up = None;
    let upid = match kind {
        GuestKind::Lxc => {
            let root = if needs_root(&map) {
                crate::guest_mount::root_client(&p.endpoint, cfg)
                    .await
                    .map_err(|e| anyhow!("lxc create: {e}"))?
            } else {
                None
            };
            let http = match root {
                Some(http) => http,
                None => {
                    if map.contains_key("hookscript") {
                        return Err(plugin_toolkit::remediation::blocked(
                        "proxmox.root_only_setting",
                        format!("lxc create {vmid}: only root@pam can set a hookscript"),
                        plugin_toolkit::remediation::ManualSteps::new(
                            "a hookscript is root-only and runs at every start, so orca does not create the guest without it",
                        )
                        .step(
                            "Drop the hookscript or create the guest as root",
                            "Remove hookscript from the request, or create this guest on the node as root.",
                        ),
                    ));
                    }
                    let root_only = take_root_only(&mut map);
                    if !root_only.is_empty() {
                        let mut steps = crate::remediation::root_only_steps(
                            &p.endpoint,
                            true,
                            &vmid.to_string(),
                            &root_only,
                        );
                        steps["type"] = json!("manual");
                        follow_up = Some(steps);
                    }
                    cfg.build_reqwest_client()?
                }
            };
            let url = format!(
                "{}/nodes/{}/lxc",
                cfg.base_url.trim_end_matches('/'),
                crate::backup::enc(&p.node)
            );
            let data =
                crate::backup::post_form_data(&http, &url, &crate::backup::form_pairs(&map, &[]))
                    .await
                    .map_err(|e| anyhow!("lxc create: {e}"))?;
            upid_of(data)?
        }
        GuestKind::Qemu => api::call::<String>(
            CREATE_QEMU_OP,
            &p.endpoint,
            json!({ "node": p.node, "body": serde_json::Value::Object(map) }),
        )
        .context("qemu create")?,
    };
    // PVE returns the task UPID as the response body string; empty → None.
    Ok((if upid.is_empty() { None } else { Some(upid) }, follow_up))
}

// ── declarations ─────────────────────────────────────────────────────────────

/// Verbs shared by both guest kinds. `provision` payload/response schemas differ
/// only in which fields matter per kind, so one [`ProvisionPayload`] serves both.
fn guest_verbs(kind: GuestKind) -> Vec<VerbDecl> {
    let mut update_actions: Vec<ActionDecl> = ["start", "stop", "shutdown", "reboot"]
        .into_iter()
        .map(|a| ActionDecl {
            action: a.to_string(),
            payload_schema: None,
            response_schema: None,
        })
        .collect();
    // Minimal backup as a managed-unit action: the pre-mutation guard and the
    // scheduler both reach it via `Update { action: "backup" }`, routed to the
    // owning endpoint over the mesh. Optional typed payload; returns a BackupRef.
    update_actions.push(ActionDecl {
        action: ACTION_BACKUP.to_string(),
        payload_schema: Some(schema_for!(BackupPayload)),
        response_schema: Some(schema_for!(BackupRef)),
    });
    // Restore the guest in place from a prior BackupRef — the inverse of backup,
    // reached via `Update { action: "restore" }` and routed the same way.
    update_actions.push(ActionDecl {
        action: ACTION_RESTORE.to_string(),
        payload_schema: Some(schema_for!(RestorePayload)),
        response_schema: None,
    });
    if kind == GuestKind::Lxc {
        update_actions.push(ActionDecl {
            action: ACTION_GUEST_UPDATE.to_string(),
            payload_schema: Some(schema_for!(crate::guest_standard::GuestUpdatePayload)),
            response_schema: Some(schema_for!(Change<crate::guest_standard::GuestApplied>)),
        });
    }
    vec![
        VerbDecl::list(),
        VerbDecl::detail(),
        VerbDecl {
            verb: Verb::Update,
            query_schema: None,
            actions: update_actions,
        },
        VerbDecl {
            verb: Verb::Create,
            query_schema: None,
            actions: vec![ActionDecl {
                action: "provision".into(),
                payload_schema: Some(schema_for!(ProvisionPayload)),
                response_schema: Some(schema_for!(ProvisionResponse)),
            }],
        },
        VerbDecl {
            verb: Verb::Delete,
            query_schema: None,
            actions: vec![],
        },
        // Idempotent ensure-present: provision the guest if absent, no-op if it
        // already exists. Shares the `provision` payload/response schema.
        VerbDecl {
            verb: Verb::Upsert,
            query_schema: None,
            actions: vec![ActionDecl {
                action: "set".into(),
                payload_schema: Some(schema_for!(ProvisionPayload)),
                response_schema: Some(schema_for!(ProvisionResponse)),
            }],
        },
    ]
}

impl UnitProvider for ProxmoxUnitProvider {
    fn name(&self) -> &str {
        "proxmox"
    }

    fn declarations(&self) -> Vec<KindDeclaration> {
        vec![
            KindDeclaration::new(KIND_VM, guest_verbs(GuestKind::Qemu))
                .with_backup_spec(guest_backup_spec()),
            KindDeclaration::new(KIND_LXC, guest_verbs(GuestKind::Lxc))
                .with_backup_spec(guest_backup_spec()),
        ]
    }

    fn units(&self) -> BoxFuture<'_, Result<Vec<UnitDescriptor>>> {
        Box::pin(async move {
            let guests = all_guests().await?;
            Ok(guests
                .iter()
                .map(|g| UnitDescriptor {
                    id: Self::unit_id(g),
                    verbs: vec![
                        Verb::List,
                        Verb::Detail,
                        Verb::Update,
                        Verb::Create,
                        Verb::Delete,
                    ],
                    parent: None,
                })
                .collect())
        })
    }

    fn invoke(&self, args: VerbArgs) -> BoxFuture<'_, Result<VerbOutcome>> {
        Box::pin(async move {
            match args {
                VerbArgs::List(a) => self.do_list(a).await,
                VerbArgs::Detail(a) => self.do_detail(a).await,
                VerbArgs::Update(a) => self.do_update(a).await,
                VerbArgs::Create(a) => self.do_create(a).await,
                VerbArgs::Delete(a) => self.do_delete(a).await,
                VerbArgs::Upsert(a) => self.do_upsert(a).await,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_toolkit::contract::CallerIdentity;

    fn guest(endpoint: &str, cluster: Option<&str>, kind: &str, vmid: u64) -> GuestSummary {
        GuestSummary {
            endpoint: endpoint.into(),
            cluster: cluster.map(Into::into),
            node: "n1".into(),
            kind: kind.into(),
            vmid,
            name: "g".into(),
            status: None,
            cpu: None,
            maxcpu: None,
            mem: None,
            maxmem: None,
            guard_violations: Vec::new(),
            standard: None,
        }
    }

    #[test]
    fn canonical_is_cluster_scoped_when_clustered() {
        // Same guest seen from three member-node endpoints → identical canonical
        // id, so core's merge collapses them to one unit.
        let a = ProxmoxUnitProvider::canonical(&guest("node-a", Some("cluster-a"), "lxc", 100));
        let b = ProxmoxUnitProvider::canonical(&guest("node-b", Some("cluster-a"), "lxc", 100));
        assert_eq!(a, "cluster:cluster-a/lxc/100");
        assert_eq!(a, b);
    }

    #[test]
    fn canonical_falls_back_to_endpoint_for_standalone() {
        let c = ProxmoxUnitProvider::canonical(&guest("pve1", None, "vm", 200));
        assert_eq!(c, "endpoint:pve1/vm/200");
    }

    #[test]
    fn list_item_sets_datacenter_from_cluster() {
        let clustered =
            ProxmoxUnitProvider::list_item(&guest("node-a", Some("cluster-a"), "lxc", 100));
        assert_eq!(clustered.datacenter.as_deref(), Some("cluster-a"));
        // Standalone host → no datacenter grouping.
        let standalone = ProxmoxUnitProvider::list_item(&guest("pve1", None, "vm", 200));
        assert_eq!(standalone.datacenter, None);
    }

    #[test]
    fn manager_roundtrips_endpoint() {
        let id = UnitId {
            manager: manager_for("cluster-a"),
            kind: KIND_LXC.into(),
            id: "100".into(),
            name: "ct".into(),
        };
        assert_eq!(endpoint_of(&id).unwrap(), "cluster-a");
    }

    #[test]
    fn endpoint_of_rejects_foreign_manager() {
        let id = UnitId {
            manager: "docker@host".into(),
            kind: KIND_VM.into(),
            id: "1".into(),
            name: "x".into(),
        };
        assert!(endpoint_of(&id).is_err());
    }

    #[test]
    fn kind_parsing_accepts_aliases() {
        assert_eq!(kind_str(kind_from_str("vm").unwrap()), KIND_VM);
        assert_eq!(kind_str(kind_from_str("qemu").unwrap()), KIND_VM);
        assert_eq!(kind_str(kind_from_str("lxc").unwrap()), KIND_LXC);
        assert_eq!(kind_str(kind_from_str("container").unwrap()), KIND_LXC);
        assert!(kind_from_str("nope").is_err());
    }

    #[test]
    fn declarations_cover_both_kinds_with_five_verbs() {
        let decls = ProxmoxUnitProvider::new().declarations();
        assert_eq!(decls.len(), 2);
        for d in &decls {
            let verbs: Vec<_> = d.verbs.iter().map(|v| v.verb).collect();
            for want in [
                Verb::List,
                Verb::Detail,
                Verb::Update,
                Verb::Create,
                Verb::Delete,
            ] {
                assert!(verbs.contains(&want), "{} missing {want:?}", d.kind);
            }
        }
    }

    #[test]
    fn provision_action_declares_typed_schemas() {
        let decls = ProxmoxUnitProvider::new().declarations();
        let vm = decls.iter().find(|d| d.kind == KIND_VM).unwrap();
        let create = vm.verbs.iter().find(|v| v.verb == Verb::Create).unwrap();
        let provision = create
            .actions
            .iter()
            .find(|a| a.action == "provision")
            .unwrap();
        assert!(provision.payload_schema.is_some());
        assert!(provision.response_schema.is_some());
        let schema = serde_json::to_string(provision.payload_schema.as_ref().unwrap()).unwrap();
        assert!(schema.contains("endpoint"));
        assert!(schema.contains("ostemplate"));
        for field in [
            "rootfs_gb",
            "swap",
            "unprivileged",
            "features",
            "net",
            "nameserver",
            "searchdomain",
            "onboot",
            "startup",
            "timezone",
            "mounts",
            "hookscript",
            "ssh_public_keys",
            "bridge",
            "keyctl",
        ] {
            assert!(schema.contains(field), "schema missing {field}");
        }
    }

    #[test]
    fn guest_guard_flags_underprovisioned_live_guest() {
        // A 1-core / 256 MiB lxc is below the lxc floor (1 core / 512 MiB).
        let mut g = guest("n", None, "lxc", 100);
        g.maxcpu = Some(1.0);
        g.maxmem = Some(256 * 1024 * 1024);
        let violations = guest_guard(GuestKind::Lxc).check(&facts_of(&g));
        assert_eq!(violations.len(), 1, "only memory is under the floor");
        assert!(matches!(
            violations[0],
            GuardViolation::UnderMem { min: 512, .. }
        ));
        // Raise it above the floor → compliant.
        g.maxmem = Some(1024 * 1024 * 1024);
        assert!(guest_guard(GuestKind::Lxc).is_satisfied(&facts_of(&g)));
    }

    #[test]
    fn probed_lxc_is_held_to_the_guest_standard() {
        let mut g = guest("n", None, "lxc", 100);
        g.maxcpu = Some(2.0);
        g.maxmem = Some(1024 * 1024 * 1024);
        assert!(
            live_guard(GuestKind::Lxc, &g)
                .check(&facts_of(&g))
                .is_empty()
        );
        g.standard = Some(crate::guest_standard::StandardFacts {
            os: crate::guest_standard::Os::Debian,
            has_root_console: false,
            has_update_command: true,
            community_updater: false,
            legacy_backup_key: false,
            foreign_gate: false,
            console_drift: Vec::new(),
        });
        assert_eq!(
            live_guard(GuestKind::Lxc, &g).check(&facts_of(&g)),
            vec![GuardViolation::NoRootConsole]
        );
    }

    fn guest_update(
        payload: serde_json::Value,
        caller: Option<CallerIdentity>,
    ) -> Result<VerbOutcome> {
        let args = UpdateArgs {
            id: UnitId {
                manager: manager_for("pve"),
                kind: KIND_LXC.into(),
                id: "116".into(),
                name: String::new(),
            },
            action: ACTION_GUEST_UPDATE.into(),
            payload: Some(payload.to_string()),
            caller,
        };
        // Any capability (config, http, the lxc seams) panics: none may be reached.
        plugin_toolkit::capsink::with_cap_sink(
            Box::new(|cap: &str, raw: &str| panic!("reached capability {cap}: {raw}")),
            || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(ProxmoxUnitProvider::new().do_guest_update(&args))
            },
        )
    }

    #[test]
    fn update_action_without_execute_is_a_plan_that_touches_nothing() {
        let admin = CallerIdentity {
            user_id: "u".into(),
            username: "op".into(),
            role: "admin".into(),
            can_mutate: true,
        };
        let VerbOutcome::Item(item) = guest_update(json!({"updater": "apt"}), Some(admin)).unwrap()
        else {
            panic!()
        };
        let plan: serde_json::Value = serde_json::from_str(&item.payload).unwrap();
        assert_eq!(plan["dryRun"], json!(true), "{plan}");
    }

    #[test]
    fn update_action_with_execute_is_unsupported_before_any_capability() {
        let admin = CallerIdentity {
            user_id: "u".into(),
            username: "op".into(),
            role: "admin".into(),
            can_mutate: true,
        };
        let err = guest_update(json!({"execute": true}), Some(admin)).unwrap_err();
        assert!(
            err.to_string()
                .contains("unsupported: needs in-guest orca member"),
            "{err}"
        );
    }

    #[test]
    fn update_action_dry_run_needs_an_admin_caller() {
        let err = guest_update(json!({"updater": "apt"}), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("permission denied (ref "), "{err}");
        let reader = CallerIdentity {
            user_id: "u".into(),
            username: "op".into(),
            role: "read".into(),
            can_mutate: false,
        };
        let err = guest_update(json!({"updater": "apt"}), Some(reader))
            .unwrap_err()
            .to_string();
        assert!(err.contains("permission denied (ref "), "{err}");
    }

    #[test]
    fn update_action_execute_needs_an_admin_caller_before_any_lookup() {
        let err = guest_update(json!({"execute": true}), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("permission denied (ref "), "{err}");
        let reader = CallerIdentity {
            user_id: "u".into(),
            username: "op".into(),
            role: "read".into(),
            can_mutate: false,
        };
        let err = guest_update(json!({"execute": true}), Some(reader))
            .unwrap_err()
            .to_string();
        assert!(err.contains("permission denied (ref "), "{err}");
    }

    fn refused<F: std::future::Future<Output = Result<VerbOutcome>>>(fut: F) -> String {
        plugin_toolkit::capsink::with_cap_sink(
            Box::new(|cap: &str, raw: &str| panic!("reached capability {cap}: {raw}")),
            || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(fut)
            },
        )
        .unwrap_err()
        .to_string()
    }

    fn unit_id() -> UnitId {
        UnitId {
            manager: manager_for("pve"),
            kind: KIND_LXC.into(),
            id: "116".into(),
            name: String::new(),
        }
    }

    fn non_admins() -> [(Option<CallerIdentity>, &'static str); 2] {
        let reader = CallerIdentity {
            user_id: "u".into(),
            username: "op".into(),
            role: "read".into(),
            can_mutate: false,
        };
        [
            (None, "permission denied (ref "),
            (Some(reader), "permission denied (ref "),
        ]
    }

    #[test]
    fn unit_update_actions_need_an_admin_caller() {
        let p = ProxmoxUnitProvider::new();
        for (action, payload) in [
            ("start", None),
            (ACTION_BACKUP, Some(r#"{"storage":"local"}"#)),
            (ACTION_RESTORE, Some(r#"{"from":{"locator":"x"}}"#)),
        ] {
            for (caller, want) in non_admins() {
                let err = refused(p.do_update(UpdateArgs {
                    id: unit_id(),
                    action: action.into(),
                    payload: payload.map(str::to_string),
                    caller,
                }));
                assert!(err.contains(want), "{action}: {err}");
            }
        }
    }

    #[test]
    fn only_the_callerless_empty_backup_is_the_pre_mutation_guard() {
        let args = |payload: Option<&str>, caller: Option<CallerIdentity>| UpdateArgs {
            id: unit_id(),
            action: ACTION_BACKUP.into(),
            payload: payload.map(str::to_string),
            caller,
        };
        assert!(ProxmoxUnitProvider::is_pre_mutation_guard_backup(&args(
            None, None
        )));
        assert!(ProxmoxUnitProvider::is_pre_mutation_guard_backup(&args(
            Some(""),
            None
        )));
        assert!(!ProxmoxUnitProvider::is_pre_mutation_guard_backup(&args(
            Some("{}"),
            None
        )));
        let [_, (reader, _)] = non_admins();
        assert!(!ProxmoxUnitProvider::is_pre_mutation_guard_backup(&args(
            None, reader
        )));
    }

    #[test]
    fn unit_upsert_and_delete_need_an_admin_caller() {
        let p = ProxmoxUnitProvider::new();
        for (caller, want) in non_admins() {
            let err = refused(p.do_upsert(UpsertArgs {
                id: unit_id(),
                action: "set".into(),
                payload: Some(r#"{"endpoint":"pve","kind":"lxc"}"#.into()),
                caller: caller.clone(),
            }));
            assert!(err.contains(want), "upsert: {err}");
            let err = refused(p.do_delete(DeleteArgs {
                id: unit_id(),
                caller,
            }));
            assert!(err.contains(want), "delete: {err}");
        }
    }

    #[test]
    fn update_action_is_declared_for_lxc_only() {
        let decls = ProxmoxUnitProvider::new().declarations();
        let has = |kind: &str| {
            decls
                .iter()
                .find(|d| d.kind == kind)
                .unwrap()
                .verbs
                .iter()
                .find(|v| v.verb == Verb::Update)
                .unwrap()
                .actions
                .iter()
                .any(|a| a.action == ACTION_GUEST_UPDATE)
        };
        assert!(has(KIND_LXC));
        assert!(!has(KIND_VM));
    }

    const DOCKER_HOST_LXC: &str = r#"{
        "endpoint":"e","node":"thor","kind":"lxc",
        "ostemplate":"local:vztmpl/alpine-3.23-default_20250101_amd64.tar.xz",
        "name":"vidar","cores":4,"memory":4096,"swap":1024,
        "storage":"local-lvm","rootfs_gb":16,"unprivileged":true,
        "features":{"nesting":true,"keyctl":true},
        "net":[{"bridge":"vmbr0","ip":"10.0.0.50/24","gw":"10.0.0.1",
                "hwaddr":"BC:24:11:00:00:01","ip6":"auto"}],
        "nameserver":"10.0.0.201 10.0.0.1","searchdomain":"scottkey.me",
        "onboot":true,"startup":{"order":4,"up":30},
        "timezone":"America/Denver",
        "mounts":[{"volume":"/mnt/data","mp":"/data","backup":false}],
        "hookscript":"local:snippets/hook.sh",
        "ssh_public_keys":"ssh-ed25519 AAAA test"
    }"#;

    #[test]
    fn provision_payload_parses_docker_host_lxc_fields() {
        let p: ProvisionPayload = serde_json::from_str(DOCKER_HOST_LXC).unwrap();
        assert_eq!(p.rootfs_gb, Some(16));
        assert_eq!(p.swap, Some(1024));
        assert_eq!(p.unprivileged, Some(true));
        let f = p.features.as_ref().unwrap();
        assert_eq!(
            (f.nesting, f.keyctl, f.fuse),
            (Some(true), Some(true), None)
        );
        assert_eq!(p.net.len(), 1);
        assert_eq!(p.net[0].bridge, "vmbr0");
        assert_eq!(p.net[0].hwaddr.as_deref(), Some("BC:24:11:00:00:01"));
        assert_eq!(p.nameserver.as_deref(), Some("10.0.0.201 10.0.0.1"));
        assert_eq!(p.searchdomain.as_deref(), Some("scottkey.me"));
        assert_eq!(p.onboot, Some(true));
        let s = p.startup.as_ref().unwrap();
        assert_eq!((s.order, s.up, s.down), (Some(4), Some(30), None));
        assert_eq!(p.timezone.as_deref(), Some("America/Denver"));
        assert_eq!(p.mounts[0].mp, "/data");
        assert_eq!(p.hookscript.as_deref(), Some("local:snippets/hook.sh"));
        assert_eq!(p.ssh_public_keys.as_deref(), Some("ssh-ed25519 AAAA test"));
    }

    #[test]
    fn create_body_renders_docker_host_lxc_property_strings() {
        let p: ProvisionPayload = serde_json::from_str(DOCKER_HOST_LXC).unwrap();
        let body = create_body(&p, GuestKind::Lxc, 120, &test_bind).unwrap();
        let pairs: std::collections::BTreeMap<String, String> =
            crate::backup::form_pairs(&body, &[]).into_iter().collect();
        let want = [
            ("hostname", "vidar"),
            ("rootfs", "local-lvm:16"),
            ("swap", "1024"),
            ("unprivileged", "1"),
            ("features", "keyctl=1,nesting=1"),
            (
                "net0",
                "name=eth0,bridge=vmbr0,gw=10.0.0.1,hwaddr=BC:24:11:00:00:01,ip=10.0.0.50/24,ip6=auto",
            ),
            ("nameserver", "10.0.0.201 10.0.0.1"),
            ("searchdomain", "scottkey.me"),
            ("onboot", "1"),
            ("startup", "order=4,up=30"),
            ("timezone", "America/Denver"),
            ("mp0", "/mnt/data,mp=/data,backup=0"),
            ("hookscript", "local:snippets/hook.sh"),
            ("ssh-public-keys", "ssh-ed25519 AAAA test"),
        ];
        for (k, v) in want {
            assert_eq!(pairs.get(k).map(String::as_str), Some(v), "{k}");
        }
        assert_body_in_surface(CREATE_LXC_OP, &body);
    }

    fn test_bind(src: &pve::AbsPath) -> Result<pve::BindSource, String> {
        let roots = pve::BindRoots::parse("/mnt/data /srv").unwrap();
        pve::check_bind_source(
            &pve::ResolvedBind::resolved_to(src.as_str(), src.as_str()),
            &roots,
        )
    }

    #[test]
    fn create_body_refuses_host_binds_the_check_refuses() {
        let p: ProvisionPayload = serde_json::from_str(DOCKER_HOST_LXC).unwrap();
        let refuse = |_: &pve::AbsPath| -> Result<pve::BindSource, String> {
            Err("endpoint 'e' has no bind_roots".into())
        };
        let e = create_body(&p, GuestKind::Lxc, 120, &refuse).unwrap_err();
        assert!(format!("{e:#}").contains("no bind_roots"), "{e:#}");
    }

    #[test]
    fn create_body_refuses_injected_fields() {
        let base: serde_json::Value = serde_json::from_str(DOCKER_HOST_LXC).unwrap();
        for (path, bad) in [
            ("/name", json!("vidar\nhookscript: x")),
            ("/name", json!("vidar;rm -rf /")),
            ("/ostemplate", json!("local:../../etc/shadow")),
            ("/storage", json!("local-lvm,size=1")),
            ("/hookscript", json!("local:snippets/x.sh,evil=1")),
            ("/timezone", json!("../../etc/passwd")),
            ("/nameserver", json!("10.0.0.1;rm")),
            ("/searchdomain", json!("scottkey.me,evil")),
            ("/ssh_public_keys", json!("ssh-ed25519 AAAA\u{202e}x")),
            ("/password", json!("pw\nx")),
            ("/features/mount", json!("nfs;rm -rf")),
            ("/net/0/bridge", json!("vmbr0,hwaddr=AA:BB:CC:DD:EE:FF")),
            ("/net/0/ip", json!("10.0.0.50/24,gw=1.2.3.4")),
            ("/net/0/tag", json!(70000)),
            ("/mounts/0/volume", json!("/etc")),
            ("/mounts/0/volume", json!("/srv/a,mp=/x")),
            ("/mounts/0/mp", json!("/data,ro=0")),
        ] {
            let mut v = base.clone();
            let (parent, leaf) = path.rsplit_once('/').unwrap();
            v.pointer_mut(parent)
                .and_then(serde_json::Value::as_object_mut)
                .unwrap()
                .insert(leaf.to_string(), bad.clone());
            let p: ProvisionPayload = serde_json::from_value(v).unwrap();
            assert!(
                create_body(&p, GuestKind::Lxc, 120, &test_bind).is_err(),
                "{path}={bad}"
            );
        }
        let mut vm = base.clone();
        vm["kind"] = json!("vm");
        vm["iso"] = json!("local:iso/x.iso,media=disk");
        let p: ProvisionPayload = serde_json::from_value(vm).unwrap();
        assert!(create_body(&p, GuestKind::Qemu, 120, &test_bind).is_err());
    }

    fn assert_body_in_surface(op: &str, body: &serde_json::Map<String, serde_json::Value>) {
        let surface: serde_json::Value = serde_json::from_slice(crate::API_SURFACE).unwrap();
        let op = surface["ops"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tool"] == op)
            .unwrap();
        let props = op["params"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["in"] == "body")
            .unwrap()["schema"]["properties"]
            .as_object()
            .unwrap();
        for key in body.keys() {
            let stem = key.trim_end_matches(|c: char| c.is_ascii_digit());
            let indexed = format!("{stem}[n]");
            assert!(
                props.contains_key(key) || (stem != key && props.contains_key(&indexed)),
                "{key} is not a field of {}",
                op["tool"]
            );
        }
    }

    #[test]
    fn root_only_lxc_settings_leave_the_create_body() {
        let base = || -> ProvisionPayload {
            serde_json::from_str(
                r#"{"endpoint":"e","node":"n","kind":"lxc","ostemplate":"local:vztmpl/t.tar.zst"}"#,
            )
            .unwrap()
        };
        let taken = |p: &ProvisionPayload| {
            let mut body = create_body(p, GuestKind::Lxc, 140, &test_bind).unwrap();
            let needed = needs_root(&body);
            let t = take_root_only(&mut body);
            assert_eq!(needed, !t.is_empty() || body.contains_key("hookscript"));
            (body, t)
        };
        assert!(taken(&base()).1.is_empty());
        let mut p = base();
        p.features = Some(LxcFeatures {
            nesting: Some(true),
            ..Default::default()
        });
        assert!(taken(&p).1.is_empty());
        p.features.as_mut().unwrap().keyctl = Some(true);
        let (body, t) = taken(&p);
        assert_eq!(body["features"], "nesting=1");
        assert_eq!(
            t,
            vec![("features".to_string(), "keyctl=1,nesting=1".to_string())]
        );
        let mut p = base();
        p.hookscript = Some("local:snippets/h.sh".into());
        let (body, t) = taken(&p);
        assert!(body.get("hookscript").is_some());
        assert!(t.is_empty());
        let mut p = base();
        p.mounts = vec![LxcMount {
            volume: "local-lvm:8".into(),
            mp: "/data".into(),
            ..Default::default()
        }];
        assert!(taken(&p).1.is_empty());
        p.mounts[0].volume = "/mnt/data".into();
        let (body, t) = taken(&p);
        assert!(body.get("mp0").is_none());
        assert_eq!(t[0].0, "mp0");
        let steps = crate::remediation::root_only_steps("e", true, "140", &t);
        assert!(
            steps["steps"][0]["command"]
                .as_str()
                .unwrap()
                .starts_with("sudo /usr/sbin/pct set 140 --mp0 '/mnt/data")
        );
    }

    #[test]
    fn create_labels_tag_and_describe_every_new_guest() {
        let p: ProvisionPayload = serde_json::from_str(
            r#"{"endpoint":"pve","node":"n","kind":"lxc","ostemplate":"t","name":"jellyfin","stack":"media","tags":["unit-jf"]}"#,
        )
        .unwrap();
        let m = create_labels(&p, GuestKind::Lxc, 130, Some("asgard"));
        assert_eq!(m["tags"], "lxc;media;orca-managed;stack-media;unit-jf");
        let d = m["description"].as_str().unwrap();
        assert!(d.contains("**jellyfin**: jellyfin (media)"), "{d}");
        assert!(d.contains("`cluster:asgard/lxc/130`"), "{d}");
        let p: ProvisionPayload = serde_json::from_str(
            r#"{"endpoint":"pve","node":"n","kind":"vm","role":"ai","service":"Ollama"}"#,
        )
        .unwrap();
        let m = create_labels(&p, GuestKind::Qemu, 131, None);
        assert_eq!(m["tags"], "vm;ai;orca-managed");
        assert!(
            m["description"]
                .as_str()
                .unwrap()
                .contains("**vm-131**: Ollama")
        );
    }

    #[test]
    fn upid_of_rejects_non_string_data() {
        assert_eq!(
            upid_of(json!("UPID:thor:1:2:3:vzcreate:120:root@pam:")).unwrap(),
            "UPID:thor:1:2:3:vzcreate:120:root@pam:"
        );
        assert!(upid_of(json!(null)).is_err());
        assert!(upid_of(json!({})).is_err());
        assert!(upid_of(json!(7)).is_err());
    }

    #[test]
    fn create_body_omits_unset_lxc_fields() {
        let p: ProvisionPayload = serde_json::from_str(
            r#"{"endpoint":"e","node":"n","kind":"lxc","ostemplate":"local:vztmpl/x.tar.zst"}"#,
        )
        .unwrap();
        let body = create_body(&p, GuestKind::Lxc, 120, &test_bind).unwrap();
        let mut keys: Vec<&str> = body.keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(keys, ["ostemplate", "vmid"]);
    }

    #[test]
    fn create_body_rootfs_gb_requires_storage() {
        let p: ProvisionPayload = serde_json::from_str(
            r#"{"endpoint":"e","node":"n","kind":"lxc","ostemplate":"t","rootfs_gb":8}"#,
        )
        .unwrap();
        assert!(create_body(&p, GuestKind::Lxc, 120, &test_bind).is_err());
    }

    #[test]
    fn provision_facts_convert_cores_and_memory() {
        let p: ProvisionPayload = serde_json::from_str(
            r#"{"endpoint":"e","node":"n","kind":"vm","cores":4,"memory":8192}"#,
        )
        .unwrap();
        let f = facts_of_provision(&p);
        assert_eq!(f.cpu, Some(4));
        assert_eq!(f.mem_mb, Some(8192));
        // A 4-core / 8 GiB vm clears the vm floor (1 core / 1 GiB).
        assert!(guest_guard(GuestKind::Qemu).is_satisfied(&f));
    }

    #[test]
    fn backup_action_is_declared_with_typed_schemas() {
        let decls = ProxmoxUnitProvider::new().declarations();
        for kind in [KIND_VM, KIND_LXC] {
            let d = decls.iter().find(|d| d.kind == kind).unwrap();
            let update = d.verbs.iter().find(|v| v.verb == Verb::Update).unwrap();
            let backup = update
                .actions
                .iter()
                .find(|a| a.action == ACTION_BACKUP)
                .unwrap_or_else(|| panic!("{kind} missing backup action"));
            assert!(backup.payload_schema.is_some());
            assert!(backup.response_schema.is_some());
        }
    }

    #[test]
    fn restore_action_is_declared_with_payload_schema() {
        let decls = ProxmoxUnitProvider::new().declarations();
        for kind in [KIND_VM, KIND_LXC] {
            let d = decls.iter().find(|d| d.kind == kind).unwrap();
            let update = d.verbs.iter().find(|v| v.verb == Verb::Update).unwrap();
            let restore = update
                .actions
                .iter()
                .find(|a| a.action == ACTION_RESTORE)
                .unwrap_or_else(|| panic!("{kind} missing restore action"));
            assert!(restore.payload_schema.is_some());
        }
    }

    #[test]
    fn parse_archive_line_extracts_path() {
        let line = "INFO: creating vzdump archive '/mnt/pve/backup/dump/vzdump-lxc-100-2026_07_11.tar.zst'";
        assert_eq!(
            parse_archive_line(line).as_deref(),
            Some("/mnt/pve/backup/dump/vzdump-lxc-100-2026_07_11.tar.zst")
        );
        // Unrelated log lines yield nothing.
        assert!(parse_archive_line("INFO: starting new backup job").is_none());
        // A malformed line with an opening quote but no close yields nothing.
        assert!(parse_archive_line("creating archive 'unterminated").is_none());
    }

    #[test]
    fn restore_payload_round_trips() {
        let raw = r#"{"from":{"locator":"/mnt/pve/backup/dump/vzdump-lxc-100.tar.zst","manager":"proxmox@a","timestamp":1}}"#;
        let p: RestorePayload = serde_json::from_str(raw).unwrap();
        assert_eq!(
            p.from.locator,
            "/mnt/pve/backup/dump/vzdump-lxc-100.tar.zst"
        );
        assert!(p.component.is_none());
    }

    #[test]
    fn backup_payload_defaults_are_all_none() {
        let p = BackupPayload::default();
        assert!(p.storage.is_none() && p.mode.is_none() && p.notes.is_none());
        // Empty JSON (what the guard dispatches) parses to the defaults.
        let p2: BackupPayload = serde_json::from_str("{}").unwrap();
        assert!(p2.storage.is_none());
    }

    #[test]
    fn provision_payload_parses_lxc() {
        let p: ProvisionPayload = serde_json::from_str(
            r#"{"endpoint":"lab","node":"pve1","kind":"lxc","ostemplate":"local:vztmpl/debian.tar.zst","cores":2,"memory":1024}"#,
        )
        .unwrap();
        assert_eq!(p.endpoint, "lab");
        assert_eq!(p.cores, Some(2));
        assert_eq!(p.ostemplate.as_deref(), Some("local:vztmpl/debian.tar.zst"));
    }

    #[test]
    fn qemu_create_body_enables_the_guest_agent() {
        let p: ProvisionPayload = serde_json::from_str(
            r#"{"endpoint":"lab","node":"pve1","kind":"vm","iso":"local:iso/debian.iso"}"#,
        )
        .unwrap();
        let body = create_body(&p, GuestKind::Qemu, 120, &test_bind).unwrap();
        assert_eq!(body["agent"], json!("enabled=1"));
        assert_body_in_surface(CREATE_QEMU_OP, &body);
    }

    #[test]
    fn lxc_create_body_has_no_agent_field() {
        let p: ProvisionPayload = serde_json::from_str(
            r#"{"endpoint":"lab","node":"pve1","kind":"lxc","ostemplate":"local:vztmpl/debian.tar.zst"}"#,
        )
        .unwrap();
        let body = create_body(&p, GuestKind::Lxc, 121, &test_bind).unwrap();
        assert!(!body.contains_key("agent"));
    }
}
