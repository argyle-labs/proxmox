//! `proxmox.guest.unprivileged` — convert a privileged LXC to unprivileged
//! through PVE's own path: stop, back up the stopped CT, restore the archive
//! with `unprivileged=1` (PVE shifts rootfs and volume ownership during the
//! restore), check the restored config, start, check it runs. Any failure
//! after the backup restores the original archive.
//!
//! What PVE's restore cannot do is planned and must be accepted item by item:
//! a custom `lxc.idmap`, and every raw `lxc.*` key that is not known to be
//! safe, which the restore carries over unchanged. Changing them waits on
//! orca's root host seam (orca#762).

use std::collections::BTreeMap;

use plugin_toolkit::contract::plan::PlannedChange;
use plugin_toolkit::prelude::*;

use crate::execute::Change;
use crate::pve_config::{AbsPath, LxcConfig, MountPoint, MountSource, PveStr, StorageId, VolumeId};

/// The baldur/freyr mapping: container uid 99 and gid 100 pass through to the
/// host, everything else shifts by 100000.
pub const FLEET_IDMAP: &[&str] = &[
    "u 0 100000 99",
    "u 99 99 1",
    "u 100 100100 65436",
    "g 0 100000 100",
    "g 100 100 1",
    "g 101 100101 65435",
];

/// What PVE applies to an unprivileged CT with no `lxc.idmap`.
pub const PVE_DEFAULT_IDMAP: &[&str] = &["u 0 100000 65536", "g 0 100000 65536"];

/// Raw keys that mean the same thing in an unprivileged CT.
const SAFE_RAW_KEYS: &[&str] = &["lxc.cgroup.cpuset.cpus", "lxc.cgroup2.cpuset.cpus"];

const ROOT_SEAM: &str = "orca#762 root host seam";
const RECOVERY_ATTEMPTS: usize = 3;

/// One idmap line, `u|g <container start> <host start> <count>`.
fn check_idmap_line(line: &str) -> Result<()> {
    let f: Vec<&str> = line.split_whitespace().collect();
    let [kind, ct, host, count] = f.as_slice() else {
        bail!("idmap '{line}' is not `u|g <ct> <host> <count>`");
    };
    if !matches!(*kind, "u" | "g") {
        bail!("idmap '{line}' must start with u or g");
    }
    let n = |s: &str| {
        s.parse::<u32>()
            .map_err(|_| anyhow!("idmap '{line}': '{s}' is not a number"))
    };
    let (ct, host, count) = (n(ct)?, n(host)?, n(count)?);
    if count == 0 || ct.checked_add(count).is_none() || host.checked_add(count).is_none() {
        bail!("idmap '{line}': empty or overflowing range");
    }
    Ok(())
}

/// A host bind and what the conversion does with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct HostBind {
    pub key: String,
    pub source: String,
    pub target: String,
    /// Why the endpoint's bind roots refuse it, when they do.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
}

/// A `devN` passthrough.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DevicePassthrough {
    pub key: String,
    pub value: String,
    pub note: String,
}

/// A raw `lxc.*` line in the current config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RawKey {
    pub key: String,
    pub value: String,
    pub safe: bool,
}

/// Something the conversion leaves in place that only the operator can
/// accept, named by `item` (`lxc.apparmor.profile`, `mp0`, …).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Gap {
    pub item: String,
    pub why: String,
}

/// The `lxc.*`, `rootfs`, `mpN` and `devN` lines the restored config must
/// carry. Volumes are compared as [`restore_spec`]s: a restore allocates new
/// volumes, so the volume name may change but the storage and size must not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Carried {
    pub lxc: Vec<(String, String)>,
    pub rootfs: Option<String>,
    pub mp: BTreeMap<u16, String>,
    pub dev: BTreeMap<u16, String>,
}

/// A GiB count for a PVE size (`8G`, `512M`, bare bytes), as PVE's
/// `storage:<GiB>` allocation syntax takes it. Rounded up to a whole MiB,
/// since PVE truncates the allocation to whole MiB and the volume must never
/// come back smaller; a MiB count over 1024 is an exact binary fraction.
fn size_gib(size: &str) -> Option<String> {
    let (digits, unit) = match size.as_bytes().last()? {
        b'K' => (&size[..size.len() - 1], 2f64.powi(10)),
        b'M' => (&size[..size.len() - 1], 2f64.powi(20)),
        b'G' => (&size[..size.len() - 1], 2f64.powi(30)),
        b'T' => (&size[..size.len() - 1], 2f64.powi(40)),
        _ => (size, 1.0),
    };
    let mib = (digits.parse::<f64>().ok()? * unit / 2f64.powi(20)).ceil();
    (mib > 0.0 && mib.is_finite()).then(|| (mib / 1024.0).to_string())
}

/// The mount as the restore recreates it: a volume becomes `storage:<GiB>` on
/// its own storage, since without an explicit mount PVE restores every volume
/// onto one storage; a host path stays as it is.
pub fn restore_spec(m: &MountPoint) -> Result<String, String> {
    let MountSource::Volume(v) = &m.volume else {
        return Ok(m.render());
    };
    let gib = m
        .size
        .as_ref()
        .and_then(|s| size_gib(s.as_str()))
        .ok_or_else(|| format!("volume {} has no usable size", v.render()))?;
    let mut spec = m.clone();
    spec.volume = MountSource::Volume(
        VolumeId::parse_str(&format!("{}:{gib}", v.storage()))
            .map_err(|why| format!("volume {}: {why}", v.render()))?,
    );
    spec.size = None;
    Ok(spec.render())
}

impl Carried {
    pub fn of(cfg: &LxcConfig) -> Self {
        let spec = |m: &MountPoint| restore_spec(m).unwrap_or_else(|_| m.render());
        Self {
            rootfs: cfg.rootfs.as_ref().map(spec),
            lxc: cfg
                .lxc
                .iter()
                .flat_map(|r| r.0.iter())
                .map(|(k, v)| (k.as_str().to_string(), v.as_str().to_string()))
                .collect(),
            mp: cfg.mp.iter().map(|(i, m)| (*i, spec(m))).collect(),
            dev: cfg.dev.iter().map(|(i, d)| (*i, d.render())).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct UnprivilegedPlan {
    pub vmid: u64,
    pub node: String,
    /// The config digest the plan was made from; execution refuses if it moved.
    pub digest: Option<String>,
    pub already_unprivileged: bool,
    pub target_idmap: Vec<String>,
    /// The idmap the restore applies.
    pub applied_idmap: Vec<String>,
    /// Set when the restore cannot apply `target_idmap`; accepted with
    /// `acceptIdmapGap`.
    pub idmap_gap: Option<String>,
    /// Each accepted only by naming its `item` in `acceptDangerous`.
    pub dangerous: Vec<Gap>,
    pub features: String,
    pub features_dropped: Vec<String>,
    pub devices: Vec<DevicePassthrough>,
    pub host_binds: Vec<HostBind>,
    pub raw_keys: Vec<RawKey>,
    pub carried: Carried,
    /// The `rootfs` and `mpN` the restore passes, each volume on its own storage.
    pub restore_mounts: Vec<(String, String)>,
    pub steps: Vec<String>,
    /// sha256 of everything above; execution must echo it as `planDigest`,
    /// so an accepted item covers exactly the value the dry run showed.
    pub plan_digest: String,
}

fn raw_key_gap(key: &str, value: &str) -> Option<String> {
    if SAFE_RAW_KEYS.contains(&key) {
        return None;
    }
    let v = value.trim();
    Some(match key {
        "lxc.apparmor.profile" => {
            format!("AppArmor stays '{v}' instead of PVE's generated profile ({ROOT_SEAM})")
        }
        "lxc.seccomp.profile" => {
            format!("seccomp stays '{v}' instead of PVE's default ({ROOT_SEAM})")
        }
        "lxc.idmap" => format!("the existing idmap '{v}' is carried over ({ROOT_SEAM})"),
        k => format!("{k} is carried into the unprivileged CT unchanged ({ROOT_SEAM})"),
    })
}

/// The conversion of `cfg` to unprivileged with `idmap` as the wanted mapping;
/// `bind_check` says whether a host bind passes the endpoint's bind roots.
pub fn plan(
    vmid: u64,
    node: &str,
    cfg: &LxcConfig,
    idmap: &[String],
    bind_check: &dyn Fn(&AbsPath) -> Result<(), String>,
) -> Result<UnprivilegedPlan> {
    cfg.require_fully_typed(&format!("CT {vmid}"))?;
    if cfg.digest.is_none() {
        bail!("CT {vmid} config has no digest; refusing to plan without one");
    }
    let already_unprivileged = cfg.unprivileged == Some(true);
    let restore_mounts = restore_mounts(vmid, cfg)?;
    let applied: Vec<String> = PVE_DEFAULT_IDMAP.iter().map(|s| s.to_string()).collect();
    let idmap_gap = (idmap != applied.as_slice()).then(|| {
        format!(
            "the restore applies PVE's default idmap [{}], not [{}] ({ROOT_SEAM}, plus \
             matching /etc/subuid and /etc/subgid entries); files on host binds owned by \
             ids outside the default read as nobody",
            applied.join("; "),
            idmap.join("; ")
        )
    });
    let mut features = cfg.features.clone().unwrap_or_default();
    let mut features_dropped = Vec::new();
    if let Some(m) = features.mount.take() {
        features_dropped.push(format!("mount={}", m.render()));
    }
    let mut dangerous = Vec::new();
    let host_binds: Vec<HostBind> = cfg
        .mp
        .iter()
        .filter_map(|(i, m)| match &m.volume {
            MountSource::Path(p) if p.is_device() => {
                dangerous.push(Gap {
                    item: format!("mp{i}"),
                    why: format!("device bind {p} is carried over unchecked by the bind roots"),
                });
                None
            }
            MountSource::Path(p) => Some(HostBind {
                key: format!("mp{i}"),
                source: p.to_string(),
                target: m.mp.as_ref().map(|t| t.to_string()).unwrap_or_default(),
                refused: bind_check(p).err(),
            }),
            _ => None,
        })
        .collect();
    for b in &host_binds {
        if let Some(why) = &b.refused {
            dangerous.push(Gap {
                item: b.key.clone(),
                why: format!("host bind {} is carried over but refused: {why}", b.source),
            });
        }
    }
    let devices = cfg
        .dev
        .iter()
        .map(|(i, d)| DevicePassthrough {
            key: format!("dev{i}"),
            value: d.render(),
            note: "kept; a gid= option must name a gid the idmap maps".into(),
        })
        .collect();
    let raw_keys: Vec<RawKey> = cfg
        .lxc
        .iter()
        .flat_map(|r| r.0.iter())
        .map(|(k, v)| {
            let gap = raw_key_gap(k.as_str(), v.as_str());
            if let Some(why) = &gap {
                dangerous.push(Gap {
                    item: k.as_str().to_string(),
                    why: why.clone(),
                });
            }
            RawKey {
                key: k.as_str().to_string(),
                value: v.as_str().to_string(),
                safe: gap.is_none(),
            }
        })
        .collect();
    let steps = if already_unprivileged {
        Vec::new()
    } else {
        vec![
            format!("stop CT {vmid} and wait for it to stop"),
            "refuse if the config changed since this plan".into(),
            format!("back up the stopped CT {vmid}; refuse if it fails"),
            "mark the archive protected until the conversion ends".into(),
            format!(
                "restore CT {vmid} from it with unprivileged=1, features={}, each volume on its own storage",
                features.render()
            ),
            "refuse unless the restored lxc.*, rootfs, mpN and devN match the plan".into(),
            format!("start CT {vmid} and wait for it to run"),
            "leave the CT in the power state it started in".into(),
            "on any failure after the backup, stop the CT, restore the original archive and check it matches the original".into(),
        ]
    };
    let mut plan = UnprivilegedPlan {
        vmid,
        node: node.to_string(),
        digest: cfg.digest.as_ref().map(PveStr::render),
        already_unprivileged,
        target_idmap: idmap.to_vec(),
        applied_idmap: applied,
        idmap_gap,
        dangerous,
        features: features.render(),
        features_dropped,
        devices,
        host_binds,
        raw_keys,
        carried: Carried::of(cfg),
        restore_mounts,
        steps,
        plan_digest: String::new(),
    };
    plan.plan_digest = plugin_toolkit::hash::sha256_hex(&serde_json::to_vec(&plan)?);
    Ok(plan)
}

/// The `rootfs` and `mpN` mounts the restore recreates; refused when a volume
/// cannot be mapped back onto its own storage.
fn restore_mounts(vmid: u64, cfg: &LxcConfig) -> Result<Vec<(String, String)>> {
    let rootfs = cfg
        .rootfs
        .as_ref()
        .filter(|m| matches!(m.volume, MountSource::Volume(_)))
        .ok_or_else(|| anyhow!("CT {vmid} rootfs is not a storage volume"))?;
    std::iter::once(("rootfs".to_string(), rootfs))
        .chain(cfg.mp.iter().map(|(i, m)| (format!("mp{i}"), m)))
        .map(|(k, m)| {
            restore_spec(m)
                .map(|spec| (k.clone(), spec))
                .map_err(|why| anyhow!("CT {vmid} {k}: cannot restore it in place: {why}"))
        })
        .collect()
}

/// Refused unless every gap in `plan` is accepted: the idmap gap by flag,
/// each dangerous item by name.
pub fn check_accepted(
    plan: &UnprivilegedPlan,
    plan_digest: Option<&str>,
    idmap_gap: bool,
    dangerous: &[String],
) -> Result<()> {
    if plan_digest != Some(plan.plan_digest.as_str()) {
        bail!(
            "CT {} plan is now {}; dry-run again and pass that as planDigest",
            plan.vmid,
            plan.plan_digest
        );
    }
    if let Some(gap) = &plan.idmap_gap
        && !idmap_gap
    {
        bail!("{gap}; pass acceptIdmapGap to convert anyway");
    }
    let open: Vec<&Gap> = plan
        .dangerous
        .iter()
        .filter(|g| !dangerous.contains(&g.item))
        .collect();
    if !open.is_empty() {
        let list: Vec<String> = open
            .iter()
            .map(|g| format!("{}: {}", g.item, g.why))
            .collect();
        bail!(
            "CT {} conversion leaves dangerous items: {}; name each in acceptDangerous to convert anyway",
            plan.vmid,
            list.join("; ")
        );
    }
    Ok(())
}

/// A vzdump archive: the path a restore reads and the volume id it is stored as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Archive {
    pub path: String,
    pub volid: String,
}

/// The PVE calls a conversion makes.
pub(crate) trait ConvertIo {
    /// Whether the CT runs now.
    async fn is_running(&self) -> Result<bool>;
    /// Ask the CT to stop; a stopped CT is left alone.
    async fn stop(&self) -> Result<()>;
    /// Whether the CT reports stopped within the wait.
    async fn stopped(&self) -> Result<bool>;
    async fn digest(&self) -> Result<Option<String>>;
    async fn backup(&self) -> Result<Archive>;
    async fn protect(&self, volid: &str, on: bool) -> Result<()>;
    async fn protected(&self, volid: &str) -> Result<bool>;
    /// Restore `archive` over the CT; `convert` carries the unprivileged
    /// `features`, `None` restores the archive as it was.
    async fn restore(&self, archive: &str, convert: Option<&str>) -> Result<()>;
    async fn config(&self) -> Result<LxcConfig>;
    async fn start(&self) -> Result<()>;
    /// Whether the CT reports running within the wait.
    async fn running(&self) -> Result<bool>;
}

fn audit(caller: &str, vmid: u64, step: &str, outcome: &str) {
    tracing::info!(target: "audit", provider = "proxmox", caller, vmid, step, outcome, "guest.unprivileged");
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct UnprivilegedApplied {
    pub vmid: u64,
    pub backup: String,
    pub accepted: Vec<Gap>,
    /// Set when the archive could not be unprotected afterwards.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// What differs between the restored config and the plan, if anything.
fn restored_mismatch(plan: &UnprivilegedPlan, after: &LxcConfig) -> Option<String> {
    if let Err(e) = after.require_fully_typed("the restored CT") {
        return Some(format!("{e:#}"));
    }
    if after.unprivileged != Some(true) {
        return Some("the restored CT is not unprivileged".into());
    }
    let got = Carried::of(after);
    carried_mismatch(&plan.carried, &got)
}

fn carried_mismatch(want: &Carried, got: &Carried) -> Option<String> {
    let mut diffs = Vec::new();
    if got.lxc != want.lxc {
        diffs.push("lxc.* lines");
    }
    if got.rootfs != want.rootfs {
        diffs.push("rootfs");
    }
    if got.mp != want.mp {
        diffs.push("mpN mounts");
    }
    if got.dev != want.dev {
        diffs.push("devN devices");
    }
    (!diffs.is_empty()).then(|| format!("the restored config differs in {}", diffs.join(", ")))
}

/// Put the CT back in the power state it started in.
async fn settle<I: ConvertIo>(io: &I, caller: &str, vmid: u64, was_running: bool) -> Result<()> {
    let outcome = if was_running {
        io.start().await.map(|()| "started")
    } else {
        match io.stop().await {
            Ok(()) if io.stopped().await? => Ok("stopped"),
            Ok(()) => Err(anyhow!("CT {vmid} did not stop")),
            Err(e) => Err(e),
        }
    };
    audit(
        caller,
        vmid,
        "power",
        &match &outcome {
            Ok(s) => format!("{s}, as it was"),
            Err(e) => format!("restoring the power state failed: {e:#}"),
        },
    );
    outcome.map(drop)
}

/// Stop the CT, restore `archive` over it retrying the restore, check it
/// carries `want` again, then put the power state back.
async fn recover<I: ConvertIo>(
    io: &I,
    caller: &str,
    vmid: u64,
    archive: &Archive,
    want: &Carried,
    was_running: bool,
) -> Result<()> {
    io.stop().await?;
    if !io.stopped().await? {
        bail!("CT {vmid} did not stop; not restoring over a running CT");
    }
    audit(caller, vmid, "rollback-stop", "stopped");
    let mut last = None;
    for attempt in 1..=RECOVERY_ATTEMPTS {
        match io.restore(&archive.path, None).await {
            Ok(()) => {
                audit(
                    caller,
                    vmid,
                    "rollback-restore",
                    &format!("ok on attempt {attempt}"),
                );
                if let Some(diff) = carried_mismatch(want, &Carried::of(&io.config().await?)) {
                    audit(caller, vmid, "rollback-verify", &format!("failed: {diff}"));
                    bail!("CT {vmid} rollback: {diff}");
                }
                audit(caller, vmid, "rollback-verify", "matches the original");
                return settle(io, caller, vmid, was_running).await;
            }
            Err(e) => {
                audit(
                    caller,
                    vmid,
                    "rollback-restore",
                    &format!("attempt {attempt} failed: {e:#}"),
                );
                if e.is::<crate::remediation::RootUnavailable>() {
                    return Err(e);
                }
                last = Some(e);
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("no restore attempted")))
}

/// Everything before the first change: stop, digest check, backup, protect.
async fn prepare<I: ConvertIo>(io: &I, plan: &UnprivilegedPlan, caller: &str) -> Result<Archive> {
    let vmid = plan.vmid;
    io.stop().await?;
    if !io.stopped().await? {
        bail!("CT {vmid} did not stop");
    }
    audit(caller, vmid, "stop", "stopped");
    let now = io.digest().await?;
    if now.is_none() || now != plan.digest {
        bail!("CT {vmid} config changed since the plan; plan again");
    }
    let archive = io.backup().await.context("backup failed")?;
    audit(caller, vmid, "backup", &archive.volid);
    io.protect(&archive.volid, true).await?;
    if !io.protected(&archive.volid).await? {
        bail!("{} did not come back protected", archive.volid);
    }
    audit(caller, vmid, "protect", &archive.volid);
    Ok(archive)
}

/// Run `plan` through `io` for `caller`.
pub(crate) async fn convert<I: ConvertIo>(
    io: &I,
    plan: &UnprivilegedPlan,
    caller: &str,
) -> Result<UnprivilegedApplied> {
    let vmid = plan.vmid;
    let was_running = io.is_running().await.inspect_err(|e| {
        audit(
            caller,
            vmid,
            "status",
            &format!("failed: {e:#}; nothing changed"),
        )
    })?;
    let archive = match prepare(io, plan, caller).await {
        Ok(a) => a,
        Err(e) => {
            audit(
                caller,
                vmid,
                "prepare",
                &format!("refused: {e:#}; nothing changed"),
            );
            let power = match settle(io, caller, vmid, was_running).await {
                Ok(()) => String::new(),
                Err(p) => format!("; its power state was not restored: {p:#}"),
            };
            return Err(e.context(format!("CT {vmid}: conversion refused{power}")));
        }
    };
    let converted = async {
        io.restore(&archive.path, Some(&plan.features)).await?;
        audit(caller, vmid, "restore-unprivileged", "ok");
        if let Some(diff) = restored_mismatch(plan, &io.config().await?) {
            bail!("{diff}");
        }
        audit(caller, vmid, "verify", "restored config matches the plan");
        io.start().await?;
        if !io.running().await? {
            bail!("CT {vmid} is not running after the conversion");
        }
        audit(caller, vmid, "health", "running");
        if !was_running {
            settle(io, caller, vmid, false).await?;
        }
        Ok(())
    }
    .await;
    if let Err(e) = converted {
        if let Some(no_root) = e.downcast_ref::<crate::remediation::RootUnavailable>() {
            audit(
                caller,
                vmid,
                "convert",
                "no root session; CT stopped and unchanged",
            );
            bail!(
                "CT {vmid} is stopped and unchanged; {} stays protected. {no_root}",
                archive.volid
            );
        }
        audit(
            caller,
            vmid,
            "convert",
            &format!("failed: {e:#}; rolling back"),
        );
        return Err(
            match recover(io, caller, vmid, &archive, &plan.carried, was_running).await {
                Ok(()) => {
                    let note = match io.protect(&archive.volid, false).await {
                        Ok(()) => String::new(),
                        Err(u) => format!("; {} is still protected: {u:#}", archive.volid),
                    };
                    audit(caller, vmid, "rollback", "restored the original archive");
                    e.context(format!(
                        "CT {vmid}: restored the original from {}{note}",
                        archive.volid
                    ))
                }
                Err(r) => {
                    audit(caller, vmid, "rollback", &format!("failed: {r:#}"));
                    e.context(format!(
                        "CT {vmid}: rollback from {} failed: {r:#}; the archive stays protected",
                        archive.volid
                    ))
                }
            },
        );
    }
    let warning = io
        .protect(&archive.volid, false)
        .await
        .err()
        .map(|e| format!("{} is still protected: {e:#}", archive.volid));
    audit(caller, vmid, "done", "converted");
    Ok(UnprivilegedApplied {
        vmid,
        backup: archive.volid,
        accepted: plan.dangerous.clone(),
        warning,
    })
}

/// The operator's backup and `pct restore` steps for a restore without root.
fn root_steps(
    endpoint: &str,
    vmid: u64,
    backup_storage: &str,
    archive: Option<&str>,
    mounts: &[(String, String)],
    convert: Option<&str>,
) -> crate::remediation::RootUnavailable {
    crate::remediation::RootUnavailable::new(
        format!("CT {vmid}: restore"),
        crate::remediation::restore_steps(
            endpoint,
            &vmid.to_string(),
            backup_storage,
            archive,
            mounts,
            convert,
        ),
    )
}

/// The real conversion for one CT. Restores run as `root@pam`, which bind
/// mounts need, and pass every mount so each volume stays on its own storage.
struct PveConvert {
    endpoint: String,
    node: String,
    vmid: u64,
    storage: String,
    mounts: Vec<(String, String)>,
    cfg: crate::Config,
}

impl PveConvert {
    fn status(&self) -> Result<String> {
        let status: serde_json::Value = plugin_toolkit::api::call(
            "proxmox.get_vm_status_nodes_node_lxc_vmid_status_current",
            &self.endpoint,
            json!({ "node": self.node, "vmid": self.vmid }),
        )?;
        Ok(status
            .get("status")
            .and_then(|s| s.as_str())
            .unwrap_or_default()
            .to_string())
    }

    async fn wait_for(&self, want: &str) -> Result<bool> {
        let deadline = plugin_toolkit::time::Deadline::after(std::time::Duration::from_secs(180));
        loop {
            if self.status()? == want {
                return Ok(true);
            }
            if deadline.reached() {
                return Ok(false);
            }
            plugin_toolkit::time::sleep(std::time::Duration::from_secs(3)).await;
        }
    }

    fn lifecycle(&self, action: &str) -> Result<()> {
        crate::unit_provider::lifecycle(
            &self.endpoint,
            &self.node,
            self.vmid,
            crate::GuestKind::Lxc,
            action,
        )
    }
}

impl ConvertIo for PveConvert {
    async fn is_running(&self) -> Result<bool> {
        Ok(self.status()? == "running")
    }

    async fn stop(&self) -> Result<()> {
        if self.status()? == "stopped" {
            return Ok(());
        }
        self.lifecycle("stop")
    }

    async fn stopped(&self) -> Result<bool> {
        self.wait_for("stopped").await
    }

    async fn digest(&self) -> Result<Option<String>> {
        Ok(self.config().await?.digest.as_ref().map(PveStr::render))
    }

    async fn backup(&self) -> Result<Archive> {
        let b = crate::unit_provider::ProxmoxUnitProvider
            .backup_lxc_mode(&self.endpoint, self.vmid, Some(&self.storage), "stop")
            .await?;
        let file = b
            .locator
            .rsplit('/')
            .next()
            .filter(|f| f.starts_with("vzdump-lxc-"))
            .ok_or_else(|| anyhow!("backup archive '{}' is not a vzdump file", b.locator))?
            .to_string();
        Ok(Archive {
            volid: format!("{}:backup/{file}", self.storage),
            path: b.locator,
        })
    }

    async fn protect(&self, volid: &str, on: bool) -> Result<()> {
        plugin_toolkit::api::call::<serde_json::Value>(
            "proxmox.put_updateattributes_nodes_node_storage_storage_content_volume",
            &self.endpoint,
            json!({
                "node": self.node,
                "storage": self.storage,
                "volume": volid,
                "body": { "protected": on },
            }),
        )
        .map(drop)
    }

    async fn protected(&self, volid: &str) -> Result<bool> {
        let info: serde_json::Value = plugin_toolkit::api::call(
            "proxmox.get_info_nodes_node_storage_storage_content_volume",
            &self.endpoint,
            json!({ "node": self.node, "storage": self.storage, "volume": volid }),
        )?;
        Ok(
            matches!(info.get("protected"), Some(serde_json::Value::Bool(true)))
                || info.get("protected").and_then(|v| v.as_u64()) == Some(1),
        )
    }

    async fn restore(&self, archive: &str, convert: Option<&str>) -> Result<()> {
        let Some(http) = crate::guest_mount::root_client(&self.endpoint, &self.cfg)
            .await
            .map_err(|e| anyhow!("{e}"))?
        else {
            return Err(root_steps(
                &self.endpoint,
                self.vmid,
                &self.storage,
                Some(archive),
                &self.mounts,
                convert,
            )
            .into());
        };
        let url = format!(
            "{}/nodes/{}/lxc",
            self.cfg.base_url.trim_end_matches('/'),
            crate::backup::enc(&self.node)
        );
        let mut pairs = vec![
            ("vmid".to_string(), self.vmid.to_string()),
            ("ostemplate".to_string(), archive.to_string()),
            ("restore".to_string(), "1".to_string()),
            ("force".to_string(), "1".to_string()),
        ];
        pairs.extend(self.mounts.iter().cloned());
        if let Some(features) = convert {
            pairs.push(("unprivileged".into(), "1".into()));
            if !features.is_empty() {
                pairs.push(("features".into(), features.to_string()));
            }
        }
        let upid = crate::backup::post_form_data(&http, &url, &pairs).await?;
        let upid = upid
            .as_str()
            .ok_or_else(|| anyhow!("restore of CT {} returned no task", self.vmid))?;
        crate::unit_provider::wait_for_restore(&self.endpoint, &self.node, upid).await
    }

    async fn config(&self) -> Result<LxcConfig> {
        match crate::pve_config::GuestConfig::fetch(
            crate::GuestKind::Lxc,
            &self.endpoint,
            &self.node,
            self.vmid,
        )? {
            crate::pve_config::GuestConfig::Lxc(c) => Ok(*c),
            _ => bail!("guest {} is not an LXC", self.vmid),
        }
    }

    async fn start(&self) -> Result<()> {
        self.lifecycle("start")
    }

    async fn running(&self) -> Result<bool> {
        self.wait_for("running").await
    }
}

/// The conversion as planned, and the dry-run plan or what was applied.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UnprivilegedResult {
    pub conversion: UnprivilegedPlan,
    pub outcome: Change<UnprivilegedApplied>,
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct GuestUnprivilegedArgs {
    #[arg(long)]
    pub endpoint: String,
    /// LXC container id.
    #[arg(long)]
    pub vmid: u64,
    /// Wanted idmap lines (`u|g <ct> <host> <count>`); defaults to the fleet
    /// mapping that passes uid 99 and gid 100 through.
    #[arg(long = "idmap")]
    #[serde(default)]
    pub idmap: Vec<String>,
    /// Backup storage; defaults to the node's first backup storage.
    #[arg(long)]
    pub storage: Option<String>,
    /// Convert although the restore applies PVE's default idmap.
    #[arg(long)]
    #[serde(default)]
    pub accept_idmap_gap: bool,
    /// Each dangerous plan item (`lxc.apparmor.profile`, `mp0`, …) accepted by name.
    #[arg(long = "accept-dangerous")]
    #[serde(default)]
    pub accept_dangerous: Vec<String>,
    /// The `planDigest` of the dry run being executed.
    #[arg(long)]
    pub plan_digest: Option<String>,
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

/// The endpoint's bind-roots verdict on a host path, read on the CT's node.
fn bind_check_for(endpoint: &str, node: &str) -> impl Fn(&AbsPath) -> Result<(), String> {
    let roots = crate::bind_host::prove_node(node).and_then(|()| {
        crate::tools::endpoint_db::require(endpoint)
            .map_err(|e| format!("{e:#}"))
            .and_then(|row| crate::guest_mount::endpoint_bind_roots(&row))
    });
    move |src: &AbsPath| {
        let roots = roots.as_ref().map_err(|e| format!("cannot check: {e}"))?;
        crate::pve_config::check_bind_source(
            &crate::pve_config::ResolvedBind::on_this_host(src)?,
            roots,
        )
        .map(drop)
    }
}

/// [MUTATES STATE] Convert a privileged LXC to unprivileged: stop, back up the
/// stopped CT (archive protected throughout), restore with `unprivileged=1`
/// (PVE shifts rootfs and volume ownership), refuse unless the restored
/// `lxc.*`/`mpN`/`devN` match the plan, start and check it runs; any failure
/// after the backup stops the CT and restores the original. Host-path binds
/// are never shifted. Executing needs `acceptIdmapGap` when the restore cannot
/// apply the wanted idmap, each dangerous item named in `acceptDangerous`, and
/// the dry run's `planDigest`. The CT ends in the power state it started in.
#[orca_tool(
    domain = "proxmox",
    verb = "guest.unprivileged",
    execute_gated = true,
    role = "admin"
)]
async fn proxmox_guest_unprivileged(
    args: GuestUnprivilegedArgs,
    ctx: &ToolCtx,
) -> Result<UnprivilegedResult> {
    const TOOL: &str = "proxmox.guest.unprivileged";
    crate::execute::require_admin(TOOL, ctx.caller().as_ref())?;
    for line in &args.idmap {
        check_idmap_line(line)?;
    }
    if let Some(s) = &args.storage {
        StorageId::parse_str(s).map_err(|why| anyhow!("storage '{s}': {why}"))?;
    }
    let ct = crate::lxc_guest::find_ct(&args.endpoint, args.vmid)?;
    let crate::pve_config::GuestConfig::Lxc(cfg) = crate::pve_config::GuestConfig::fetch(
        crate::GuestKind::Lxc,
        &args.endpoint,
        &ct.node,
        args.vmid,
    )?
    else {
        bail!("guest {} is not an LXC", args.vmid);
    };
    let idmap: Vec<String> = if args.idmap.is_empty() {
        FLEET_IDMAP.iter().map(|s| s.to_string()).collect()
    } else {
        args.idmap.clone()
    };
    let p = plan(
        args.vmid,
        &ct.node,
        &cfg,
        &idmap,
        &bind_check_for(&args.endpoint, &ct.node),
    )?;
    if !args.execute || p.already_unprivileged {
        let changes = p
            .steps
            .iter()
            .map(|s| {
                PlannedChange::new(format!("ct/{}", args.vmid), "convert").with_detail(s.clone())
            })
            .collect();
        let plan_out = crate::execute::plan(
            TOOL,
            &args,
            format!("convert CT {} to unprivileged", args.vmid),
            changes,
        )?;
        return Ok(UnprivilegedResult {
            conversion: p,
            outcome: Change::Plan(plan_out),
        });
    }
    let caller = ctx.caller();
    crate::execute::authorize_execute(TOOL, caller.as_ref())?;
    check_accepted(
        &p,
        args.plan_digest.as_deref(),
        args.accept_idmap_gap,
        &args.accept_dangerous,
    )?;
    let storage = match &args.storage {
        Some(s) => s.clone(),
        None => crate::unit_provider::default_backup_storage(&args.endpoint, &ct.node)?,
    };
    let pve = crate::tools::resolve_config(&args.endpoint).await?;
    if crate::guest_mount::root_client(&args.endpoint, &pve)
        .await
        .map_err(|e| anyhow!("{e}"))?
        .is_none()
    {
        return Err(root_steps(
            &args.endpoint,
            args.vmid,
            &storage,
            None,
            &p.restore_mounts,
            Some(&p.features),
        )
        .into());
    }
    let io = PveConvert {
        cfg: pve,
        endpoint: args.endpoint.clone(),
        node: ct.node.clone(),
        vmid: args.vmid,
        storage,
        mounts: p.restore_mounts.clone(),
    };
    let who = caller.map(|c| c.user_id).unwrap_or_default();
    let applied = convert(&io, &p, &who).await?;
    Ok(UnprivilegedResult {
        conversion: p,
        outcome: Change::Applied(applied),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const NJORD: &str = "arch: amd64\nhostname: njord\nfeatures: mount=cifs,nesting=1\n\
        digest: 0123456789abcdef0123456789abcdef01234567\n\
        rootfs: local-lvm:vm-115-disk-0,size=8G\nmp0: /mnt/data,mp=/mnt/data\n\
        mp1: /srv/plex,mp=/var/lib/plexmediaserver\n\
        dev0: /dev/dri/renderD128,gid=104\n\
        lxc.apparmor.profile: unconfined\nlxc.seccomp.profile: \n\
        lxc.cgroup2.cpuset.cpus: 0-3\n";

    fn fleet() -> Vec<String> {
        FLEET_IDMAP.iter().map(|s| s.to_string()).collect()
    }

    fn under_srv(p: &AbsPath) -> Result<(), String> {
        if p.as_str().starts_with("/srv/") {
            Ok(())
        } else {
            Err("outside the endpoint's bind roots".into())
        }
    }

    fn njord_plan() -> UnprivilegedPlan {
        plan(
            115,
            "frigg",
            &crate::pve_config::lxc_from_conf("t", NJORD),
            &fleet(),
            &under_srv,
        )
        .unwrap()
    }

    #[test]
    fn plan_lists_binds_devices_dropped_features_and_every_gap() {
        let p = njord_plan();
        assert!(!p.already_unprivileged);
        assert_eq!(p.features_dropped, ["mount=cifs"]);
        assert_eq!(p.features, "nesting=1");
        let binds: Vec<&str> = p.host_binds.iter().map(|b| b.source.as_str()).collect();
        assert_eq!(binds, ["/mnt/data", "/srv/plex"]);
        assert!(p.host_binds[0].refused.is_some() && p.host_binds[1].refused.is_none());
        assert_eq!(p.devices[0].key, "dev0");
        assert!(p.idmap_gap.as_deref().unwrap().contains("u 99 99 1"));
        let items: Vec<&str> = p.dangerous.iter().map(|g| g.item.as_str()).collect();
        assert_eq!(
            items,
            ["mp0", "lxc.apparmor.profile", "lxc.seccomp.profile"]
        );
        assert!(
            p.raw_keys
                .iter()
                .any(|r| r.key == "lxc.cgroup2.cpuset.cpus" && r.safe)
        );
        assert_eq!(
            p.digest.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );
    }

    #[test]
    fn every_raw_key_outside_the_safe_list_is_dangerous() {
        for key in [
            "lxc.hook.pre-start",
            "lxc.include",
            "lxc.mount.auto",
            "lxc.rootfs.path",
            "lxc.prlimit.nofile",
            "lxc.environment",
            "lxc.cap.drop",
            "lxc.mount.entry",
        ] {
            assert!(raw_key_gap(key, "x").is_some(), "{key}");
        }
        assert!(raw_key_gap("lxc.cgroup2.cpuset.cpus", "0").is_none());
    }

    #[test]
    fn gaps_are_accepted_separately_and_dangerous_ones_by_name() {
        let p = njord_plan();
        let d = Some(p.plan_digest.as_str());
        assert!(
            check_accepted(&p, d, false, &[])
                .unwrap_err()
                .to_string()
                .contains("acceptIdmapGap")
        );
        let some = vec!["mp0".to_string(), "lxc.apparmor.profile".to_string()];
        let e = check_accepted(&p, d, true, &some).unwrap_err().to_string();
        assert!(
            e.contains("lxc.seccomp.profile") && !e.contains("mp0:"),
            "{e}"
        );
        let all: Vec<String> = p.dangerous.iter().map(|g| g.item.clone()).collect();
        assert!(check_accepted(&p, d, true, &all).is_ok());
        assert!(check_accepted(&p, None, true, &all).is_err());
        assert!(check_accepted(&p, Some("stale"), true, &all).is_err());
    }

    #[test]
    fn the_plan_digest_moves_with_any_accepted_value() {
        let other = NJORD.replace("unconfined", "lxc-container-default-with-nesting");
        let cfg = crate::pve_config::lxc_from_conf("t", &other);
        let moved = plan(115, "frigg", &cfg, &fleet(), &under_srv).unwrap();
        assert_ne!(moved.plan_digest, njord_plan().plan_digest);
        assert_eq!(njord_plan().plan_digest, njord_plan().plan_digest);
    }

    #[test]
    fn a_config_that_is_not_fully_typed_is_refused() {
        let tab = format!("{NJORD}lxc.mount.entry: /srv/a\tb srv none bind 0 0\n");
        let cfg = crate::pve_config::lxc_from_conf("t", &tab);
        let e = plan(115, "frigg", &cfg, &fleet(), &under_srv).unwrap_err();
        assert!(e.to_string().contains("not fully typed"), "{e}");
        assert!(restored_mismatch(&njord_plan(), &cfg).is_some());
    }

    #[test]
    fn a_dev_bind_is_dangerous() {
        for src in ["/dev/sdb1", "/dev"] {
            let conf = format!(
                "digest: {}\nrootfs: local-lvm:vm-1-disk-0,size=8G\nmp0: {src},mp=/data\n",
                "0".repeat(40)
            );
            let cfg = crate::pve_config::lxc_from_conf("t", &conf);
            let p = plan(1, "n", &cfg, &fleet(), &under_srv).unwrap();
            assert_eq!(p.dangerous[0].item, "mp0", "{src}");
        }
    }

    #[test]
    fn a_config_without_a_digest_is_refused() {
        let cfg = crate::pve_config::lxc_from_conf("t", "arch: amd64\n");
        assert!(plan(1, "n", &cfg, &fleet(), &under_srv).is_err());
        let fake = Fake {
            digest: None,
            ..Default::default()
        };
        assert!(run(&fake).is_err());
    }

    #[test]
    fn the_pve_default_idmap_on_a_clean_ct_has_no_gaps() {
        let cfg = crate::pve_config::lxc_from_conf(
            "t",
            "digest: 0123456789abcdef0123456789abcdef01234567\narch: amd64\nrootfs: local-lvm:vm-1-disk-0,size=8G\nmp0: /srv/a,mp=/a\n",
        );
        let default: Vec<String> = PVE_DEFAULT_IDMAP.iter().map(|s| s.to_string()).collect();
        let p = plan(1, "n", &cfg, &default, &under_srv).unwrap();
        assert!(p.idmap_gap.is_none() && p.dangerous.is_empty());
    }

    #[test]
    fn idmap_lines_are_validated() {
        for ok in FLEET_IDMAP {
            check_idmap_line(ok).unwrap();
        }
        for bad in [
            "x 0 1 1",
            "u 0 1",
            "u a 1 1",
            "u 0 1 0",
            "u 4294967295 0 2",
            "u 0 1 1 1",
        ] {
            assert!(check_idmap_line(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_unprivileged_ct_has_nothing_to_do() {
        let cfg = crate::pve_config::lxc_from_conf(
            "t",
            "digest: 0123456789abcdef0123456789abcdef01234567\nunprivileged: 1\nrootfs: local-lvm:vm-1-disk-0,size=8G\n",
        );
        let p = plan(1, "n", &cfg, &fleet(), &under_srv).unwrap();
        assert!(p.already_unprivileged && p.steps.is_empty());
    }

    struct Fake {
        calls: Mutex<Vec<String>>,
        fail: Vec<&'static str>,
        was_running: bool,
        running: bool,
        stops: bool,
        rollback_stops: bool,
        protected: bool,
        digest: Option<String>,
        restored: String,
        rolled_back: String,
        no_root: bool,
    }

    impl Default for Fake {
        fn default() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                fail: Vec::new(),
                was_running: true,
                running: true,
                stops: true,
                rollback_stops: true,
                protected: true,
                digest: njord_plan().digest,
                restored: NJORD.replace("arch: amd64", "arch: amd64\nunprivileged: 1"),
                rolled_back: NJORD.to_string(),
                no_root: false,
            }
        }
    }

    impl Fake {
        fn hit(&self, step: &str) -> Result<()> {
            self.calls.lock().unwrap().push(step.to_string());
            if self.fail.contains(&step) {
                bail!("{step} failed");
            }
            Ok(())
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl ConvertIo for Fake {
        async fn is_running(&self) -> Result<bool> {
            self.hit("is_running").map(|()| self.was_running)
        }
        async fn stop(&self) -> Result<()> {
            self.hit("stop")
        }
        async fn stopped(&self) -> Result<bool> {
            let first = !self.calls().contains(&"stopped".to_string());
            self.hit("stopped").map(|()| {
                if first {
                    self.stops
                } else {
                    self.rollback_stops
                }
            })
        }
        async fn digest(&self) -> Result<Option<String>> {
            self.hit("digest").map(|()| self.digest.clone())
        }
        async fn backup(&self) -> Result<Archive> {
            self.hit("backup").map(|()| Archive {
                path: "/mnt/pve/b/dump/vzdump-lxc-115.tar.zst".into(),
                volid: "b:backup/vzdump-lxc-115.tar.zst".into(),
            })
        }
        async fn protect(&self, _: &str, on: bool) -> Result<()> {
            self.hit(if on { "protect" } else { "unprotect" })
        }
        async fn protected(&self, _: &str) -> Result<bool> {
            self.hit("protected").map(|()| self.protected)
        }
        async fn restore(&self, archive: &str, convert: Option<&str>) -> Result<()> {
            self.hit(if convert.is_some() {
                "restore-unprivileged"
            } else {
                "restore-original"
            })?;
            if self.no_root {
                return Err(root_steps(
                    "pve",
                    115,
                    "b",
                    Some(archive),
                    &[("rootfs".into(), "local-lvm:8".into())],
                    convert,
                )
                .into());
            }
            Ok(())
        }
        async fn config(&self) -> Result<LxcConfig> {
            let rolled_back = self.calls().last().map(String::as_str) == Some("restore-original");
            self.hit("config").map(|()| {
                let conf = if rolled_back {
                    &self.rolled_back
                } else {
                    &self.restored
                };
                crate::pve_config::lxc_from_conf("t", conf)
            })
        }
        async fn start(&self) -> Result<()> {
            self.hit("start")
        }
        async fn running(&self) -> Result<bool> {
            self.hit("running").map(|()| self.running)
        }
    }

    fn run(fake: &Fake) -> Result<UnprivilegedApplied> {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(convert(fake, &njord_plan(), "op"))
    }

    const HEAD: &[&str] = &[
        "is_running",
        "stop",
        "stopped",
        "digest",
        "backup",
        "protect",
        "protected",
    ];

    fn seq(rest: &[&str]) -> Vec<String> {
        HEAD.iter().chain(rest).map(|s| s.to_string()).collect()
    }

    fn calls(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_clean_conversion_stops_backs_up_verifies_and_unprotects() {
        let fake = Fake::default();
        let out = run(&fake).unwrap();
        assert_eq!(
            fake.calls(),
            seq(&[
                "restore-unprivileged",
                "config",
                "start",
                "running",
                "unprotect"
            ])
        );
        assert_eq!(out.backup, "b:backup/vzdump-lxc-115.tar.zst");
        assert!(out.warning.is_none());
    }

    #[test]
    fn a_ct_that_was_stopped_ends_stopped() {
        let fake = Fake {
            was_running: false,
            ..Default::default()
        };
        run(&fake).unwrap();
        assert_eq!(
            fake.calls(),
            seq(&[
                "restore-unprivileged",
                "config",
                "start",
                "running",
                "stop",
                "stopped",
                "unprotect"
            ])
        );
    }

    #[test]
    fn every_refusal_before_the_change_restores_the_power_state() {
        let cases: Vec<(Fake, &[&str])> = vec![
            (
                Fake {
                    fail: vec!["backup"],
                    ..Default::default()
                },
                &["is_running", "stop", "stopped", "digest", "backup", "start"],
            ),
            (
                Fake {
                    digest: Some("other".into()),
                    ..Default::default()
                },
                &["is_running", "stop", "stopped", "digest", "start"],
            ),
            (
                Fake {
                    fail: vec!["digest"],
                    ..Default::default()
                },
                &["is_running", "stop", "stopped", "digest", "start"],
            ),
            (
                Fake {
                    fail: vec!["stopped"],
                    ..Default::default()
                },
                &["is_running", "stop", "stopped", "start"],
            ),
            (
                Fake {
                    stops: false,
                    ..Default::default()
                },
                &["is_running", "stop", "stopped", "start"],
            ),
            (
                Fake {
                    protected: false,
                    ..Default::default()
                },
                &[
                    "is_running",
                    "stop",
                    "stopped",
                    "digest",
                    "backup",
                    "protect",
                    "protected",
                    "start",
                ],
            ),
            (
                Fake {
                    fail: vec!["digest"],
                    was_running: false,
                    ..Default::default()
                },
                &["is_running", "stop", "stopped", "digest", "stop", "stopped"],
            ),
        ];
        for (fake, want) in cases {
            assert!(run(&fake).unwrap_err().to_string().contains("refused"));
            assert_eq!(fake.calls(), calls(want));
        }
    }

    #[test]
    fn a_restored_config_that_differs_rolls_back() {
        let fake = Fake {
            restored: "unprivileged: 1\nmp0: /mnt/data,mp=/mnt/data\n".into(),
            ..Default::default()
        };
        let e = run(&fake).unwrap_err();
        assert!(
            format!("{e:#}").contains("differs in lxc.* lines, rootfs, mpN mounts, devN devices"),
            "{e:#}"
        );
        assert_eq!(
            fake.calls(),
            seq(&[
                "restore-unprivileged",
                "config",
                "stop",
                "stopped",
                "restore-original",
                "config",
                "start",
                "unprotect"
            ])
        );
    }

    #[test]
    fn rollback_stops_first_and_retries_the_restore() {
        let fake = Fake {
            running: false,
            fail: vec!["restore-original"],
            ..Default::default()
        };
        let e = format!("{:#}", run(&fake).unwrap_err());
        assert!(e.contains("stays protected"), "{e}");
        let mut want = vec![
            "restore-unprivileged",
            "config",
            "start",
            "running",
            "stop",
            "stopped",
        ];
        want.extend(["restore-original"; RECOVERY_ATTEMPTS]);
        assert_eq!(fake.calls(), seq(&want));
    }

    const SPLIT: &str = "arch: amd64\n\
        digest: 0123456789abcdef0123456789abcdef01234567\n\
        rootfs: local-lvm:vm-116-disk-0,size=8G\n\
        mp0: tank:vm-116-disk-1,mp=/data,size=512M,backup=1\n\
        mp1: /srv/media,mp=/media\n";

    fn split_plan() -> UnprivilegedPlan {
        let cfg = crate::pve_config::lxc_from_conf("t", SPLIT);
        plan(116, "frigg", &cfg, &fleet(), &under_srv).unwrap()
    }

    #[test]
    fn each_volume_is_restored_onto_its_own_storage() {
        assert_eq!(
            split_plan().restore_mounts,
            [
                ("rootfs".to_string(), "local-lvm:8".to_string()),
                ("mp0".to_string(), "tank:0.5,mp=/data,backup=1".to_string()),
                ("mp1".to_string(), "/srv/media,mp=/media".to_string()),
            ]
        );
    }

    #[test]
    fn sizes_round_up_to_a_whole_mib() {
        assert_eq!(size_gib("8G").as_deref(), Some("8"));
        assert_eq!(size_gib("512M").as_deref(), Some("0.5"));
        assert_eq!(size_gib("1536K").as_deref(), Some("0.001953125"));
        assert_eq!(size_gib("1048577").as_deref(), Some("0.001953125"));
        assert_eq!(size_gib("1048576").as_deref(), Some("0.0009765625"));
        assert_eq!(size_gib("0"), None);
    }

    #[test]
    fn a_volume_without_a_size_refuses_the_plan() {
        let cfg = crate::pve_config::lxc_from_conf(
            "t",
            &SPLIT.replace(
                "mp0: tank:vm-116-disk-1,mp=/data,size=512M",
                "mp0: tank:vm-116-disk-1,mp=/data",
            ),
        );
        let e = format!(
            "{:#}",
            plan(116, "frigg", &cfg, &fleet(), &under_srv).unwrap_err()
        );
        assert!(e.contains("mp0") && e.contains("no usable size"), "{e}");
    }

    #[test]
    fn renamed_volumes_on_the_same_storage_match_but_a_moved_one_does_not() {
        let p = split_plan();
        let renamed = format!(
            "unprivileged: 1\n{}",
            SPLIT
                .replace("vm-116-disk-0", "vm-116-disk-3")
                .replace("vm-116-disk-1", "vm-116-disk-4")
        );
        let after = crate::pve_config::lxc_from_conf("t", &renamed);
        assert_eq!(restored_mismatch(&p, &after), None);
        let moved = renamed.replace("tank:vm-116-disk-4", "local-lvm:vm-116-disk-4");
        let after = crate::pve_config::lxc_from_conf("t", &moved);
        assert!(
            restored_mismatch(&p, &after)
                .unwrap()
                .contains("mpN mounts")
        );
    }

    #[test]
    fn a_rollback_that_moved_a_volume_is_reported() {
        let fake = Fake {
            fail: vec!["start"],
            rolled_back: NJORD.replace("local-lvm:vm-115-disk-0", "tank:vm-115-disk-0"),
            ..Default::default()
        };
        let e = format!("{:#}", run(&fake).unwrap_err());
        assert!(e.contains("rollback") && e.contains("rootfs"), "{e}");
        assert!(fake.calls().contains(&"restore-original".to_string()));
    }

    #[test]
    fn a_restore_without_root_stops_unchanged_with_one_set_of_steps() {
        let fake = Fake {
            no_root: true,
            ..Default::default()
        };
        let e = format!("{:#}", run(&fake).unwrap_err());
        assert!(e.contains("stopped and unchanged"), "{e}");
        assert_eq!(e.matches("\"steps\"").count(), 1, "{e}");
        assert!(e.contains("--rootfs 'local-lvm:8'"), "{e}");
        assert_eq!(fake.calls(), seq(&["restore-unprivileged"]));
    }

    #[test]
    fn rollback_never_restores_over_a_ct_that_will_not_stop() {
        let fake = Fake {
            fail: vec!["restore-unprivileged"],
            rollback_stops: false,
            ..Default::default()
        };
        let e = format!("{:#}", run(&fake).unwrap_err());
        assert!(
            e.contains("did not stop") && e.contains("stays protected"),
            "{e}"
        );
        assert_eq!(
            fake.calls(),
            seq(&["restore-unprivileged", "stop", "stopped"])
        );
    }
}
