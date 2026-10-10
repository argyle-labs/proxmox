//! QEMU guest-agent assurance — a `diagnostics` domain provider.
//!
//! orca can only run in-guest exec / clean-shutdown / live-IP discovery against
//! a QEMU VM when the VM has the guest agent **both** enabled in its PVE config
//! (`agent: 1`) **and** the `qemu-guest-agent` package installed + running
//! inside the guest. This provider diagnoses that, per running VM, and proposes
//! repairs that flow — via orca's diagnostics→notification bridge — into
//! dismissable notifications the user can act on, ignore, or ignore permanently.
//!
//! Two findings:
//!
//! * **disabled** — the VM is running but `agent` is off/absent in its config.
//!   Repair (`enable::…`) is in-place: PUT `agent: 1` on the VM config. It needs
//!   confirmation (not automatic) because it only takes effect after a
//!   power-cycle and still requires the in-guest package.
//! * **unresponsive** — `agent` is enabled in config but the guest agent does
//!   not answer a ping: the package is almost certainly not installed/running
//!   in the guest. There is no in-guest channel to fix this automatically, so
//!   the repair (`guest-install::…`) returns honest manual guidance rather than
//!   pretending to act. This is the VM104 / gha-runner case.
//!
//! LXC guests need no agent (orca uses `pct exec` on the node), so they are not
//! diagnosed here.

use crate::generated::{self, types as gtypes};
use crate::tools::{for_each_enabled_endpoint, resolve_config};
use crate::{GuestKind, fetch_guest_config, responses::GuestConfigData};
use plugin_toolkit::abi::BackendDef;
use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::contract::diagnostics::{
    DIAGNOSE_OP, DiagnoseArgs, DiagnosticsProvider, Finding, REPAIR_OP, RepairArgs, RepairOutcome,
    RepairSpec, Severity,
};
use plugin_toolkit::serde_json;

/// Typed `diagnostics` facet for the `Plugin` builder. Wraps the module's
/// [`diagnose`]/[`repair`] free fns; the builder drives it over the wire via
/// `contract::diagnostics::dispatch_op`.
pub struct ProxmoxDiagnostics;

impl DiagnosticsProvider for ProxmoxDiagnostics {
    fn name(&self) -> &str {
        PROVIDER
    }

    fn diagnose(&self, args: DiagnoseArgs) -> BoxFuture<'_, anyhow::Result<Vec<Finding>>> {
        Box::pin(async move { Ok(diagnose(args).await) })
    }

    fn repair(&self, args: RepairArgs) -> BoxFuture<'_, anyhow::Result<RepairOutcome>> {
        Box::pin(async move { Ok(repair(args).await) })
    }
}

/// Backend invoke prefix used by the legacy [`dispatch`] router (still exercised
/// by this module's tests). The live plugin routes diagnostics through the typed
/// [`ProxmoxDiagnostics`] facet on the `Plugin` builder instead.
pub const DIAG_PREFIX: &str = "proxmox.__diagnostics";
const PROVIDER: &str = "proxmox";

/// The `diagnostics` backend descriptor this plugin advertises.
pub fn diagnostics_backend_def() -> BackendDef {
    BackendDef {
        domain: "diagnostics".to_string(),
        name: PROVIDER.to_string(),
        invoke_prefix: DIAG_PREFIX.to_string(),
        ..Default::default()
    }
}

/// Route a `proxmox.__diagnostics.{diagnose|repair}` backend call. Returns
/// `None` for any other name so the caller can fall through.
pub fn dispatch(
    name: &str,
    args: serde_json::Value,
) -> Option<Result<serde_json::Value, serde_json::Value>> {
    let op = name
        .strip_prefix(DIAG_PREFIX)?
        .strip_prefix('.')?
        .to_string();
    Some(plugin_toolkit::reactor::block_on(async move {
        if op == DIAGNOSE_OP {
            let args: DiagnoseArgs =
                serde_json::from_value(args).map_err(|e| err_val(format!("diagnose args: {e}")))?;
            let findings = diagnose(args).await;
            serde_json::to_value(&findings).map_err(|e| err_val(e.to_string()))
        } else if op == REPAIR_OP {
            let args: RepairArgs =
                serde_json::from_value(args).map_err(|e| err_val(format!("repair args: {e}")))?;
            let outcome = repair(args).await;
            serde_json::to_value(&outcome).map_err(|e| err_val(e.to_string()))
        } else {
            Err(err_val(format!("unknown diagnostics op '{op}'")))
        }
    }))
}

/// A backend-ABI error value: the toolkit's `Result<Value, Value>` uses a plain
/// JSON string for a message-only error.
fn err_val(msg: impl Into<String>) -> serde_json::Value {
    serde_json::Value::String(msg.into())
}

/// Guest-agent state for one running QEMU VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AgentState {
    /// Enabled in config and responding — healthy, no finding.
    Ok,
    /// Not enabled in the VM config.
    Disabled,
    /// Enabled in config but not answering (package missing/stopped in guest).
    Unresponsive,
}

/// Pure classifier: given whether the agent is enabled in config and whether it
/// answered a ping, decide the state.
fn classify(enabled_in_config: bool, ping_ok: bool) -> AgentState {
    if !enabled_in_config {
        AgentState::Disabled
    } else if ping_ok {
        AgentState::Ok
    } else {
        AgentState::Unresponsive
    }
}

/// Is the QEMU guest agent enabled in a VM config's `agent` field? PVE returns
/// it either as a bare `1`/`0` or a property string like
/// `enabled=1,fstrim_cloned_disks=1`.
fn config_agent_enabled(cfg: &GuestConfigData) -> bool {
    if cfg.get_int("agent") == Some(1) {
        return true;
    }
    if let Some(s) = cfg.get_str("agent") {
        let first = s.split(',').next().unwrap_or("").trim();
        return first == "1" || first == "enabled=1";
    }
    false
}

/// Diagnose every running QEMU VM across all enabled endpoints, plus the
/// node-local LXC shm-trap sweep.
pub async fn diagnose(args: DiagnoseArgs) -> Vec<Finding> {
    let mut findings = diagnose_qemu_agents(args).await;
    // Node-local: reads /etc/pve/lxc/*.conf directly (raw lxc.mount.entry sizes
    // aren't in the PVE API), so it only yields on a cluster node. Harmless
    // (empty) elsewhere.
    findings.extend(diagnose_lxc_shm_traps());
    // Node-local: scans /proc for non-hypervisor workloads running on the host
    // itself (the PVE API exposes no process list). Empty off a PVE node.
    findings.extend(diagnose_host_workloads());
    // Cluster-wide: memory/vCPU committed to running guests vs what each node
    // physically has. Nothing else warns about over-allocation until a spike
    // OOM-kills something.
    findings.extend(crate::overallocation::diagnose_overallocation().await);
    // Node-local: reads the `mp` entries in /etc/pve/lxc/*.conf and compares each
    // bind-mount source against the node root's device. Empty off a PVE node.
    findings.extend(diagnose_guest_mounts());
    // Cluster-wide: running guests no enabled vzdump job covers, and jobs that
    // queue behind each other on one node.
    findings.extend(crate::backup_jobs::diagnose_backup_jobs().await);
    // Cluster-wide: covered guests whose newest backup is older than the schedule allows.
    findings.extend(crate::backup_freshness::diagnose_backup_freshness().await);
    // Node-local: app state in LXC bind mounts, which vzdump never includes.
    findings.extend(crate::bind_mounts::diagnose_bind_mounts());
    // Cluster-wide: thin pools whose volumes add up to more than the pool holds.
    findings.extend(crate::thin_pool::diagnose_thin_pools().await);
    findings
}

/// Node-local sweep: classify every LXC mountpoint through orca's
/// [`plugin_toolkit::mount_audit`].
///
/// The split is deliberate — this plugin gathers the FACTS (the `mp` lines, and a
/// `stat` comparing each bind source's device to `/`), orca owns the JUDGEMENT
/// (that an uncapped bind mount sharing a filesystem with the node root means a
/// guest can fill the hypervisor). Keeping the severity rules in orca stops every
/// plugin reimplementing them and drifting apart.
///
/// The root device is stat'ed ONCE per sweep rather than per mount. Empty off a
/// PVE node, where /etc/pve/lxc does not exist.
fn diagnose_guest_mounts() -> Vec<Finding> {
    let dir = std::path::Path::new("/etc/pve/lxc");
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new(); // not a PVE node
    };
    let node = local_node();
    let root_dev = crate::mount_scan::root_device();
    let mut findings = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|x| x.to_str()) != Some("conf") {
            continue;
        }
        let Some(vmid) = path
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        let Ok(conf) = std::fs::read_to_string(&path) else {
            continue;
        };
        let name = ct_name(&conf).unwrap_or_else(|| format!("ct-{vmid}"));
        let specs = crate::mount_scan::specs_for_guest(vmid, &conf, root_dev);
        for f in plugin_toolkit::mount_audit::audit(&specs) {
            findings.push(finding_guest_mount(&node, vmid, &name, &f));
        }
    }
    findings
}

/// Render one [`plugin_toolkit::mount_audit::MountFinding`] as a PVE finding.
///
/// Severity comes from the risk orca assigned, not from a local guess: filling
/// the node root takes down every guest on it, where filling a dedicated
/// filesystem takes down one workload.
fn finding_guest_mount(
    node: &str,
    vmid: u64,
    name: &str,
    f: &plugin_toolkit::mount_audit::MountFinding,
) -> Finding {
    use plugin_toolkit::mount_audit::Risk;
    let severity = match f.risk {
        Risk::UnboundedOnHostRootFs => Severity::Crit,
        Risk::UnboundedScratch => Severity::Warn,
        Risk::UnusedProvisioned => Severity::Info,
    };
    let headline = match f.risk {
        Risk::UnboundedOnHostRootFs => format!(
            "CT {vmid} ('{name}') can fill PVE node '{node}' — uncapped bind mount on the node root"
        ),
        Risk::UnboundedScratch => {
            format!("CT {vmid} ('{name}') has an uncapped bind mount")
        }
        Risk::UnusedProvisioned => {
            format!("CT {vmid} ('{name}') has a provisioned mount nothing uses")
        }
    };
    Finding {
        id: format!("guest-mount::{node}::{}", f.id),
        provider: PROVIDER.to_string(),
        severity,
        title: headline,
        detail: format!(
            "{}\n\nNode '{node}', CT {vmid} ('{name}'). A bind mount cannot be quota'd by the \
             hypervisor, so the only way to bound it is to move the source onto a dedicated \
             volume (`pct set {vmid} -mpN <storage>:<size>,mp=<target>`) or to cap the writer. \
             Note that a scratch directory measures 0 bytes at rest, so a level-based check \
             never sees this — only the configuration does.",
            f.detail
        ),
        // No automatic repair: replacing a mountpoint rewrites the CT config and
        // needs a restart, and choosing the replacement storage + size is an
        // operator decision orca must not make unattended.
        repair: None,
    }
}

/// Node-local sweep: flag any non-hypervisor workload (e.g. `minio`,
/// `act_runner`) running directly on this PVE host instead of inside a guest.
/// See [`crate::host_workloads`]. Empty off a PVE node.
fn diagnose_host_workloads() -> Vec<Finding> {
    let node = local_node();
    crate::host_workloads::scan_host_workloads()
        .into_iter()
        .map(|label| finding_host_workload(&node, &label))
        .collect()
}

fn finding_host_workload(node: &str, label: &str) -> Finding {
    Finding {
        id: format!("host-workload::{node}::{label}"),
        provider: PROVIDER.to_string(),
        // Warn, not Crit: it's a hygiene/architecture problem, not an active
        // outage — the host still runs, but it's no longer clean/disposable.
        severity: Severity::Warn,
        title: format!(
            "Non-hypervisor workload '{label}' is running directly on PVE node '{node}'"
        ),
        detail: format!(
            "The process/service '{label}' is running on the bare-metal PVE node '{node}' rather \
             than inside an LXC or VM. A hypervisor host should run only the virtualization + \
             base-OS stack (pve*, qemu/kvm, corosync, zfs, sshd, systemd) so it stays clean and \
             disposable — able to be backed up, migrated, and rebuilt as a unit. A workload on the \
             node itself can't be managed that way and competes with guests for the node's \
             resources. Move '{label}' into a dedicated LXC or VM and remove it from the host. \
             orca does not stop host processes automatically — this needs a deliberate migration."
        ),
        // No safe automatic repair: relocating a live service into a guest is a
        // manual migration. The detail carries the guidance; the notification is
        // the action.
        repair: None,
    }
}

/// Diagnose every running QEMU VM across all enabled endpoints.
async fn diagnose_qemu_agents(_args: DiagnoseArgs) -> Vec<Finding> {
    for_each_enabled_endpoint("diagnostics.qemu_agent", |cfg, ep| async move {
        let http = cfg.build_reqwest_client()?;
        let client = generated::Client::new_with_client(&cfg.base_url, http.clone());
        let items = client
            .get_resources_cluster_resources(Some(gtypes::GetResourcesClusterResourcesType::Vm))
            .await
            .map_err(|e| anyhow::anyhow!("cluster resources: {e}"))?
            .into_inner();

        let mut findings = Vec::new();
        for e in items {
            if !matches!(
                e.type_,
                gtypes::GetResourcesClusterResourcesResponseItemType::Qemu
            ) {
                continue;
            }
            if e.template.unwrap_or(false) {
                continue;
            }
            if e.status.as_deref() != Some("running") {
                continue; // a stopped VM can't answer the agent — not a fault.
            }
            let (node, vmid) = match (e.node, e.vmid) {
                (Some(n), Some(v)) if !n.is_empty() && v > 0 => (n, v as u64),
                _ => continue,
            };
            let name = e.name.unwrap_or_else(|| format!("vmid-{vmid}"));

            let cfg_resp = match fetch_guest_config(
                &http,
                &cfg.base_url,
                &node,
                GuestKind::Qemu,
                vmid,
            )
            .await
            {
                Ok(c) => c,
                Err(err) => {
                    tracing::debug!(node = %node, vmid, error = %err,
                            "qemu-agent diag: guest_config failed (guest may have been deleted)");
                    continue;
                }
            };
            let enabled = config_agent_enabled(&cfg_resp.data);

            // Only ping when the config says the agent should be up; a ping to a
            // config-disabled agent always fails and would be noise.
            let ping_ok = if enabled {
                client
                    .post_ping_nodes_node_qemu_vmid_agent_ping(&node, vmid as i64)
                    .await
                    .is_ok()
            } else {
                false
            };

            match classify(enabled, ping_ok) {
                AgentState::Ok => {}
                AgentState::Disabled => {
                    findings.push(finding_disabled(&ep.name, &node, vmid, &name))
                }
                AgentState::Unresponsive => {
                    findings.push(finding_unresponsive(&ep.name, &node, vmid, &name))
                }
            }
        }
        Ok(findings)
    })
    .await
}

/// This node's name (PVE node == hostname). Falls back to `"local"` so a
/// finding id stays stable-ish even if the hostname can't be read.
pub(crate) fn local_node() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "local".to_string())
}

/// The CT's `hostname:` from its conf, for a friendly finding title.
fn ct_name(conf: &str) -> Option<String> {
    conf.lines()
        .find_map(|l| l.trim().strip_prefix("hostname:"))
        .map(|v| v.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Node-local sweep: parse every `/etc/pve/lxc/<vmid>.conf` and flag any tmpfs
/// mount sized at/above the CT's memory cgroup — the shm-trap that OOM-kills
/// whatever fills it (e.g. a Plex/Jellyfin transcode into `/dev/shm`).
fn diagnose_lxc_shm_traps() -> Vec<Finding> {
    let dir = std::path::Path::new("/etc/pve/lxc");
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new(); // not a PVE node
    };
    let node = local_node();
    let mut findings = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|x| x.to_str()) != Some("conf") {
            continue;
        }
        let Some(vmid) = path
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        let Ok(conf) = std::fs::read_to_string(&path) else {
            continue;
        };
        let name = ct_name(&conf).unwrap_or_else(|| format!("ct-{vmid}"));
        let profile = crate::shm_trap::parse_lxc_conf(&conf);
        for trap in crate::shm_trap::classify_traps(&profile) {
            findings.push(finding_shm_trap(&node, vmid, &name, &trap));
        }
    }
    findings
}

fn finding_shm_trap(node: &str, vmid: u64, name: &str, trap: &crate::shm_trap::ShmTrap) -> Finding {
    let suggested = crate::shm_trap::suggested_shm_mb(trap.memory_mb);
    Finding {
        id: format!("lxc-shm-trap::{node}::{vmid}::{}", trap.target),
        provider: PROVIDER.to_string(),
        // High: this actively OOM-kills the workload and crash-loops it.
        severity: Severity::Crit,
        title: format!(
            "CT {vmid} ('{name}') tmpfs /{} is {} MiB but the memory cap is {} MiB — OOM-kill risk",
            trap.target, trap.tmpfs_mb, trap.memory_mb
        ),
        detail: format!(
            "The tmpfs mount /{tgt} in CT {vmid} on node '{node}' is sized {tmpfs} MiB, which is \
             at/above the container's {mem} MiB memory cgroup. tmpfs pages count against that \
             cgroup, so filling /{tgt} (e.g. a Plex/Jellyfin transcode writing to /dev/shm) pushes \
             the CT past its limit and the kernel OOM-kills the process — a crash-loop. Cap the \
             tmpfs below the memory limit (suggested {suggested} MiB, leaving headroom for the \
             workload) or raise the CT's memory. Change applies on the next CT restart.",
            tgt = trap.target,
            tmpfs = trap.tmpfs_mb,
            mem = trap.memory_mb,
        ),
        repair: Some(RepairSpec {
            id: format!("shm-resize::{vmid}::{}::{suggested}", trap.target),
            description: format!(
                "Rewrite the tmpfs /{} entry in /etc/pve/lxc/{vmid}.conf to size={suggested}m \
                 (leaves headroom under the {} MiB cap). Takes effect on the next CT restart; \
                 does not resize the live mount.",
                trap.target, trap.memory_mb
            ),
            // Confirmation required — it edits the CT config and needs a restart.
            automatic: false,
            privileged: true,
            delegate: None,
        }),
    }
}

/// Apply an `shm-resize::<vmid>::<target>::<new_mb>` repair by rewriting the
/// tmpfs `size=` in the CT's conf. Node-local; returns honest failure if the
/// conf can't be read/written or the entry isn't found.
fn repair_shm_resize(vmid: u64, target: &str, new_mb: u64) -> Result<String, String> {
    let path = format!("/etc/pve/lxc/{vmid}.conf");
    let conf = std::fs::read_to_string(&path).map_err(|e| format!("read {path}: {e}"))?;
    let (rewritten, changed) = crate::shm_trap::rewrite_tmpfs_size(&conf, target, new_mb);
    if !changed {
        return Err(format!(
            "no tmpfs /{target} entry with a size= found in {path} (already fixed?)"
        ));
    }
    std::fs::write(&path, rewritten).map_err(|e| format!("write {path}: {e}"))?;
    Ok(format!(
        "Set tmpfs /{target} to size={new_mb}m in {path}. Restart CT {vmid} \
         (`pct reboot {vmid}`) for it to take effect."
    ))
}

fn finding_disabled(endpoint: &str, node: &str, vmid: u64, name: &str) -> Finding {
    Finding {
        id: format!("qemu-agent-disabled::{endpoint}::{node}::{vmid}"),
        provider: PROVIDER.to_string(),
        severity: Severity::Warn,
        title: format!("QEMU guest agent not enabled on '{name}' (vmid {vmid})"),
        detail: format!(
            "VM {vmid} on node '{node}' ({endpoint}) is running without the QEMU guest agent \
             enabled in its config. orca can't run in-guest exec/diagnostics or a clean \
             shutdown until the agent is enabled and the qemu-guest-agent package is installed \
             in the guest."
        ),
        repair: Some(RepairSpec {
            id: format!("enable::{endpoint}::{node}::{vmid}"),
            description: "Enable the QEMU guest agent in the VM config (`agent: 1`). Takes effect \
                          after the VM is powered off and on; the qemu-guest-agent package must \
                          also be installed inside the guest."
                .to_string(),
            automatic: false,
            privileged: false,
            delegate: None,
        }),
    }
}

fn finding_unresponsive(endpoint: &str, node: &str, vmid: u64, name: &str) -> Finding {
    Finding {
        id: format!("qemu-agent-unresponsive::{endpoint}::{node}::{vmid}"),
        provider: PROVIDER.to_string(),
        severity: Severity::Warn,
        title: format!("QEMU guest agent enabled but not responding on '{name}' (vmid {vmid})"),
        detail: format!(
            "VM {vmid} on node '{node}' ({endpoint}) has the guest agent enabled in config but it \
             is not answering — the qemu-guest-agent package is almost certainly not installed or \
             not running inside the guest. orca has no in-guest channel to fix this automatically."
        ),
        repair: Some(RepairSpec {
            id: format!("guest-install::{endpoint}::{node}::{vmid}"),
            description:
                "Install and start qemu-guest-agent inside the guest OS, then power-cycle \
                          the VM. orca cannot do this automatically (no in-guest channel until the \
                          agent responds)."
                    .to_string(),
            automatic: false,
            privileged: true,
            delegate: None,
        }),
    }
}

/// Parse a repair id `<action>::<endpoint>::<node>::<vmid>`.
fn parse_repair_id(id: &str) -> Option<(String, String, String, u64)> {
    let mut p = id.split("::");
    let action = p.next()?.to_string();
    let endpoint = p.next()?.to_string();
    let node = p.next()?.to_string();
    let vmid: u64 = p.next()?.parse().ok()?;
    if p.next().is_some() {
        return None;
    }
    Some((action, endpoint, node, vmid))
}

fn outcome(repair_id: &str, ok: bool, message: String) -> RepairOutcome {
    RepairOutcome {
        id: repair_id.to_string(),
        provider: PROVIDER.to_string(),
        ok,
        message,
    }
}

/// Run a repair by its `RepairSpec.id`.
pub async fn repair(args: RepairArgs) -> RepairOutcome {
    // shm-resize::<vmid>::<target>::<new_mb> — node-local conf edit, distinct
    // from the endpoint-scoped qemu-agent ids parsed below.
    if let Some(rest) = args.repair_id.strip_prefix("shm-resize::") {
        let parts: Vec<&str> = rest.split("::").collect();
        let parsed = match parts.as_slice() {
            [vmid, target, new_mb] => vmid
                .parse::<u64>()
                .ok()
                .zip(new_mb.parse::<u64>().ok())
                .map(|(v, m)| (v, target.to_string(), m)),
            _ => None,
        };
        let Some((vmid, target, new_mb)) = parsed else {
            return outcome(
                &args.repair_id,
                false,
                format!("malformed shm-resize repair id '{}'", args.repair_id),
            );
        };
        return match repair_shm_resize(vmid, &target, new_mb) {
            Ok(msg) => outcome(&args.repair_id, true, msg),
            Err(e) => outcome(&args.repair_id, false, e),
        };
    }
    let Some((action, endpoint, node, vmid)) = parse_repair_id(&args.repair_id) else {
        return outcome(
            &args.repair_id,
            false,
            format!("unrecognized repair id '{}'", args.repair_id),
        );
    };
    match action.as_str() {
        "enable" => match enable_agent(&endpoint, &node, vmid).await {
            Ok(()) => outcome(
                &args.repair_id,
                true,
                format!(
                    "Enabled the QEMU guest agent in the config for vmid {vmid} on '{node}'. \
                     Power-cycle the VM for it to take effect, and ensure qemu-guest-agent is \
                     installed inside the guest."
                ),
            ),
            Err(e) => outcome(
                &args.repair_id,
                false,
                format!("failed to enable the guest agent for vmid {vmid}: {e}"),
            ),
        },
        // No in-guest channel — return honest, actionable guidance rather than
        // pretending to remediate.
        "guest-install" => outcome(
            &args.repair_id,
            false,
            format!(
                "qemu-guest-agent must be installed inside vmid {vmid} — orca has no in-guest \
                 channel until the agent responds. In the guest run: (Debian/Ubuntu) \
                 `apt-get install -y qemu-guest-agent && systemctl enable --now qemu-guest-agent`; \
                 (RHEL/Alma/Rocky) `dnf install -y qemu-guest-agent && systemctl enable --now \
                 qemu-guest-agent`; then power-cycle the VM."
            ),
        ),
        other => outcome(
            &args.repair_id,
            false,
            format!("unknown repair action '{other}'"),
        ),
    }
}

/// Set `agent: 1` on a VM's config via the PVE API.
async fn enable_agent(endpoint: &str, node: &str, vmid: u64) -> anyhow::Result<()> {
    let cfg = resolve_config(endpoint).await?;
    let client = cfg.build_generated_client()?;
    let body = gtypes::PutUpdateVmNodesNodeQemuVmidConfigBody {
        agent: Some("1".to_string()),
        ..Default::default()
    };
    client
        .put_update_vm_nodes_node_qemu_vmid_config(node, vmid as i64, &body)
        .await
        .map_err(|e| anyhow::anyhow!("PUT vm config: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::responses::GuestConfigResponse;

    fn cfg_from(json: &str) -> GuestConfigData {
        serde_json::from_str::<GuestConfigResponse>(json)
            .unwrap()
            .data
    }

    #[test]
    fn agent_enabled_parses_bare_and_property_forms() {
        assert!(config_agent_enabled(&cfg_from(r#"{"data":{"agent":1}}"#)));
        assert!(config_agent_enabled(&cfg_from(r#"{"data":{"agent":"1"}}"#)));
        assert!(config_agent_enabled(&cfg_from(
            r#"{"data":{"agent":"enabled=1,fstrim_cloned_disks=1"}}"#
        )));
        assert!(!config_agent_enabled(&cfg_from(r#"{"data":{"agent":0}}"#)));
        assert!(!config_agent_enabled(&cfg_from(
            r#"{"data":{"agent":"0"}}"#
        )));
        assert!(!config_agent_enabled(&cfg_from(
            r#"{"data":{"agent":"enabled=0"}}"#
        )));
        // absent
        assert!(!config_agent_enabled(&cfg_from(r#"{"data":{"cores":2}}"#)));
    }

    #[test]
    fn classify_covers_the_three_states() {
        assert_eq!(classify(false, false), AgentState::Disabled);
        assert_eq!(classify(false, true), AgentState::Disabled);
        assert_eq!(classify(true, true), AgentState::Ok);
        assert_eq!(classify(true, false), AgentState::Unresponsive);
    }

    #[test]
    fn findings_carry_stable_ids_and_matching_repairs() {
        let d = finding_disabled("pve", "n1", 104, "runner");
        assert_eq!(d.id, "qemu-agent-disabled::pve::n1::104");
        assert_eq!(d.severity, Severity::Warn);
        let r = d.repair.unwrap();
        assert_eq!(r.id, "enable::pve::n1::104");
        assert!(!r.automatic && !r.privileged && r.delegate.is_none());

        let u = finding_unresponsive("pve", "n1", 104, "runner");
        assert_eq!(u.id, "qemu-agent-unresponsive::pve::n1::104");
        let ur = u.repair.unwrap();
        assert_eq!(ur.id, "guest-install::pve::n1::104");
        assert!(!ur.automatic && ur.privileged);
    }

    #[test]
    fn repair_id_round_trips() {
        let (action, endpoint, node, vmid) = parse_repair_id("enable::pve-lab::hyp1::104").unwrap();
        assert_eq!(action, "enable");
        assert_eq!(endpoint, "pve-lab");
        assert_eq!(node, "hyp1");
        assert_eq!(vmid, 104);
        assert!(parse_repair_id("enable::pve::hyp1").is_none());
        assert!(parse_repair_id("enable::pve::hyp1::notanum").is_none());
    }

    #[test]
    fn shm_trap_finding_is_high_with_matching_resize_repair() {
        let trap = crate::shm_trap::ShmTrap {
            target: "dev/shm".into(),
            tmpfs_mb: 6144,
            memory_mb: 4096,
        };
        let f = finding_shm_trap("thor", 110, "mimir", &trap);
        assert_eq!(f.id, "lxc-shm-trap::thor::110::dev/shm");
        assert_eq!(f.severity, Severity::Crit);
        let r = f.repair.unwrap();
        // suggested = half of 4096 = 2048
        assert_eq!(r.id, "shm-resize::110::dev/shm::2048");
        assert!(!r.automatic && r.privileged);
    }

    #[test]
    fn host_workload_finding_is_warn_with_no_auto_repair() {
        let f = finding_host_workload("frigg", "minio");
        assert_eq!(f.id, "host-workload::frigg::minio");
        assert_eq!(f.severity, Severity::Warn);
        assert!(f.title.contains("minio") && f.title.contains("frigg"));
        // Relocation is a manual migration — no automatic repair.
        assert!(f.repair.is_none());
    }

    #[test]
    fn malformed_shm_resize_id_fails_cleanly() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let out = rt.block_on(repair(RepairArgs {
            provider: "proxmox".into(),
            repair_id: "shm-resize::notanum::dev/shm".into(),
            confirm: true,
        }));
        assert!(!out.ok);
        assert!(out.message.contains("malformed"));
    }

    #[test]
    fn unknown_diagnostics_op_is_an_error() {
        let r = dispatch("proxmox.__diagnostics.bogus", serde_json::json!({})).unwrap();
        assert!(r.is_err());
        // A non-diagnostics name falls through.
        assert!(dispatch("proxmox.__unit.list", serde_json::json!({})).is_none());
    }

    #[test]
    fn guest_install_repair_is_honest_no_channel_guidance() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let out = rt.block_on(repair(RepairArgs {
            provider: "proxmox".into(),
            repair_id: "guest-install::pve::n1::104".into(),
            confirm: true,
        }));
        assert!(!out.ok, "no in-guest channel — must not claim success");
        assert!(out.message.contains("qemu-guest-agent"));
        assert_eq!(out.id, "guest-install::pve::n1::104");
    }
}
