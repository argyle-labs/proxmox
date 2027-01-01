use crate::GuestKind;
use crate::endpoints::for_each_enabled_endpoint;
use crate::pve_config::{LxcConfig, QemuConfig};
use crate::responses::{ResourceType, cluster_resources};
use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::contract::diagnostics::{
    DiagnoseArgs, DiagnosticsProvider, Finding, FindingKind, Severity,
};
use plugin_toolkit::serde_json;

pub struct ProxmoxDiagnostics;

impl DiagnosticsProvider for ProxmoxDiagnostics {
    fn name(&self) -> &str {
        KIND
    }

    fn kinds(&self) -> Vec<FindingKind> {
        vec![FindingKind::from(KIND)]
    }

    fn diagnose(&self, args: DiagnoseArgs) -> BoxFuture<'_, anyhow::Result<Vec<Finding>>> {
        Box::pin(async move { Ok(diagnose(args).await) })
    }
}

pub const KIND: &str = "proxmox";
const AGENT_PING_OP: &str = "proxmox.post_ping_nodes_node_qemu_vmid_agent_ping";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AgentState {
    Ok,
    Disabled,
    Unresponsive,
}

fn classify(enabled_in_config: bool, ping_ok: bool) -> AgentState {
    if !enabled_in_config {
        AgentState::Disabled
    } else if ping_ok {
        AgentState::Ok
    } else {
        AgentState::Unresponsive
    }
}

fn config_agent_enabled(cfg: &QemuConfig) -> bool {
    cfg.agent.as_ref().is_some_and(|a| a.enabled)
}

pub async fn diagnose(args: DiagnoseArgs) -> Vec<Finding> {
    let mut findings = diagnose_qemu_agents(args).await;
    findings.extend(diagnose_lxc_shm_traps().await);
    findings.extend(diagnose_host_workloads());
    findings.extend(crate::overallocation::diagnose_overallocation().await);
    findings.extend(crate::memory::diagnose_memory().await);
    findings.extend(diagnose_guest_mounts());
    findings.extend(crate::backup_jobs::diagnose_backup_jobs().await);
    findings.extend(crate::bind_mounts::diagnose_bind_mounts());
    findings.extend(crate::thin_pool::diagnose_thin_pools().await);
    findings.extend(crate::stale_snapshots::diagnose_stale_snapshots().await);
    findings
}

fn diagnose_guest_mounts() -> Vec<Finding> {
    let dir = std::path::Path::new("/etc/pve/lxc");
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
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
        source: String::new(),
        kind: FindingKind::from(crate::diagnostics::KIND),
        subject: format!("guest-mount::{node}::{}", f.id),
        severity,
        cause: headline,
        detail: format!(
            "{}\n\nNode '{node}', CT {vmid} ('{name}'). A bind mount cannot be quota'd by the \
             hypervisor, so the only way to bound it is to move the source onto a dedicated \
             volume (`pct set {vmid} -mpN <storage>:<size>,mp=<target>`) or to cap the writer. \
             Note that a scratch directory measures 0 bytes at rest, so a level-based check \
             never sees this — only the configuration does.",
            f.detail
        ),
        remediation: Vec::new(),
    }
}

fn diagnose_host_workloads() -> Vec<Finding> {
    let node = local_node();
    crate::host_workloads::scan_host_workloads()
        .into_iter()
        .map(|label| finding_host_workload(&node, &label))
        .collect()
}

fn finding_host_workload(node: &str, label: &str) -> Finding {
    Finding {
        source: String::new(),
        kind: FindingKind::from(crate::diagnostics::KIND),
        subject: format!("host-workload::{node}::{label}"),
        severity: Severity::Warn,
        cause: format!(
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
        remediation: Vec::new(),
    }
}

async fn diagnose_qemu_agents(_args: DiagnoseArgs) -> Vec<Finding> {
    for_each_enabled_endpoint("diagnostics.qemu_agent", |_, ep| async move {
        let items = cluster_resources(&ep.name, Some("vm"))?;

        let mut findings = Vec::new();
        for e in items {
            if !matches!(e.type_, ResourceType::Qemu) {
                continue;
            }
            if e.template.unwrap_or(false) {
                continue;
            }
            if e.status.as_deref() != Some("running") {
                continue;
            }
            let (node, vmid) = match (e.node, e.vmid) {
                (Some(n), Some(v)) if !n.is_empty() && v > 0 => (n, v as u64),
                _ => continue,
            };
            let name = e.name.unwrap_or_else(|| format!("vmid-{vmid}"));

            let config = match crate::pve::call::<QemuConfig>(
                crate::backup::config_op(GuestKind::Qemu, "get"),
                &ep.name,
                serde_json::json!({ "node": node, "vmid": vmid }),
            ) {
                Ok(c) => c,
                Err(err) => {
                    tracing::debug!(node = %node, vmid, error = %err,
                            "qemu-agent diag: guest_config failed (guest may have been deleted)");
                    continue;
                }
            };
            let enabled = config_agent_enabled(&config);

            let ping_ok = if enabled {
                crate::pve::call::<serde_json::Value>(
                    AGENT_PING_OP,
                    &ep.name,
                    serde_json::json!({ "node": node, "vmid": vmid }),
                )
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

pub(crate) fn local_node() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "local".to_string())
}

fn ct_name(conf: &str) -> Option<String> {
    conf.lines()
        .find_map(|l| l.trim().strip_prefix("hostname:"))
        .map(|v| v.trim().to_string())
        .filter(|s| !s.is_empty())
}

async fn diagnose_lxc_shm_traps() -> Vec<Finding> {
    for_each_enabled_endpoint("diagnostics.shm_trap", |_, ep| async move {
        shm_findings(&ep.name)
    })
    .await
}

fn shm_findings(endpoint: &str) -> anyhow::Result<Vec<Finding>> {
    let resources = crate::pve::get(endpoint, "cluster/resources?type=vm")?;
    let mut findings = Vec::new();
    for (node, vmid, name) in lxc_guests(&resources) {
        let config = match ct_config(endpoint, &node, vmid) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(vmid, error = %e, "shm-trap: CT config read failed");
                continue;
            }
        };
        if let Some(why) = config.rejected.get("lxc") {
            findings.push(finding_unreadable_lxc(endpoint, &node, vmid, &name, why));
        }
        for trap in ct_traps(&config) {
            findings.push(finding_shm_trap(endpoint, &node, vmid, &name, &trap));
        }
    }
    Ok(findings)
}

fn ct_config(endpoint: &str, node: &str, vmid: u64) -> anyhow::Result<LxcConfig> {
    let data = crate::pve::get(endpoint, &format!("nodes/{node}/lxc/{vmid}/config"))?;
    let map = data
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("CT {vmid} config is not an object"))?;
    Ok(LxcConfig::from_map_ctx(&format!("{endpoint}/{vmid}"), map))
}

fn ct_traps(config: &LxcConfig) -> Vec<crate::shm_trap::ShmTrap> {
    crate::shm_trap::classify_traps(&crate::shm_trap::parse_lxc_conf(&conf_lines(config)))
}

fn lxc_guests(resources: &serde_json::Value) -> Vec<(String, u64, String)> {
    resources
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| r.get("type").and_then(serde_json::Value::as_str) == Some("lxc"))
        .filter(|r| r.get("template").and_then(serde_json::Value::as_u64) != Some(1))
        .filter_map(|r| {
            let node = r.get("node")?.as_str()?.to_string();
            let vmid = r.get("vmid")?.as_u64()?;
            let name = r
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("ct-{vmid}"));
            Some((node, vmid, name))
        })
        .collect()
}

fn conf_lines(config: &LxcConfig) -> String {
    let mut out = String::new();
    if let Some(mem) = config.memory {
        out.push_str(&format!("memory: {mem}\n"));
    }
    for (k, v) in config.lxc.iter().flat_map(|raw| &raw.0) {
        out.push_str(&format!("{k}: {v}\n"));
    }
    out
}

fn finding_unreadable_lxc(endpoint: &str, node: &str, vmid: u64, name: &str, why: &str) -> Finding {
    Finding {
        source: String::new(),
        kind: FindingKind::from(crate::diagnostics::KIND),
        subject: format!("lxc-raw-unreadable::{endpoint}::{node}::{vmid}"),
        severity: Severity::Warn,
        cause: format!("CT {vmid} ('{name}') has raw lxc entries that failed validation"),
        detail: format!(
            "The raw lxc.* entries in CT {vmid} on node '{node}' ({endpoint}) failed validation \
             ({why}), so orca ignores them: its shm traps are not checked and its memory is never \
             repaired automatically. Inspect /etc/pve/lxc/{vmid}.conf by hand."
        ),
        remediation: Vec::new(),
    }
}

fn finding_shm_trap(
    _endpoint: &str,
    node: &str,
    vmid: u64,
    name: &str,
    trap: &crate::shm_trap::ShmTrap,
) -> Finding {
    let suggested = crate::shm_trap::suggested_memory_mb(trap.tmpfs_mb);
    Finding {
        source: String::new(),
        kind: FindingKind::from(crate::diagnostics::KIND),
        subject: format!("lxc-shm-trap::{node}::{vmid}::{}", trap.target),
        severity: Severity::Crit,
        cause: format!(
            "CT {vmid} ('{name}') tmpfs /{} is {} MiB but the memory cap is {} MiB — OOM-kill risk",
            trap.target, trap.tmpfs_mb, trap.memory_mb
        ),
        detail: format!(
            "The tmpfs mount /{tgt} in CT {vmid} on node '{node}' is sized {tmpfs} MiB, which is \
             at/above the container's {mem} MiB memory cgroup. tmpfs pages count against that \
             cgroup, so filling /{tgt} (e.g. a Plex/Jellyfin transcode writing to /dev/shm) pushes \
             the CT past its limit and the kernel OOM-kills the process — a crash-loop. Raise the \
             CT's memory (suggested {suggested} MiB, leaving headroom for the workload) or cap the \
             tmpfs below the memory limit by hand.",
            tgt = trap.target,
            tmpfs = trap.tmpfs_mb,
            mem = trap.memory_mb,
        ),
        remediation: Vec::new(),
    }
}
fn finding_disabled(endpoint: &str, node: &str, vmid: u64, name: &str) -> Finding {
    Finding {
        source: String::new(),
        kind: FindingKind::from(crate::diagnostics::KIND),
        subject: format!("qemu-agent-disabled::{endpoint}::{node}::{vmid}"),
        severity: Severity::Warn,
        cause: format!("QEMU guest agent not enabled on '{name}' (vmid {vmid})"),
        detail: format!(
            "VM {vmid} on node '{node}' ({endpoint}) is running without the QEMU guest agent \
             enabled in its config. orca can't run in-guest exec/diagnostics or a clean \
             shutdown until the agent is enabled and the qemu-guest-agent package is installed \
             in the guest."
        ),
        remediation: Vec::new(),
    }
}

fn finding_unresponsive(endpoint: &str, node: &str, vmid: u64, name: &str) -> Finding {
    Finding {
        source: String::new(),
        kind: FindingKind::from(crate::diagnostics::KIND),
        subject: format!("qemu-agent-unresponsive::{endpoint}::{node}::{vmid}"),
        severity: Severity::Warn,
        cause: format!("QEMU guest agent enabled but not responding on '{name}' (vmid {vmid})"),
        detail: format!(
            "VM {vmid} on node '{node}' ({endpoint}) has the guest agent enabled in config but it \
             is not answering — the qemu-guest-agent package is almost certainly not installed or \
             not running inside the guest. orca has no in-guest channel to fix this automatically."
        ),
        remediation: Vec::new(),
    }
}
