//! `proxmox.guest_agent.audit`: fleet compliance with the rule that every VM
//! runs the QEMU guest agent.
//!
//! Unlike the diagnose provider, which only looks at running VMs, this covers
//! every non-template VM, stopped ones included, so a VM that is rarely booted
//! still shows up as non-compliant. LXC guests need no agent and are left out.

use plugin_toolkit::prelude::*;

use crate::diagnostics::config_agent_enabled;
use crate::generated::{self, types as gtypes};
use crate::tools::resolve_config;
use crate::{GuestKind, fetch_guest_config};

#[derive(clap::Args, Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GuestAgentAuditArgs {
    #[arg(long)]
    pub endpoint: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentCompliance {
    /// Enabled in config and answering a ping.
    Compliant,
    /// Enabled in config; the VM is stopped so the guest side is unverified.
    EnabledUnverified,
    /// Enabled in config but not answering: the in-guest package is missing.
    Unresponsive,
    /// Not enabled in the VM config.
    Disabled,
    /// The VM config could not be read.
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AgentAuditRow {
    pub node: String,
    pub vmid: u64,
    pub name: String,
    pub running: bool,
    pub state: AgentCompliance,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct AgentAuditReport {
    pub total: usize,
    pub compliant: usize,
    pub rows: Vec<AgentAuditRow>,
}

pub fn classify(config: Option<bool>, running: bool, ping_ok: bool) -> AgentCompliance {
    match (config, running, ping_ok) {
        (None, _, _) => AgentCompliance::Unknown,
        (Some(false), _, _) => AgentCompliance::Disabled,
        (Some(true), false, _) => AgentCompliance::EnabledUnverified,
        (Some(true), true, true) => AgentCompliance::Compliant,
        (Some(true), true, false) => AgentCompliance::Unresponsive,
    }
}

pub fn summarize(mut rows: Vec<AgentAuditRow>) -> AgentAuditReport {
    rows.sort_by_key(|r| (r.state == AgentCompliance::Compliant, r.vmid));
    AgentAuditReport {
        total: rows.len(),
        compliant: rows
            .iter()
            .filter(|r| r.state == AgentCompliance::Compliant)
            .count(),
        rows,
    }
}

/// Every non-template VM on the endpoint, non-compliant first.
#[orca_tool(
    domain = "proxmox",
    verb = "guest_agent.audit",
    execute_gated = false,
    role = "read"
)]
async fn proxmox_guest_agent_audit(
    args: GuestAgentAuditArgs,
    _ctx: &ToolCtx,
) -> Result<AgentAuditReport> {
    let cfg = resolve_config(&args.endpoint).await?;
    let http = cfg.build_reqwest_client()?;
    let client = generated::Client::new_with_client(&cfg.base_url, http.clone());
    let items = client
        .get_resources_cluster_resources(Some(gtypes::GetResourcesClusterResourcesType::Vm))
        .await
        .map_err(|e| anyhow!("cluster resources: {e}"))?
        .into_inner();
    let mut rows = Vec::new();
    for e in items {
        if e.type_ != gtypes::GetResourcesClusterResourcesResponseItemType::Qemu
            || e.template.unwrap_or(false)
        {
            continue;
        }
        let (Some(node), Some(vmid)) = (e.node, e.vmid) else {
            continue;
        };
        let vmid = vmid as u64;
        let running = e.status.as_deref() == Some("running");
        let config = fetch_guest_config(&http, &cfg.base_url, &node, GuestKind::Qemu, vmid)
            .await
            .ok()
            .map(|c| config_agent_enabled(&c.data));
        let ping_ok = config == Some(true)
            && running
            && client
                .post_ping_nodes_node_qemu_vmid_agent_ping(&node, vmid as i64)
                .await
                .is_ok();
        rows.push(AgentAuditRow {
            name: e.name.unwrap_or_else(|| format!("vmid-{vmid}")),
            node,
            vmid,
            running,
            state: classify(config, running, ping_ok),
        });
    }
    Ok(summarize(rows))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stopped_vms_are_judged_on_config_alone() {
        use AgentCompliance::*;
        assert_eq!(classify(Some(false), false, false), Disabled);
        assert_eq!(classify(Some(true), false, false), EnabledUnverified);
        assert_eq!(classify(Some(true), true, true), Compliant);
        assert_eq!(classify(Some(true), true, false), Unresponsive);
        assert_eq!(classify(None, true, false), Unknown);
    }

    #[test]
    fn summary_lists_non_compliant_first() {
        let row = |vmid, state| AgentAuditRow {
            node: "n".into(),
            vmid,
            name: "v".into(),
            running: true,
            state,
        };
        let r = summarize(vec![
            row(100, AgentCompliance::Compliant),
            row(103, AgentCompliance::Disabled),
        ]);
        assert_eq!((r.total, r.compliant), (2, 1));
        assert_eq!(r.rows[0].vmid, 103);
    }
}
