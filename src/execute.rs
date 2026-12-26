//! Execute opt-in for verbs that plan their own changes.
//!
//! These verbs set `execute_gated = false` and take their own `execute` flag,
//! because orca's central gate can only echo the inputs while the verb can say
//! exactly which config keys and files it would change. Opting out of the
//! central gate also opts out of the role check orca runs inside it, so
//! [`authorize_execute`] replaces it: execute is refused unless the call
//! carries an admin caller identity.

use plugin_toolkit::contract::CallerIdentity;
use plugin_toolkit::contract::plan::{ExecutionPlan, PlannedChange};
use plugin_toolkit::prelude::*;

/// A dry-run plan, or the verb's record of what it applied.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum Change<T> {
    Plan(Box<ExecutionPlan>),
    Applied(T),
}

impl<T> From<ExecutionPlan> for Change<T> {
    fn from(plan: ExecutionPlan) -> Self {
        Self::Plan(Box::new(plan))
    }
}

/// Fail closed: applying changes needs an identified admin caller. A call with
/// no caller identity is refused, never assumed trusted.
pub fn authorize_execute(tool: &str, caller: Option<&CallerIdentity>) -> Result<()> {
    plugin_toolkit::authz::require_caller_admin(&format!("{tool}: execute"), caller)
}

/// The detailed dry-run plan for `args`. An empty `changes` list is stated in
/// the summary so it never reads as "plan detail not implemented".
pub fn plan<A: Serialize>(
    tool: &str,
    args: &A,
    summary: String,
    changes: Vec<PlannedChange>,
) -> Result<ExecutionPlan> {
    let inputs = plugin_toolkit::serde_json::to_value(args)?;
    let summary = if changes.is_empty() {
        format!("{summary}; nothing to change")
    } else {
        summary
    };
    Ok(ExecutionPlan::generic(tool, inputs.into()).detailed(summary, changes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_plan_says_nothing_to_change() {
        let p = plan("proxmox.x", &serde_json::json!({}), "do x".into(), vec![]).unwrap();
        assert!(p.dry_run && p.detailed);
        assert!(p.summary.ends_with("nothing to change"), "{}", p.summary);
    }
}

#[cfg(test)]
mod admin_gate_tests {
    use plugin_toolkit::contract::config::Config;
    use plugin_toolkit::contract::mesh_relay::RelayingPeer;
    use plugin_toolkit::contract::{CallerIdentity, ToolCtx};
    use plugin_toolkit::serde_json::{self, json};

    fn caller(role: &str) -> CallerIdentity {
        CallerIdentity {
            user_id: "u".into(),
            username: "op".into(),
            role: role.into(),
            can_mutate: role == "admin",
        }
    }

    fn ctx() -> ToolCtx {
        ToolCtx::new(std::sync::Arc::new(Config::sandboxed()))
    }

    fn relayed_host_admin() -> ToolCtx {
        let mut ctx = ctx().with_auth(caller("admin"));
        ctx.register_service(RelayingPeer("peer".into()));
        ctx
    }

    /// Every admin verb refuses a call with no caller, a non-admin caller, and
    /// a relayed call whose only identity is the host's own, before any read.
    #[tokio::test]
    async fn every_admin_verb_refuses_a_non_admin_and_a_relayed_call() {
        macro_rules! refused {
            ($f:path, $verb:literal, $args:expr) => {
                for ctx in [ctx(), ctx().with_auth(caller("read")), relayed_host_admin()] {
                    let args = serde_json::from_value($args).expect($verb);
                    let err = $f(args, &ctx).await.err().expect($verb);
                    let msg = err.to_string();
                    assert!(
                        msg.contains($verb) && msg.contains("permission denied"),
                        "{}: {msg}",
                        $verb
                    );
                }
            };
        }
        let ep = || json!({"endpoint": "pve"});
        refused!(
            crate::access::proxmox_access_bootstrap,
            "proxmox.access_bootstrap",
            ep()
        );
        refused!(
            crate::backup_jobs::proxmox_backup_job_upsert,
            "proxmox.backup_job.upsert",
            json!({"endpoint": "pve", "id": "j"})
        );
        refused!(
            crate::backup_jobs::proxmox_backup_job_delete,
            "proxmox.backup_job.delete",
            json!({"endpoint": "pve", "id": "j"})
        );
        refused!(
            crate::backup_jobs::proxmox_guest_pxarexclude,
            "proxmox.guest.pxarexclude",
            json!({"endpoint": "pve", "ctid": 1, "patterns": []})
        );
        refused!(
            crate::deploy::deploy_target_upsert,
            "proxmox.deploy_target_upsert",
            json!({"endpoint": "pve", "kind": "lxc", "node": "n", "storage": "s", "cores": 1, "memory_mb": 1})
        );
        refused!(
            crate::deploy::deploy_target_delete,
            "proxmox.deploy_target_delete",
            json!({"endpoint": "pve", "kind": "lxc"})
        );
        refused!(
            crate::disk_grow::proxmox_guest_disk_grow,
            "proxmox.guest.disk.grow",
            json!({"endpoint": "pve", "node": "n", "vmid": 1, "disk": "scsi0", "grow_gib": 1})
        );
        refused!(
            crate::guest_file::proxmox_guest_file_pull,
            "proxmox.guest.file_pull",
            json!({"vmid": 1, "kind": "lxc", "guest_path": "/a", "dest_dir": "/b", "dest_name": "c"})
        );
        refused!(
            crate::guest_label::proxmox_guest_label_apply,
            "proxmox.guest.label.apply",
            ep()
        );
        refused!(
            crate::guest_migration::proxmox_guest_migration_plan,
            "proxmox.guest.migration.plan",
            json!({"endpoint": "pve", "sourceVmid": 1, "targetVmid": 2})
        );
        refused!(
            crate::guest_mounts::proxmox_guest_mounts,
            "proxmox.guest.mounts",
            json!({"endpoint": "pve", "vmid": 1})
        );
        refused!(
            crate::guest_standard::proxmox_guest_standard_apply,
            "proxmox.guest.standard.apply",
            json!({"endpoint": "pve", "ctid": 1})
        );
        refused!(
            crate::guest_standard::proxmox_guest_update,
            "proxmox.guest.update",
            json!({"endpoint": "pve", "ctid": 1})
        );
        refused!(
            crate::guest_unprivileged::proxmox_guest_unprivileged,
            "proxmox.guest.unprivileged",
            json!({"endpoint": "pve", "vmid": 1})
        );
        refused!(
            crate::mount_to_volume::proxmox_guest_mount_to_volume,
            "proxmox.guest.mount.to_volume",
            json!({"endpoint": "pve", "vmid": 1, "key": "mp0", "storage": "s", "sizeGib": 1})
        );
        refused!(
            crate::thin_discard::proxmox_thin_enable_discard,
            "proxmox.thin.enable_discard",
            json!({"endpoint": "pve", "node": "n", "vmid": 1})
        );
        refused!(
            crate::tools::proxmox_action,
            "proxmox.action",
            json!({"endpoint": "pve", "node": "n", "vmid": 1, "action": "start"})
        );
        refused!(
            crate::guest_config::proxmox_guest_config_raw,
            "proxmox.guest.config_raw",
            json!({"endpoint": "pve", "vmid": 1})
        );
    }
}
