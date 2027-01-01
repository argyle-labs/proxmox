use plugin_toolkit::contract::CallerIdentity;
use plugin_toolkit::contract::plan::{ExecutionPlan, PlannedChange};
use plugin_toolkit::prelude::*;

#[orca::object(
    verbatim,
    description = "A dry-run plan, or the verb's record of what it applied."
)]
#[orca(untagged)]
pub enum Change<T> {
    Plan(Box<ExecutionPlan>),
    Applied(T),
}

impl<T> From<ExecutionPlan> for Change<T> {
    fn from(plan: ExecutionPlan) -> Self {
        Self::Plan(Box::new(plan))
    }
}

pub fn authorize_apply(tool: &str, caller: Option<&CallerIdentity>) -> Result<()> {
    plugin_toolkit::authz::require_caller_admin(&format!("{tool}: apply"), caller)
}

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
