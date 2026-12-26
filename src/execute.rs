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

/// Admin is required to plan a mutating verb as well as to apply it: a dry run
/// reads the same state and reveals what would change. Checked before any read.
pub fn require_admin(tool: &str, caller: Option<&CallerIdentity>) -> Result<()> {
    plugin_toolkit::authz::require_caller_admin(tool, caller)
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
