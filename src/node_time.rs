//! Node clock and timezone consistency, from `/nodes/{node}/time`.
//!
//! Cluster nodes that disagree on the time break corosync, TLS, and backup
//! schedules; nodes that disagree on the timezone run the same job schedule at
//! different wall-clock hours. Both are read here; setting them is a later
//! slice.

use plugin_toolkit::contract::diagnostics::{Finding, Severity};
use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::Value;

use crate::backup::{enc, raw_get_data};
use crate::tools::for_each_enabled_endpoint;

/// Clock offset from the plugin host past which a node is flagged. Wide
/// enough to absorb API round-trip time.
pub const SKEW_WARN_SECS: i64 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeTime {
    pub node: String,
    pub timezone: String,
    /// Node UTC epoch seconds minus the plugin host's, at the time of the read.
    pub offset_secs: i64,
}

pub fn findings(scope: &str, nodes: &[NodeTime]) -> Vec<Finding> {
    let mut out = Vec::new();
    for n in nodes
        .iter()
        .filter(|n| n.offset_secs.abs() > SKEW_WARN_SECS)
    {
        out.push(Finding {
            id: format!("node-clock-skew::{scope}::{}", n.node),
            provider: "proxmox".into(),
            severity: Severity::Warn,
            title: format!("Node '{}' clock is off by {}s", n.node, n.offset_secs),
            detail: "The node's clock disagrees with the orca host by more than \
                     SKEW_WARN_SECS. Check that chrony is running and reaching its servers."
                .replace("SKEW_WARN_SECS", &format!("{SKEW_WARN_SECS}s")),
            repair: None,
        });
    }
    let mut zones: Vec<&str> = nodes.iter().map(|n| n.timezone.as_str()).collect();
    zones.sort_unstable();
    zones.dedup();
    if zones.len() > 1 {
        out.push(Finding {
            id: format!("node-timezone-mismatch::{scope}"),
            provider: "proxmox".into(),
            severity: Severity::Warn,
            title: format!("Cluster '{scope}' nodes use {} timezones", zones.len()),
            detail: format!(
                "Nodes report: {}. Job schedules run in each node's local time, so the \
                 same schedule fires at different hours.",
                nodes
                    .iter()
                    .map(|n| format!("{}={}", n.node, n.timezone))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            repair: None,
        });
    }
    out
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

async fn diagnose_endpoint(cfg: &crate::Config, endpoint: &str) -> Result<Vec<Finding>> {
    let http = cfg.build_reqwest_client()?;
    let client = cfg.build_generated_client()?;
    let scope = crate::cluster::fetch_cluster_status(&client)
        .await
        .ok()
        .and_then(|s| s.name)
        .unwrap_or_else(|| endpoint.to_string());
    let nodes = raw_get_data(&http, &cfg.base_url, "nodes").await?;
    let mut times = Vec::new();
    for n in nodes.as_array().into_iter().flatten() {
        if n.get("status").and_then(Value::as_str) != Some("online") {
            continue;
        }
        let Some(node) = n.get("node").and_then(Value::as_str) else {
            continue;
        };
        let before = now_secs();
        match raw_get_data(&http, &cfg.base_url, &format!("nodes/{}/time", enc(node))).await {
            Ok(t) => {
                let after = now_secs();
                let (Some(tz), Some(time)) = (
                    t.get("timezone").and_then(Value::as_str),
                    t.get("time").and_then(Value::as_i64),
                ) else {
                    continue;
                };
                times.push(NodeTime {
                    node: node.to_string(),
                    timezone: tz.to_string(),
                    offset_secs: time - (before + after) / 2,
                });
            }
            Err(e) => tracing::warn!(endpoint, node, error = %e, "node time unreadable"),
        }
    }
    Ok(findings(&scope, &times))
}

/// Clock skew and timezone findings for every enabled endpoint.
pub async fn diagnose_node_time() -> Vec<Finding> {
    let mut f = for_each_enabled_endpoint("diagnostics.node_time", |cfg, ep| async move {
        diagnose_endpoint(&cfg, &ep.name).await
    })
    .await;
    let mut seen = std::collections::HashSet::new();
    f.retain(|x| seen.insert(x.id.clone()));
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(node: &str, tz: &str, off: i64) -> NodeTime {
        NodeTime {
            node: node.into(),
            timezone: tz.into(),
            offset_secs: off,
        }
    }

    #[test]
    fn agreeing_nodes_are_quiet() {
        assert!(findings("c", &[t("a", "UTC", 2), t("b", "UTC", -SKEW_WARN_SECS)]).is_empty());
    }

    #[test]
    fn skew_and_zone_split_are_flagged() {
        let f = findings("c", &[t("a", "UTC", 0), t("b", "America/Denver", -95)]);
        let ids: Vec<_> = f.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["node-clock-skew::c::b", "node-timezone-mismatch::c"]
        );
        assert!(f[1].detail.contains("b=America/Denver"));
    }
}
