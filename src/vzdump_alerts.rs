//! Alerts on the outcome of the latest vzdump task per node.
//!
//! PVE marks a task that finished with warnings (`WARNINGS: n`) the same way
//! as a failed one in its notification mails, which trains people to ignore
//! the alerts. This classifies the exit status: a warnings-only run is `Info`
//! and a real failure is `Warn`. A node with no vzdump task in its recent
//! history is reported too, because a scheduler that stopped firing produces
//! no mail at all.

use plugin_toolkit::contract::diagnostics::{Finding, Severity};
use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::Value;

use crate::Config;
use crate::backup::{enc, raw_get_data};
use crate::tools::for_each_enabled_endpoint;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Warnings,
    Failed,
    Running,
}

/// Classify a task's `status` field. Running tasks have none.
pub fn classify(status: Option<&str>) -> Outcome {
    match status.map(str::trim) {
        None | Some("") => Outcome::Running,
        Some("OK") => Outcome::Ok,
        Some(s) if s.starts_with("WARNINGS") => Outcome::Warnings,
        Some(_) => Outcome::Failed,
    }
}

/// The newest finished vzdump task in a `/nodes/{node}/tasks` listing, as
/// `(upid, status, endtime)`.
pub fn latest_finished(tasks: &Value) -> Option<(String, String, i64)> {
    tasks
        .as_array()?
        .iter()
        .filter(|t| t.get("type").and_then(Value::as_str) == Some("vzdump"))
        .filter_map(|t| {
            Some((
                t.get("upid")?.as_str()?.to_string(),
                t.get("status")?.as_str()?.to_string(),
                t.get("endtime")?.as_i64()?,
            ))
        })
        .max_by_key(|(_, _, end)| *end)
}

pub fn finding_for(
    scope: &str,
    node: &str,
    latest: Option<&(String, String, i64)>,
) -> Option<Finding> {
    let mk = |kind: &str, severity, title: String, detail: String| Finding {
        id: format!("vzdump-{kind}::{scope}::{node}"),
        provider: "proxmox".to_string(),
        severity,
        title,
        detail,
        repair: None,
    };
    let Some((upid, status, _)) = latest else {
        return Some(mk(
            "silent",
            Severity::Warn,
            format!("No vzdump task in node '{node}' recent history"),
            "No backup task has run on this node recently. If a job should cover its \
             guests, its schedule is not firing and no failure mail will be sent."
                .to_string(),
        ));
    };
    match classify(Some(status)) {
        Outcome::Ok | Outcome::Running => None,
        Outcome::Warnings => Some(mk(
            "warnings",
            Severity::Info,
            format!("Last vzdump on node '{node}' finished with warnings"),
            format!(
                "Task {upid} ended '{status}'. Every guest was still backed up; PVE \
                 notifications report this as a failure. Read the task log for the warning."
            ),
        )),
        Outcome::Failed => Some(mk(
            "failed",
            Severity::Warn,
            format!("Last vzdump on node '{node}' failed"),
            format!("Task {upid} ended '{status}'. Read the task log for the failing guest."),
        )),
    }
}

/// Whether any enabled job may run on `node`. A node no job targets has no
/// vzdump history by design.
pub fn scheduled_on(jobs: &[crate::backup_jobs::BackupJob], node: &str) -> bool {
    jobs.iter()
        .any(|j| j.enabled && j.node.as_deref().is_none_or(|n| n == node))
}

async fn diagnose_endpoint(cfg: &Config, endpoint: &str) -> Result<Vec<Finding>> {
    let http = cfg.build_reqwest_client()?;
    let client = cfg.build_generated_client()?;
    let scope = crate::cluster::fetch_cluster_status(&client)
        .await
        .ok()
        .and_then(|s| s.name)
        .unwrap_or_else(|| endpoint.to_string());
    let jobs = crate::backup_jobs::parse_jobs(
        &raw_get_data(&http, &cfg.base_url, "cluster/backup").await?,
    );
    let nodes = raw_get_data(&http, &cfg.base_url, "nodes").await?;
    let mut findings = Vec::new();
    for n in nodes.as_array().into_iter().flatten() {
        if n.get("status").and_then(Value::as_str) != Some("online") {
            continue;
        }
        let Some(node) = n.get("node").and_then(Value::as_str) else {
            continue;
        };
        let path = format!("nodes/{}/tasks?typefilter=vzdump&limit=50", enc(node));
        match raw_get_data(&http, &cfg.base_url, &path).await {
            Ok(tasks) => {
                let latest = latest_finished(&tasks);
                if latest.is_none() && !scheduled_on(&jobs, node) {
                    continue;
                }
                findings.extend(finding_for(&scope, node, latest.as_ref()));
            }
            Err(e) => {
                tracing::warn!(endpoint, node, error = %e, "vzdump alerts: task history unreadable")
            }
        }
    }
    Ok(findings)
}

/// Latest-vzdump findings for every enabled endpoint, deduplicated per cluster.
pub async fn diagnose_vzdump_alerts() -> Vec<Finding> {
    let mut findings =
        for_each_enabled_endpoint("diagnostics.vzdump_alerts", |cfg, ep| async move {
            diagnose_endpoint(&cfg, &ep.name).await
        })
        .await;
    let mut seen = std::collections::HashSet::new();
    findings.retain(|f| seen.insert(f.id.clone()));
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_toolkit::serde_json::json;

    #[test]
    fn warnings_are_not_failures() {
        assert_eq!(classify(Some("OK")), Outcome::Ok);
        assert_eq!(classify(Some("WARNINGS: 2")), Outcome::Warnings);
        assert_eq!(classify(Some("job errors")), Outcome::Failed);
        assert_eq!(classify(None), Outcome::Running);
    }

    #[test]
    fn newest_finished_vzdump_is_judged() {
        let tasks = json!([
            {"type": "vzdump", "upid": "a", "status": "job errors", "endtime": 10},
            {"type": "vzdump", "upid": "b", "status": "WARNINGS: 1", "endtime": 20},
            {"type": "vzdump", "upid": "c", "starttime": 30},
            {"type": "qmstart", "upid": "d", "status": "OK", "endtime": 40},
        ]);
        let latest = latest_finished(&tasks).unwrap();
        assert_eq!(latest.0, "b");
        let f = finding_for("c", "frigg", Some(&latest)).unwrap();
        assert_eq!(
            (f.id.as_str(), f.severity),
            ("vzdump-warnings::c::frigg", Severity::Info)
        );
    }

    #[test]
    fn silent_only_where_a_job_targets_the_node() {
        use crate::backup_jobs::parse_job;
        let pinned =
            parse_job(&json!({"id": "j", "schedule": "01:00", "all": 1, "node": "a"})).unwrap();
        assert!(scheduled_on(std::slice::from_ref(&pinned), "a"));
        assert!(!scheduled_on(std::slice::from_ref(&pinned), "b"));
        assert!(!scheduled_on(&[], "a"));
    }

    #[test]
    fn ok_is_quiet_and_no_history_is_silent_outage() {
        let ok = ("u".to_string(), "OK".to_string(), 1);
        assert!(finding_for("c", "n", Some(&ok)).is_none());
        let silent = finding_for("c", "n", None).unwrap();
        assert_eq!(silent.id, "vzdump-silent::c::n");
        let failed = ("u".to_string(), "unable to connect".to_string(), 1);
        assert_eq!(
            finding_for("c", "n", Some(&failed)).unwrap().severity,
            Severity::Warn
        );
    }
}
