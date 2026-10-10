//! Backup freshness: a guest an enabled vzdump job covers whose newest backup
//! is older than the job's schedule allows. This catches a job that keeps
//! running yet keeps failing for one guest, and a target (such as PBS) that
//! stopped accepting backups, neither of which the coverage check sees.

use std::collections::HashMap;

use plugin_toolkit::contract::diagnostics::{Finding, Severity};
use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::Value;

use crate::Config;
use crate::backup::{enc, raw_get_data};
use crate::backup_jobs::{BackupJob, GuestRow, guest_rows, parse_jobs, selects};
use crate::generated::{self, types as gtypes};
use crate::tools::for_each_enabled_endpoint;

/// Allowed age for a daily (or more frequent) schedule: one missed run plus
/// slack for a long queue.
pub const DAILY_MAX_AGE_H: u64 = 36;
/// Allowed age for a schedule restricted to certain weekdays.
pub const WEEKLY_MAX_AGE_H: u64 = 8 * 24;

/// Hours a job's schedule allows between backups. A schedule that starts with
/// a weekday token (`sun 01:00`, `mon..fri 02:00`) is treated as weekly.
pub fn max_age_h(job: &BackupJob) -> u64 {
    let weekday = job
        .schedule
        .as_deref()
        .and_then(|s| s.trim().chars().next())
        .is_some_and(|c| c.is_ascii_alphabetic());
    if weekday {
        WEEKLY_MAX_AGE_H
    } else {
        DAILY_MAX_AGE_H
    }
}

/// Newest backup `ctime` per vmid in a `content=backup` storage listing.
pub fn newest_by_vmid(content: &Value) -> HashMap<u64, u64> {
    let mut out: HashMap<u64, u64> = HashMap::new();
    for i in content.as_array().into_iter().flatten() {
        let (Some(vmid), Some(ctime)) = (
            i.get("vmid").and_then(Value::as_u64),
            i.get("ctime").and_then(Value::as_u64),
        ) else {
            continue;
        };
        let e = out.entry(vmid).or_default();
        *e = (*e).max(ctime);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stale {
    pub vmid: u64,
    pub name: Option<String>,
    pub job: String,
    pub storage: String,
    /// `None`: no backup of this guest exists on the job's storage.
    pub age_h: Option<u64>,
    pub max_age_h: u64,
}

/// Every non-template guest an enabled job selects whose newest backup on that
/// job's storage is missing or older than [`max_age_h`]. Each guest is judged
/// against its most lenient covering job. `newest` is keyed by storage.
pub fn stale(
    jobs: &[BackupJob],
    guests: &[GuestRow],
    newest: &HashMap<String, HashMap<u64, u64>>,
    now: u64,
) -> Vec<Stale> {
    let mut out = Vec::new();
    for g in guests.iter().filter(|g| !g.template) {
        let mut verdicts = Vec::new();
        for j in jobs.iter().filter(|j| j.enabled && selects(j, g)) {
            let Some(storage) = j.storage.as_deref() else {
                continue;
            };
            let Some(listing) = newest.get(storage) else {
                continue;
            };
            let age_h = listing.get(&g.vmid).map(|t| now.saturating_sub(*t) / 3600);
            let limit = max_age_h(j);
            if age_h.is_some_and(|a| a <= limit) {
                verdicts.clear();
                break;
            }
            verdicts.push(Stale {
                vmid: g.vmid,
                name: g.name.clone(),
                job: j.id.clone(),
                storage: storage.to_string(),
                age_h,
                max_age_h: limit,
            });
        }
        out.extend(verdicts.into_iter().take(1));
    }
    out
}

pub fn finding_stale(scope: &str, s: &Stale) -> Finding {
    let who = match &s.name {
        Some(n) => format!("{} ({n})", s.vmid),
        None => s.vmid.to_string(),
    };
    let (severity, age) = match s.age_h {
        None => (Severity::Crit, "has no backup".to_string()),
        Some(a) if a > 2 * s.max_age_h => (Severity::Crit, format!("last backed up {a}h ago")),
        Some(a) => (Severity::Warn, format!("last backed up {a}h ago")),
    };
    Finding {
        id: format!("backup-stale::{scope}::{}", s.vmid),
        provider: "proxmox".to_string(),
        severity,
        title: format!("Guest {who} {age} on '{}'", s.storage),
        detail: format!(
            "Job '{}' covers guest {who} and should leave a backup on '{}' every {}h, but \
             the newest there is {}. Check the job's task log for this guest and whether \
             the storage accepts writes.",
            s.job,
            s.storage,
            s.max_age_h,
            s.age_h
                .map(|a| format!("{a}h old"))
                .unwrap_or_else(|| "missing".into()),
        ),
        repair: None,
    }
}

async fn diagnose_endpoint(cfg: &Config, endpoint: &str) -> Result<Vec<Finding>> {
    let http = cfg.build_reqwest_client()?;
    let client = generated::Client::new_with_client(&cfg.base_url, http.clone());
    let jobs = parse_jobs(&raw_get_data(&http, &cfg.base_url, "cluster/backup").await?);
    let guests = guest_rows(
        client
            .get_resources_cluster_resources(Some(gtypes::GetResourcesClusterResourcesType::Vm))
            .await
            .map_err(|e| anyhow!("cluster resources: {e}"))?
            .into_inner(),
    );
    let scope = crate::cluster::fetch_cluster_status(&client)
        .await
        .ok()
        .and_then(|s| s.name)
        .unwrap_or_else(|| endpoint.to_string());
    let Some(node) = guests.first().map(|g| g.node.clone()) else {
        return Ok(Vec::new());
    };

    let mut storages: Vec<&str> = jobs
        .iter()
        .filter(|j| j.enabled)
        .filter_map(|j| j.storage.as_deref())
        .collect();
    storages.sort_unstable();
    storages.dedup();
    let mut newest = HashMap::new();
    for s in storages {
        let path = format!(
            "nodes/{}/storage/{}/content?content=backup",
            enc(&node),
            enc(s)
        );
        match raw_get_data(&http, &cfg.base_url, &path).await {
            Ok(c) => {
                newest.insert(s.to_string(), newest_by_vmid(&c));
            }
            Err(e) => {
                tracing::warn!(endpoint, storage = s, error = %e,
                    "backup freshness: storage listing failed");
            }
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Ok(stale(&jobs, &guests, &newest, now)
        .iter()
        .map(|s| finding_stale(&scope, s))
        .collect())
}

/// Freshness findings for every enabled endpoint, deduplicated per cluster.
pub async fn diagnose_backup_freshness() -> Vec<Finding> {
    let mut findings =
        for_each_enabled_endpoint("diagnostics.backup_freshness", |cfg, ep| async move {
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
    use crate::backup_jobs::parse_job;
    use plugin_toolkit::serde_json::json;

    const H: u64 = 3600;
    const NOW: u64 = 1_000_000 * H;

    fn guest(vmid: u64) -> GuestRow {
        GuestRow {
            vmid,
            kind: "lxc".into(),
            node: "n".into(),
            name: None,
            running: true,
            template: false,
            pool: None,
        }
    }

    #[test]
    fn newest_backup_per_guest_wins() {
        let m = newest_by_vmid(&json!([
            {"vmid": 100, "ctime": 5}, {"vmid": 100, "ctime": 9}, {"vmid": 101, "ctime": 1},
            {"volid": "no-vmid"}
        ]));
        assert_eq!((m[&100], m[&101], m.len()), (9, 1, 2));
    }

    #[test]
    fn daily_and_weekly_schedules_get_their_own_limit() {
        let daily = parse_job(&json!({"id": "d", "schedule": "03:35", "all": 1})).unwrap();
        let weekly = parse_job(&json!({"id": "w", "schedule": "sun 01:00", "all": 1})).unwrap();
        assert_eq!(max_age_h(&daily), DAILY_MAX_AGE_H);
        assert_eq!(max_age_h(&weekly), WEEKLY_MAX_AGE_H);
    }

    #[test]
    fn flags_old_and_missing_backups_only() {
        let jobs = vec![
            parse_job(&json!({"id": "d", "schedule": "03:35", "storage": "pbs", "all": 1}))
                .unwrap(),
        ];
        let newest = HashMap::from([(
            "pbs".to_string(),
            HashMap::from([(100, NOW - 10 * H), (101, NOW - 100 * H)]),
        )]);
        let s = stale(&jobs, &[guest(100), guest(101), guest(102)], &newest, NOW);
        let got: Vec<_> = s.iter().map(|s| (s.vmid, s.age_h)).collect();
        assert_eq!(got, vec![(101, Some(100)), (102, None)]);
        assert_eq!(finding_stale("c", &s[0]).severity, Severity::Crit);
        assert_eq!(finding_stale("c", &s[1]).severity, Severity::Crit);
    }

    #[test]
    fn a_fresh_backup_from_any_covering_job_is_enough() {
        let jobs = vec![
            parse_job(&json!({"id": "a", "schedule": "01:00", "storage": "local", "all": 1}))
                .unwrap(),
            parse_job(&json!({"id": "b", "schedule": "02:00", "storage": "pbs", "all": 1}))
                .unwrap(),
        ];
        let newest = HashMap::from([
            ("local".to_string(), HashMap::new()),
            ("pbs".to_string(), HashMap::from([(100, NOW - H)])),
        ]);
        assert!(stale(&jobs, &[guest(100)], &newest, NOW).is_empty());
    }

    #[test]
    fn unlisted_storage_is_not_judged() {
        let jobs = vec![
            parse_job(&json!({"id": "d", "schedule": "03:35", "storage": "pbs", "all": 1}))
                .unwrap(),
        ];
        assert!(stale(&jobs, &[guest(100)], &HashMap::new(), NOW).is_empty());
    }
}
