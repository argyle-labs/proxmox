use plugin_toolkit::contract::diagnostics::FindingKind;

use plugin_toolkit::contract::diagnostics::{Finding, Severity};
use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::Value;

use crate::backup::{enc, raw_get_data};
use crate::endpoints::for_each_enabled_endpoint;
use crate::responses::{ResourceType, cluster_resources};

pub const STALE_SNAPSHOT_DAYS: u64 = 14;

const CURRENT: &str = "current";

#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    pub name: String,
    pub snaptime: u64,
}

pub fn stale_snapshots(listing: &Value, now: u64, max_age_secs: u64) -> Vec<Snapshot> {
    listing
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|i| {
                    let name = i.get("name")?.as_str()?;
                    let snaptime = i.get("snaptime")?.as_u64()?;
                    (name != CURRENT && now.saturating_sub(snaptime) > max_age_secs).then(|| {
                        Snapshot {
                            name: name.to_string(),
                            snaptime,
                        }
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn finding_stale_snapshot(
    scope: &str,
    node: &str,
    kind: &str,
    vmid: u64,
    guest: &str,
    snap: &Snapshot,
    now: u64,
) -> Finding {
    let days = now.saturating_sub(snap.snaptime) / 86_400;
    Finding {
        source: String::new(),
        kind: FindingKind::from(crate::diagnostics::KIND),
        subject: format!("stale-snapshot::{scope}::{node}::{vmid}::{}", snap.name),
        severity: Severity::Warn,
        cause: format!(
            "Snapshot '{}' of '{guest}' ({kind} {vmid}) is {days} days old",
            snap.name
        ),
        detail: format!(
            "Snapshot '{}' of {kind} {vmid} on node '{node}' was taken {days} days ago. On thin \
             storage it holds every block the guest has rewritten since, and trim cannot reclaim \
             them. Delete it if it is no longer a restore point you need.",
            snap.name
        ),
        remediation: Vec::new(),
    }
}

pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn diagnose_endpoint(cfg: &crate::Config, endpoint: &str) -> Result<Vec<Finding>> {
    use ResourceType as Kind;
    let http = cfg.build_reqwest_client()?;
    let items = cluster_resources(&cfg.endpoint, None)?;
    let scope = crate::cluster::fetch_cluster_status(&cfg.endpoint)
        .ok()
        .and_then(|s| s.name)
        .unwrap_or_else(|| endpoint.to_string());

    let now = now_secs();
    let mut findings = Vec::new();
    for item in items {
        let kind = match item.type_ {
            Kind::Qemu => "qemu",
            Kind::Lxc => "lxc",
            _ => continue,
        };
        let (Some(node), Some(vmid)) = (item.node, item.vmid) else {
            continue;
        };
        let vmid = vmid as u64;
        let path = format!("nodes/{}/{kind}/{vmid}/snapshot", enc(&node));
        let listing = match raw_get_data(&http, &cfg.base_url, &path).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(endpoint, node = %node, vmid, error = %e,
                    "stale snapshots: snapshot listing failed");
                continue;
            }
        };
        let guest = item.name.unwrap_or_else(|| vmid.to_string());
        for snap in stale_snapshots(&listing, now, STALE_SNAPSHOT_DAYS * 86_400) {
            findings.push(finding_stale_snapshot(
                &scope, &node, kind, vmid, &guest, &snap, now,
            ));
        }
    }
    Ok(findings)
}

pub async fn diagnose_stale_snapshots() -> Vec<Finding> {
    let mut findings =
        for_each_enabled_endpoint("diagnostics.stale_snapshots", |cfg, ep| async move {
            diagnose_endpoint(&cfg, &ep.name).await
        })
        .await;
    let mut seen = std::collections::HashSet::new();
    findings.retain(|f| seen.insert(f.subject.clone()));
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_toolkit::serde_json::json;

    const DAY: u64 = 86_400;

    #[test]
    fn flags_only_snapshots_past_the_age_and_never_current() {
        let now = 100 * DAY;
        let listing = json!([
            {"name": "preupg1270", "snaptime": now - 60 * DAY},
            {"name": "recent", "snaptime": now - DAY},
            {"name": "current", "running": 1},
            {"name": "no-time"},
        ]);
        let stale = stale_snapshots(&listing, now, STALE_SNAPSHOT_DAYS * DAY);
        assert_eq!(
            stale,
            vec![Snapshot {
                name: "preupg1270".into(),
                snaptime: now - 60 * DAY
            }]
        );
    }

    #[test]
    fn non_array_listing_is_empty() {
        assert!(stale_snapshots(&json!(null), 0, 0).is_empty());
    }

    #[test]
    fn finding_names_the_guest_snapshot_and_age() {
        let now = 100 * DAY;
        let snap = Snapshot {
            name: "preupg1270".into(),
            snaptime: now - 60 * DAY,
        };
        let f = finding_stale_snapshot("lab", "frigg", "lxc", 117, "gitea", &snap, now);
        assert_eq!(f.subject, "stale-snapshot::lab::frigg::117::preupg1270");
        assert!(f.cause.contains("60 days old"), "{}", f.cause);
        assert!(f.remediation.is_empty());
    }
}
