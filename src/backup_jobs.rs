use plugin_toolkit::contract::diagnostics::FindingKind;
use std::collections::{BTreeMap, HashMap};

use plugin_toolkit::contract::diagnostics::{Finding, Severity};
use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::Value;

use crate::endpoints::for_each_enabled_endpoint;
use crate::responses::{ClusterResource, ResourceType, cluster_resources};

pub const DEFAULT_PRUNE: &str = "keep-last=10";

pub const DEFAULT_QUEUE_WINDOW_MIN: u32 = 60;

const WEEK_MIN: u32 = 7 * 24 * 60;
const DAYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
const PRUNE_KEYS: [&str; 7] = [
    "keep-all",
    "keep-last",
    "keep-hourly",
    "keep-daily",
    "keep-weekly",
    "keep-monthly",
    "keep-yearly",
];
#[orca::object(eq, rename_all = "snake_case")]
#[orca(tag = "kind")]
pub enum Selection {
    Vmids { vmids: Vec<u64> },
    All { exclude: Vec<u64> },
    Pool { pool: String },
}

impl Selection {}

#[orca::object(eq, verbatim)]
pub struct BackupJob {
    pub id: String,
    pub enabled: bool,
    #[orca(skip_if = "Option::is_none")]
    pub schedule: Option<String>,
    #[orca(skip_if = "Option::is_none")]
    pub storage: Option<String>,
    #[orca(skip_if = "Option::is_none")]
    pub selection: Option<Selection>,
    #[orca(description = "The job only runs on this node.")]
    #[orca(skip_if = "Option::is_none")]
    pub node: Option<String>,
    #[orca(skip_if = "Option::is_none")]
    pub mode: Option<String>,
    #[orca(skip_if = "Option::is_none")]
    pub compress: Option<String>,
    #[orca(skip_if = "Option::is_none")]
    pub notes_template: Option<String>,
    #[orca(description = "Canonical `keep-*=N` list; `None` means the storage's own retention.")]
    #[orca(skip_if = "Option::is_none")]
    pub prune_backups: Option<String>,
    #[orca(skip_if = "Option::is_none")]
    pub comment: Option<String>,
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

fn truthy(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => n.as_i64().map(|n| n != 0),
        Value::String(s) => match s.as_str() {
            "1" | "true" => Some(true),
            "0" | "false" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

pub fn parse_vmid_list(s: &str) -> Vec<u64> {
    let mut ids: Vec<u64> = s
        .split([',', ';', ' '])
        .filter_map(|p| p.trim().parse().ok())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

pub fn canonical_prune(v: &Value) -> Option<String> {
    let pairs: Vec<(String, String)> = match v {
        Value::String(s) => s
            .split(',')
            .filter_map(|p| {
                let (k, v) = p.split_once('=')?;
                Some((k.trim().to_string(), v.trim().to_string()))
            })
            .collect(),
        Value::Object(m) => m
            .iter()
            .filter_map(|(k, v)| Some((k.clone(), scalar(v)?)))
            .collect(),
        _ => return None,
    };
    let mut known: Vec<(usize, String)> = pairs
        .into_iter()
        .filter_map(|(k, v)| {
            let rank = PRUNE_KEYS.iter().position(|p| *p == k)?;
            Some((rank, format!("{k}={v}")))
        })
        .collect();
    if known.is_empty() {
        return None;
    }
    known.sort();
    Some(
        known
            .into_iter()
            .map(|(_, s)| s)
            .collect::<Vec<_>>()
            .join(","),
    )
}

pub fn parse_job(v: &Value) -> Option<BackupJob> {
    let get = |k: &str| v.get(k).and_then(scalar).filter(|s| !s.is_empty());
    let id = get("id")?;
    let selection = if v.get("all").and_then(truthy) == Some(true) {
        Some(Selection::All {
            exclude: get("exclude")
                .map(|s| parse_vmid_list(&s))
                .unwrap_or_default(),
        })
    } else if let Some(pool) = get("pool") {
        Some(Selection::Pool { pool })
    } else {
        get("vmid").map(|s| Selection::Vmids {
            vmids: parse_vmid_list(&s),
        })
    };
    let schedule = get("schedule").or_else(|| {
        let time = get("starttime")?;
        Some(match get("dow") {
            Some(dow) => format!("{dow} {time}"),
            None => time,
        })
    });
    Some(BackupJob {
        id,
        enabled: v.get("enabled").and_then(truthy).unwrap_or(true),
        schedule,
        storage: get("storage"),
        selection,
        node: get("node"),
        mode: get("mode"),
        compress: get("compress"),
        notes_template: get("notes-template"),
        prune_backups: v.get("prune-backups").and_then(canonical_prune),
        comment: get("comment"),
    })
}

pub fn parse_jobs(data: &Value) -> Vec<BackupJob> {
    let mut jobs: Vec<BackupJob> = data
        .as_array()
        .map(|a| a.iter().filter_map(parse_job).collect())
        .unwrap_or_default();
    jobs.sort_by(|a, b| a.id.cmp(&b.id));
    jobs
}

pub fn fetch_jobs(endpoint: &str) -> Result<Vec<BackupJob>> {
    Ok(parse_jobs(&crate::pve::get(endpoint, "cluster/backup")?))
}

#[orca::object(args, no_default, verbatim)]
pub struct BackupJobListArgs {
    #[arg(long)]
    pub endpoint: String,
}

#[orca::object(args, no_default, verbatim)]
pub struct BackupJobUpsertArgs {
    #[arg(long)]
    pub endpoint: String,
    #[orca(description = "Job id. Created when no job has it.")]
    #[arg(long)]
    pub id: String,
    #[orca(description = "PVE calendar event, e.g. `sun 01:00` or `mon..fri 03:35`.")]
    #[arg(long)]
    #[orca(default)]
    pub schedule: Option<String>,
    #[arg(long)]
    #[orca(default)]
    pub storage: Option<String>,
    #[orca(description = "Guests to back up. Repeatable or comma-separated.")]
    #[arg(long = "vmid", value_delimiter = ',')]
    #[orca(default)]
    pub vmids: Vec<u64>,
    #[orca(description = "Back up every guest (minus `exclude`).")]
    #[arg(long)]
    #[orca(default)]
    pub all: bool,
    #[orca(description = "With `all`: guests to skip.")]
    #[arg(long = "exclude", value_delimiter = ',')]
    #[orca(default)]
    pub exclude: Vec<u64>,
    #[orca(description = "Back up every guest in this pool.")]
    #[arg(long)]
    #[orca(default)]
    pub pool: Option<String>,
    #[orca(description = "Only run on this node.")]
    #[arg(long)]
    #[orca(default)]
    pub node: Option<String>,
    #[arg(long)]
    #[orca(default)]
    pub enabled: Option<bool>,
    #[orca(description = "`snapshot` | `suspend` | `stop`.")]
    #[arg(long)]
    #[orca(default)]
    pub mode: Option<String>,
    #[orca(description = "`0` | `1` | `gzip` | `lzo` | `zstd`.")]
    #[arg(long)]
    #[orca(default)]
    pub compress: Option<String>,
    #[orca(description = "e.g. `{{guestname}}`.")]
    #[arg(long)]
    #[orca(default)]
    pub notes_template: Option<String>,
    #[orca(description = "Retention; the fleet policy unless overridden.")]
    #[arg(long, default_value = DEFAULT_PRUNE)]
    #[orca(default = "default_prune")]
    pub prune_backups: String,
    #[arg(long)]
    #[orca(default)]
    pub comment: Option<String>,
}

#[orca::object(args, no_default, verbatim)]
pub struct BackupJobDeleteArgs {
    #[arg(long)]
    pub endpoint: String,
    #[arg(long)]
    pub id: String,
}

#[orca::object(args, no_default, verbatim)]
pub struct PxarExcludeArgs {
    #[arg(long)]
    pub endpoint: String,
    #[orca(description = "LXC container id.")]
    #[arg(long)]
    pub ctid: u64,
    #[orca(
        description = "One `.pxarexclude` pattern (relative to the container root, e.g. `/data`). Repeatable; the file is replaced with exactly these lines."
    )]
    #[arg(long = "pattern", required = true)]
    pub patterns: Vec<String>,
}

pub(crate) fn line_diff(before: &str, after: &str) -> String {
    let old: Vec<&str> = before.lines().collect();
    let new: Vec<&str> = after.lines().collect();
    let mut out: Vec<String> = old
        .iter()
        .filter(|l| !new.contains(l))
        .map(|l| format!("-{l}"))
        .collect();
    out.extend(
        new.iter()
            .filter(|l| !old.contains(l))
            .map(|l| format!("+{l}")),
    );
    out.join(" ")
}

fn parse_day(s: &str) -> Option<u32> {
    let s = s.get(..3)?;
    DAYS.iter().position(|d| *d == s).map(|i| i as u32)
}

fn parse_days(tok: &str) -> Option<Vec<u32>> {
    let mut out = Vec::new();
    for part in tok.split(',') {
        match part.split_once("..") {
            Some((a, b)) => {
                let (a, b) = (parse_day(a)?, parse_day(b)?);
                let mut d = a;
                loop {
                    out.push(d);
                    if d == b {
                        break;
                    }
                    d = (d + 1) % 7;
                }
            }
            None => out.push(parse_day(part)?),
        }
    }
    Some(out)
}

fn parse_field(s: &str, max: u32) -> Option<Vec<u32>> {
    let mut out = Vec::new();
    for part in s.split(',') {
        if let Some((start, step)) = part.split_once('/') {
            let start = if start == "*" { 0 } else { start.parse().ok()? };
            let step: u32 = step.parse().ok()?;
            if step == 0 {
                return None;
            }
            out.extend((start..max).step_by(step as usize));
        } else if part == "*" {
            out.extend(0..max);
        } else if let Some((a, b)) = part.split_once("..") {
            let (a, b): (u32, u32) = (a.parse().ok()?, b.parse().ok()?);
            if b >= max || a > b {
                return None;
            }
            out.extend(a..=b);
        } else {
            let v: u32 = part.parse().ok()?;
            if v >= max {
                return None;
            }
            out.push(v);
        }
    }
    Some(out)
}

pub fn schedule_starts(schedule: &str) -> Option<Vec<u32>> {
    let s = schedule.trim().to_ascii_lowercase();
    let all_days: Vec<u32> = (0..7).collect();
    let (days, hours, minutes) = match s.as_str() {
        "minutely" => return None,
        "hourly" => (all_days, (0..24).collect(), vec![0]),
        "daily" => (all_days, vec![0], vec![0]),
        "weekly" => (vec![0], vec![0], vec![0]),
        _ => {
            let mut days = None;
            let mut time = None;
            for tok in s.split_whitespace() {
                if tok == "*-*-*" {
                    continue;
                }
                if tok.contains(':') {
                    let mut parts = tok.split(':');
                    let h = parse_field(parts.next()?, 24)?;
                    let m = parse_field(parts.next()?, 60)?;
                    if parts.next().is_some_and(|sec| sec != "0" && sec != "00") {
                        return None;
                    }
                    if time.replace((h, m)).is_some() {
                        return None;
                    }
                } else if days.replace(parse_days(tok)?).is_some() {
                    return None;
                }
            }
            let (h, m) = time.unwrap_or((vec![0], vec![0]));
            (days.unwrap_or(all_days), h, m)
        }
    };
    let mut out = Vec::new();
    for d in &days {
        for h in &hours {
            out.extend(minutes.iter().map(|m| d * 1440 + h * 60 + m));
        }
    }
    out.sort_unstable();
    out.dedup();
    Some(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestRow {
    pub vmid: u64,
    pub kind: String,
    pub node: String,
    pub name: Option<String>,
    pub running: bool,
    pub template: bool,
    pub pool: Option<String>,
}

pub fn selects(job: &BackupJob, g: &GuestRow) -> bool {
    if job.node.as_deref().is_some_and(|n| n != g.node) {
        return false;
    }
    match &job.selection {
        Some(Selection::Vmids { vmids }) => vmids.contains(&g.vmid),
        Some(Selection::All { exclude }) => !exclude.contains(&g.vmid),
        Some(Selection::Pool { pool }) => g.pool.as_deref() == Some(pool.as_str()),
        None => false,
    }
}

pub fn uncovered<'a>(jobs: &[BackupJob], guests: &'a [GuestRow]) -> Vec<&'a GuestRow> {
    guests
        .iter()
        .filter(|g| g.running && !g.template)
        .filter(|g| !jobs.iter().any(|j| j.enabled && selects(j, g)))
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueOverlap {
    pub node: String,
    pub first: String,
    pub second: String,
    pub gap_min: u32,
    pub window_min: u32,
    pub measured: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueueReport {
    pub overlaps: Vec<QueueOverlap>,
    pub unparsed: Vec<(String, String)>,
}

pub fn queue_overlaps(
    jobs: &[BackupJob],
    guests: &[GuestRow],
    windows: &HashMap<String, u32>,
) -> QueueReport {
    let mut report = QueueReport::default();
    let mut starts: HashMap<&str, Vec<u32>> = HashMap::new();
    for j in jobs.iter().filter(|j| j.enabled) {
        match j.schedule.as_deref().map(|s| (s, schedule_starts(s))) {
            Some((_, Some(s))) => {
                starts.insert(&j.id, s);
            }
            Some((s, None)) => report.unparsed.push((j.id.clone(), s.to_string())),
            None => {}
        }
    }
    let mut by_node: BTreeMap<&str, Vec<&BackupJob>> = BTreeMap::new();
    for j in jobs.iter().filter(|j| starts.contains_key(j.id.as_str())) {
        let mut nodes: Vec<&str> = guests
            .iter()
            .filter(|g| !g.template && selects(j, g))
            .map(|g| g.node.as_str())
            .collect();
        nodes.sort_unstable();
        nodes.dedup();
        for n in nodes {
            by_node.entry(n).or_default().push(j);
        }
    }
    for (node, node_jobs) in by_node {
        let (window, measured) = match windows.get(node) {
            Some(w) => (*w, true),
            None => (DEFAULT_QUEUE_WINDOW_MIN, false),
        };
        for (i, a) in node_jobs.iter().enumerate() {
            for b in &node_jobs[i + 1..] {
                let mut best: Option<(u32, bool)> = None;
                for sa in &starts[a.id.as_str()] {
                    for sb in &starts[b.id.as_str()] {
                        let ab = (sb + WEEK_MIN - sa) % WEEK_MIN;
                        let ba = (sa + WEEK_MIN - sb) % WEEK_MIN;
                        let cand = if ab <= ba { (ab, true) } else { (ba, false) };
                        if best.is_none_or(|(g, _)| cand.0 < g) {
                            best = Some(cand);
                        }
                    }
                }
                let Some((gap, a_first)) = best else { continue };
                if gap >= window {
                    continue;
                }
                let (first, second) = if a_first { (a, b) } else { (b, a) };
                report.overlaps.push(QueueOverlap {
                    node: node.to_string(),
                    first: first.id.clone(),
                    second: second.id.clone(),
                    gap_min: gap,
                    window_min: window,
                    measured,
                });
            }
        }
    }
    report
}

pub fn longest_vzdump_min(tasks: &Value) -> Option<u32> {
    tasks
        .as_array()?
        .iter()
        .filter(|t| t.get("type").and_then(Value::as_str) == Some("vzdump"))
        .filter_map(|t| {
            let start = t.get("starttime")?.as_i64()?;
            let end = t.get("endtime")?.as_i64()?;
            (end > start).then(|| ((end - start) as u64).div_ceil(60) as u32)
        })
        .max()
}

pub fn max_interval_min(starts: &[u32]) -> Option<u32> {
    let mut s = starts.to_vec();
    s.sort_unstable();
    s.dedup();
    let first = *s.first()?;
    let last = *s.last()?;
    let wrap = first + WEEK_MIN - last;
    Some(s.windows(2).map(|w| w[1] - w[0]).fold(wrap, u32::max))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskFailure {
    pub upid: String,
    pub endtime: i64,
    pub status: String,
}

pub fn latest_vzdump_failure(tasks: &Value) -> Option<TaskFailure> {
    let t = tasks
        .as_array()?
        .iter()
        .filter(|t| t.get("type").and_then(Value::as_str) == Some("vzdump"))
        .filter_map(|t| Some((t.get("endtime")?.as_i64()?, t)))
        .max_by_key(|(end, _)| *end)?;
    let status = t.1.get("status").and_then(Value::as_str).unwrap_or("");
    if status == "OK" || status.starts_with("WARNINGS") {
        return None;
    }
    Some(TaskFailure {
        upid: t
            .1
            .get("upid")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        endtime: t.0,
        status: if status.is_empty() {
            "unknown".into()
        } else {
            status.to_string()
        },
    })
}

pub fn newest_backups(content: &Value) -> HashMap<u64, i64> {
    let mut out: HashMap<u64, i64> = HashMap::new();
    for item in content.as_array().into_iter().flatten() {
        let (Some(vmid), Some(ctime)) = (
            item.get("vmid").and_then(Value::as_u64),
            item.get("ctime").and_then(Value::as_i64),
        ) else {
            continue;
        };
        let e = out.entry(vmid).or_insert(ctime);
        *e = (*e).max(ctime);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleBackup<'a> {
    pub guest: &'a GuestRow,
    pub job: String,
    pub storage: String,
    pub newest: Option<i64>,
    pub limit_min: u32,
}

pub fn stale_backups<'a>(
    jobs: &[BackupJob],
    guests: &'a [GuestRow],
    newest: &HashMap<(String, String), HashMap<u64, i64>>,
    windows: &HashMap<String, u32>,
    now: i64,
) -> Vec<StaleBackup<'a>> {
    let mut out = Vec::new();
    for g in guests.iter().filter(|g| g.running && !g.template) {
        let window = windows
            .get(&g.node)
            .copied()
            .unwrap_or(DEFAULT_QUEUE_WINDOW_MIN);
        let tightest = jobs
            .iter()
            .filter(|j| j.enabled && selects(j, g))
            .filter_map(|j| {
                let storage = j.storage.clone()?;
                let interval = max_interval_min(&schedule_starts(j.schedule.as_deref()?)?)?;
                Some((interval + window, j.id.clone(), storage))
            })
            .min();
        let Some((limit_min, job, storage)) = tightest else {
            continue;
        };
        let Some(listing) = newest.get(&(g.node.clone(), storage.clone())) else {
            continue;
        };
        let latest = listing.get(&g.vmid).copied();
        if latest.is_none_or(|t| now - t > i64::from(limit_min) * 60) {
            out.push(StaleBackup {
                guest: g,
                job,
                storage,
                newest: latest,
                limit_min,
            });
        }
    }
    out
}

fn guest_rows(items: Vec<ClusterResource>) -> Vec<GuestRow> {
    use ResourceType as Kind;
    items
        .into_iter()
        .filter_map(|i| {
            let kind = match i.type_ {
                Kind::Qemu => "qemu",
                Kind::Lxc => "lxc",
                _ => return None,
            };
            let vmid = i.vmid.filter(|v| *v > 0)? as u64;
            Some(GuestRow {
                vmid,
                kind: kind.to_string(),
                node: i.node.filter(|n| !n.is_empty())?,
                name: i.name,
                running: i.status.as_deref() == Some("running"),
                template: i.template.unwrap_or(false),
                pool: i.pool,
            })
        })
        .collect()
}

pub fn finding_uncovered(scope: &str, endpoint: &str, g: &GuestRow, jobs: &[BackupJob]) -> Finding {
    let name = g
        .name
        .clone()
        .unwrap_or_else(|| format!("{}-{}", g.kind, g.vmid));
    let disabled: Vec<&str> = jobs
        .iter()
        .filter(|j| !j.enabled && selects(j, g))
        .map(|j| j.id.as_str())
        .collect();
    let mut detail = format!(
        "{} {} ('{name}') is running on node '{}' and no enabled vzdump job selects it, so it \
         has no scheduled backup.",
        g.kind, g.vmid, g.node
    );
    if !disabled.is_empty() {
        detail.push_str(&format!(
            " Disabled job(s) that would cover it: {}.",
            disabled.join(", ")
        ));
    }
    detail.push_str(&format!(
        " Add vmid {} to a vzdump job on endpoint `{endpoint}` (keep the job's other vmids).",
        g.vmid
    ));
    Finding {
        source: String::new(),
        kind: FindingKind::from(crate::diagnostics::KIND),
        subject: format!("backup-uncovered::{scope}::{}", g.vmid),
        severity: Severity::Warn,
        cause: format!(
            "{} {} ('{name}') is not covered by any enabled backup job",
            g.kind, g.vmid
        ),
        detail,
        remediation: Vec::new(),
    }
}

pub fn finding_overlap(scope: &str, o: &QueueOverlap) -> Finding {
    let window = if o.measured {
        format!(
            "the longest recent vzdump run on this node took {} min",
            o.window_min
        )
    } else {
        format!(
            "no finished vzdump run is in this node's recent task history, so a {} min run is assumed",
            o.window_min
        )
    };
    Finding {
        source: String::new(),
        kind: FindingKind::from(crate::diagnostics::KIND),
        subject: format!(
            "backup-queue::{scope}::{}::{}::{}",
            o.node, o.first, o.second
        ),
        severity: Severity::Warn,
        cause: format!(
            "Backup jobs '{}' and '{}' queue behind each other on node '{}'",
            o.first, o.second, o.node
        ),
        detail: format!(
            "'{}' starts {} min after '{}' on node '{}'; {window}. vzdump runs one job at a \
             time per node, so '{}' waits for '{}' to finish and the queue can overrun its \
             window. Spread the schedules further apart.",
            o.second, o.gap_min, o.first, o.node, o.second, o.first
        ),
        remediation: Vec::new(),
    }
}

pub fn finding_unparsed(scope: &str, id: &str, schedule: &str) -> Finding {
    Finding {
        source: String::new(),
        kind: FindingKind::from(crate::diagnostics::KIND),
        subject: format!("backup-schedule-unparsed::{scope}::{id}"),
        severity: Severity::Info,
        cause: format!("Backup job '{id}' schedule '{schedule}' was not checked for queueing"),
        detail: format!(
            "The schedule '{schedule}' of vzdump job '{id}' uses a calendar form the queue \
             check does not model, so it was left out of the per-node overlap check."
        ),
        remediation: Vec::new(),
    }
}

pub fn finding_stale(scope: &str, s: &StaleBackup, now: i64) -> Finding {
    let g = s.guest;
    let name = g
        .name
        .clone()
        .unwrap_or_else(|| format!("{}-{}", g.kind, g.vmid));
    let age = match s.newest {
        Some(t) => format!("its newest backup is {} h old", (now - t).max(0) / 3600),
        None => "it has no backup there at all".to_string(),
    };
    Finding {
        source: String::new(),
        kind: FindingKind::from(crate::diagnostics::KIND),
        subject: format!("backup-stale::{scope}::{}", g.vmid),
        severity: Severity::Warn,
        cause: format!(
            "{} {} ('{name}') has no backup within its schedule on '{}'",
            g.kind, g.vmid, s.storage
        ),
        detail: format!(
            "Job '{}' backs {} {} up to storage '{}' and should have produced one within {} h, \
             but {age}. The job is firing into an unavailable storage or failing; check the \
             node's vzdump task log and the storage's status.",
            s.job,
            g.kind,
            g.vmid,
            s.storage,
            s.limit_min.div_ceil(60)
        ),
        remediation: Vec::new(),
    }
}

pub fn finding_task_failed(scope: &str, node: &str, f: &TaskFailure) -> Finding {
    Finding {
        source: String::new(),
        kind: FindingKind::from(crate::diagnostics::KIND),
        subject: format!("backup-task-failed::{scope}::{node}"),
        severity: Severity::Warn,
        cause: format!(
            "The latest vzdump run on node '{node}' failed: {}",
            f.status
        ),
        detail: format!(
            "vzdump task {} on node '{node}' ended at {} (unix) with status '{}'. Read its log \
             with `/nodes/{node}/tasks/{}/log`.",
            f.upid, f.endtime, f.status, f.upid
        ),
        remediation: Vec::new(),
    }
}

pub fn finding_storage_unreadable(scope: &str, node: &str, storage: &str, err: &str) -> Finding {
    Finding {
        source: String::new(),
        kind: FindingKind::from(crate::diagnostics::KIND),
        subject: format!("backup-storage-unreadable::{scope}::{node}::{storage}"),
        severity: Severity::Warn,
        cause: format!("Backup storage '{storage}' cannot be listed from node '{node}'"),
        detail: format!(
            "Listing backups on '{storage}' from node '{node}' failed ({err}), so jobs writing \
             there cannot be producing backups and their freshness was not checked."
        ),
        remediation: Vec::new(),
    }
}

fn diagnose_endpoint(endpoint: &str) -> Result<Vec<Finding>> {
    let jobs = fetch_jobs(endpoint)?;
    let guests = guest_rows(cluster_resources(endpoint, Some("vm"))?);
    let scope = crate::cluster::fetch_cluster_status(endpoint)
        .ok()
        .and_then(|s| s.name)
        .unwrap_or_else(|| endpoint.to_string());

    let mut nodes: Vec<&str> = guests.iter().map(|g| g.node.as_str()).collect();
    nodes.sort_unstable();
    nodes.dedup();
    let mut windows = HashMap::new();
    let mut failures = Vec::new();
    for n in nodes {
        let path = format!("nodes/{n}/tasks?typefilter=vzdump&limit=100");
        match crate::pve::get(endpoint, &path) {
            Ok(tasks) => {
                if let Some(w) = longest_vzdump_min(&tasks) {
                    windows.insert(n.to_string(), w);
                }
                if let Some(f) = latest_vzdump_failure(&tasks) {
                    failures.push(finding_task_failed(&scope, n, &f));
                }
            }
            Err(e) => {
                tracing::debug!(endpoint, node = n, error = %e, "backup queue: task history unreadable; using default window");
            }
        }
    }

    let mut listings = std::collections::BTreeSet::new();
    for g in guests.iter().filter(|g| g.running && !g.template) {
        for j in jobs.iter().filter(|j| j.enabled && selects(j, g)) {
            if let Some(s) = &j.storage {
                listings.insert((g.node.clone(), s.clone()));
            }
        }
    }
    let mut newest = HashMap::new();
    for (node, storage) in listings {
        let path = format!("nodes/{node}/storage/{storage}/content?content=backup");
        match crate::pve::get(endpoint, &path) {
            Ok(content) => {
                newest.insert((node, storage), newest_backups(&content));
            }
            Err(e) => failures.push(finding_storage_unreadable(
                &scope,
                &node,
                &storage,
                &e.to_string(),
            )),
        }
    }
    let now = crate::stale_snapshots::now_secs() as i64;

    let mut findings: Vec<Finding> = uncovered(&jobs, &guests)
        .into_iter()
        .map(|g| finding_uncovered(&scope, endpoint, g, &jobs))
        .collect();
    findings.extend(
        stale_backups(&jobs, &guests, &newest, &windows, now)
            .iter()
            .map(|s| finding_stale(&scope, s, now)),
    );
    findings.extend(failures);
    let q = queue_overlaps(&jobs, &guests, &windows);
    findings.extend(q.overlaps.iter().map(|o| finding_overlap(&scope, o)));
    findings.extend(
        q.unparsed
            .iter()
            .map(|(id, s)| finding_unparsed(&scope, id, s)),
    );
    Ok(findings)
}

pub async fn diagnose_backup_jobs() -> Vec<Finding> {
    let mut findings = for_each_enabled_endpoint("diagnostics.backup_jobs", |_, ep| async move {
        diagnose_endpoint(&ep.name)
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
    use std::sync::{Arc, Mutex};

    fn jobs_fixture() -> Value {
        json!([
            {"id": "backup-5fba7fbe", "type": "vzdump", "enabled": 1, "schedule": "sun 01:00",
             "storage": "pbs", "vmid": "103", "mode": "snapshot", "compress": "zstd",
             "notes-template": "{{guestname}}", "prune-backups": {"keep-last": "10"}},
            {"id": "backup-71860b8f", "type": "vzdump", "enabled": 1, "schedule": "03:35",
             "storage": "pbs", "vmid": "110,115", "mode": "snapshot",
             "prune-backups": "keep-daily=7,keep-last=3"},
            {"id": "backup-old", "type": "vzdump", "enabled": 0, "starttime": "02:00",
             "dow": "sat", "storage": "local", "all": 1, "exclude": "900"},
        ])
    }

    fn guest(vmid: u64, node: &str, running: bool) -> GuestRow {
        GuestRow {
            vmid,
            kind: "lxc".into(),
            node: node.into(),
            name: Some(format!("ct{vmid}")),
            running,
            template: false,
            pool: None,
        }
    }

    #[test]
    fn parses_object_and_string_prune_and_legacy_schedule() {
        let jobs = parse_jobs(&jobs_fixture());
        assert_eq!(jobs.len(), 3);
        let a = &jobs[0];
        assert_eq!(a.id, "backup-5fba7fbe");
        assert_eq!(a.prune_backups.as_deref(), Some("keep-last=10"));
        assert_eq!(a.selection, Some(Selection::Vmids { vmids: vec![103] }));
        let b = &jobs[1];
        assert_eq!(
            b.prune_backups.as_deref(),
            Some("keep-last=3,keep-daily=7"),
            "canonical key order"
        );
        assert_eq!(
            b.selection,
            Some(Selection::Vmids {
                vmids: vec![110, 115]
            })
        );
        let old = jobs.iter().find(|j| j.id == "backup-old").unwrap();
        assert!(!old.enabled);
        assert_eq!(old.schedule.as_deref(), Some("sat 02:00"));
        assert_eq!(old.selection, Some(Selection::All { exclude: vec![900] }));
    }

    #[test]
    fn missing_enabled_means_enabled() {
        let j = parse_job(&json!({"id": "x", "schedule": "01:00"})).unwrap();
        assert!(j.enabled);
    }

    #[test]
    fn schedules_cover_pve_forms() {
        assert_eq!(schedule_starts("sun 01:00"), Some(vec![6 * 1440 + 60]));
        assert_eq!(schedule_starts("03:35").unwrap().len(), 7);
        assert_eq!(
            schedule_starts("mon..fri 21:00").unwrap(),
            (0..5).map(|d| d * 1440 + 21 * 60).collect::<Vec<_>>()
        );
        assert_eq!(
            schedule_starts("sat..mon 00:00").unwrap(),
            vec![0, 5 * 1440, 6 * 1440],
            "wrapping range"
        );
        assert_eq!(schedule_starts("*/6:00").unwrap().len(), 28);
        assert_eq!(schedule_starts("daily"), schedule_starts("00:00"));
        assert_eq!(schedule_starts("*-*-* 02:30").unwrap().len(), 7);
        assert_eq!(schedule_starts("2026-01-01 02:30"), None);
        assert_eq!(schedule_starts("minutely"), None);
    }

    #[test]
    fn uncovered_skips_stopped_templates_and_disabled_coverage() {
        let jobs = parse_jobs(&jobs_fixture());
        let mut tmpl = guest(9000, "hyp1", true);
        tmpl.template = true;
        let guests = vec![
            guest(103, "hyp1", true),
            guest(116, "hyp1", true),
            guest(117, "hyp1", false),
            tmpl,
        ];
        let u: Vec<u64> = uncovered(&jobs, &guests).iter().map(|g| g.vmid).collect();
        assert_eq!(u, vec![116], "disabled `all` job does not count");
        let f = finding_uncovered("c", "pve", &guests[1], &jobs);
        assert!(f.detail.contains("backup-old"), "{}", f.detail);
    }

    #[test]
    fn node_restricted_job_only_covers_its_node() {
        let mut j = parse_job(&json!({"id": "j", "schedule": "01:00", "all": 1})).unwrap();
        j.node = Some("hyp1".into());
        assert!(selects(&j, &guest(1, "hyp1", true)));
        assert!(!selects(&j, &guest(2, "hyp2", true)));
    }

    #[test]
    fn pool_selection_matches_pool_members() {
        let j = parse_job(&json!({"id": "j", "schedule": "01:00", "pool": "infra"})).unwrap();
        let mut g = guest(1, "hyp1", true);
        assert!(!selects(&j, &g));
        g.pool = Some("infra".into());
        assert!(selects(&j, &g));
    }

    #[test]
    fn jobs_within_the_window_on_one_node_overlap() {
        let jobs = parse_jobs(&json!([
            {"id": "a", "schedule": "03:00", "vmid": "101"},
            {"id": "b", "schedule": "03:20", "vmid": "102"},
            {"id": "c", "schedule": "06:00", "vmid": "103"},
            {"id": "d", "schedule": "03:10", "vmid": "201"},
        ]));
        let guests = vec![
            guest(101, "hyp1", true),
            guest(102, "hyp1", true),
            guest(103, "hyp1", true),
            guest(201, "hyp2", true),
        ];
        let windows = HashMap::from([("hyp1".to_string(), 45)]);
        let r = queue_overlaps(&jobs, &guests, &windows);
        assert_eq!(
            r.overlaps,
            vec![QueueOverlap {
                node: "hyp1".into(),
                first: "a".into(),
                second: "b".into(),
                gap_min: 20,
                window_min: 45,
                measured: true,
            }],
            "c is 3h later; d is on another node"
        );
    }

    #[test]
    fn overlap_across_the_week_boundary_and_default_window() {
        let jobs = parse_jobs(&json!([
            {"id": "late", "schedule": "sun 23:50", "vmid": "1"},
            {"id": "early", "schedule": "mon 00:10", "vmid": "2"},
            {"id": "odd", "schedule": "2026-01-01 00:00", "vmid": "1"},
        ]));
        let guests = vec![guest(1, "n", true), guest(2, "n", true)];
        let r = queue_overlaps(&jobs, &guests, &HashMap::new());
        assert_eq!(r.overlaps.len(), 1);
        let o = &r.overlaps[0];
        assert_eq!(
            (o.first.as_str(), o.second.as_str(), o.gap_min),
            ("late", "early", 20)
        );
        assert!(!o.measured);
        assert_eq!(o.window_min, DEFAULT_QUEUE_WINDOW_MIN);
        assert_eq!(r.unparsed, vec![("odd".into(), "2026-01-01 00:00".into())]);
    }

    #[test]
    fn longest_vzdump_ignores_running_and_other_tasks() {
        let tasks = json!([
            {"type": "vzdump", "starttime": 1000, "endtime": 1000 + 25 * 60 + 1},
            {"type": "vzdump", "starttime": 5000},
            {"type": "qmstart", "starttime": 0, "endtime": 99999},
        ]);
        assert_eq!(longest_vzdump_min(&tasks), Some(26));
        assert_eq!(longest_vzdump_min(&json!([])), None);
    }

    #[test]
    fn max_interval_wraps_the_week() {
        assert_eq!(max_interval_min(&[0]), Some(WEEK_MIN));
        assert_eq!(
            max_interval_min(&schedule_starts("03:35").unwrap()),
            Some(24 * 60)
        );
        assert_eq!(max_interval_min(&[0, 60, 600]), Some(WEEK_MIN - 600));
        assert_eq!(max_interval_min(&[]), None);
    }

    #[test]
    fn latest_vzdump_failure_reads_only_the_newest_finished_run() {
        let ok_last = json!([
            {"type": "vzdump", "endtime": 10, "status": "storage 'pbs' is not online", "upid": "u1"},
            {"type": "vzdump", "endtime": 20, "status": "WARNINGS: 1", "upid": "u2"},
            {"type": "vzdump", "starttime": 30},
        ]);
        assert_eq!(latest_vzdump_failure(&ok_last), None);
        let failed_last = json!([
            {"type": "vzdump", "endtime": 10, "status": "OK", "upid": "u1"},
            {"type": "vzdump", "endtime": 20, "status": "job errors", "upid": "u2"},
            {"type": "qmstart", "endtime": 99, "status": "boom"},
        ]);
        assert_eq!(
            latest_vzdump_failure(&failed_last),
            Some(TaskFailure {
                upid: "u2".into(),
                endtime: 20,
                status: "job errors".into()
            })
        );
    }

    #[test]
    fn stale_backups_uses_the_tightest_covering_job() {
        let jobs = parse_jobs(&json!([
            {"id": "daily", "enabled": 1, "schedule": "03:35", "vmid": "1,2,3", "storage": "pbs"},
            {"id": "weekly", "enabled": 1, "schedule": "sun 01:00", "vmid": "1", "storage": "pbs"},
        ]));
        let guests = vec![
            guest(1, "n", true),
            guest(2, "n", true),
            guest(3, "n", true),
        ];
        let now = 10 * 86_400;
        let listing = newest_backups(&json!([
            {"vmid": 1, "ctime": now - 2 * 86_400},
            {"vmid": 2, "ctime": now - 3_600},
            {"vmid": 2, "ctime": now - 5 * 86_400},
        ]));
        let newest = HashMap::from([(("n".to_string(), "pbs".to_string()), listing)]);
        let stale = stale_backups(&jobs, &guests, &newest, &HashMap::new(), now);
        let got: Vec<(u64, &str, Option<i64>)> = stale
            .iter()
            .map(|s| (s.guest.vmid, s.job.as_str(), s.newest))
            .collect();
        assert_eq!(
            got,
            vec![(1, "daily", Some(now - 2 * 86_400)), (3, "daily", None)]
        );
        assert_eq!(stale[0].limit_min, 24 * 60 + DEFAULT_QUEUE_WINDOW_MIN);
        assert!(stale_backups(&jobs, &guests, &HashMap::new(), &HashMap::new(), now).is_empty());
    }

    fn reply(status: u16, data: Value) -> String {
        let body = serde_json::to_vec(&json!({ "data": data })).unwrap();
        json!({
            "status": status,
            "headers": [["content-type", "application/json"]],
            "body": body,
        })
        .to_string()
    }

    fn run_against<T>(
        routes: Vec<(&'static str, &'static str, Vec<String>)>,
        f: impl AsyncFnOnce() -> T,
    ) -> (T, Vec<Value>) {
        let seen = Arc::new(Mutex::new(Vec::<Value>::new()));
        let log = seen.clone();
        let routes = Arc::new(Mutex::new(routes));
        let out = plugin_toolkit::capsink::with_cap_sink(
            Box::new(move |cap: &str, raw: &str| {
                let api = cap == "api.call";
                let (method, url) = if api {
                    let (method, path, args) = crate::test_support::api_call_route(raw);
                    log.lock()
                        .unwrap()
                        .push(json!({"method": method, "url": path, "args": args}));
                    (method, path)
                } else {
                    assert_eq!(cap, "http.request");
                    let req: Value = serde_json::from_str(raw).unwrap();
                    log.lock().unwrap().push(req.clone());
                    (
                        req["method"].as_str().unwrap().to_string(),
                        req["url"].as_str().unwrap().to_string(),
                    )
                };
                let path = url.split('?').next().unwrap().to_string();
                let mut routes = routes.lock().unwrap();
                for (m, suffix, bodies) in routes.iter_mut() {
                    if *m == method && path.ends_with(*suffix) {
                        let body = if bodies.len() > 1 {
                            bodies.remove(0)
                        } else {
                            bodies[0].clone()
                        };
                        return if api {
                            crate::test_support::api_call_reply(&body)
                        } else {
                            Ok(body)
                        };
                    }
                }
                panic!("unexpected request {method} {url}");
            }),
            || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(f())
            },
        );
        let seen = seen.lock().unwrap().clone();
        (out, seen)
    }

    #[test]
    fn diagnose_endpoint_reports_uncovered_and_queued() {
        let routes = vec![
            (
                "GET",
                "/cluster/backup",
                vec![reply(
                    200,
                    json!([
                        {"id": "a", "enabled": 1, "schedule": "03:35", "vmid": "110"},
                        {"id": "b", "enabled": 1, "schedule": "03:50", "vmid": "115"},
                    ]),
                )],
            ),
            (
                "GET",
                "/cluster/resources",
                vec![reply(
                    200,
                    json!([
                        {"id": "lxc/110", "type": "lxc", "node": "hyp1", "vmid": 110, "status": "running"},
                        {"id": "lxc/115", "type": "lxc", "node": "hyp1", "vmid": 115, "status": "running"},
                        {"id": "lxc/116", "type": "lxc", "node": "hyp1", "vmid": 116, "status": "running", "name": "media"},
                    ]),
                )],
            ),
            (
                "GET",
                "/cluster/status",
                vec![reply(
                    200,
                    json!([{"type": "cluster", "name": "lab", "id": "cluster"}]),
                )],
            ),
            (
                "GET",
                "/nodes/hyp1/tasks",
                vec![reply(
                    200,
                    json!([{"type": "vzdump", "starttime": 0, "endtime": 40 * 60}]),
                )],
            ),
        ];
        let (res, seen) = run_against(routes, async || diagnose_endpoint("pve"));
        let findings = res.unwrap();
        let ids: Vec<&str> = findings.iter().map(|f| f.subject.as_str()).collect();
        assert!(ids.contains(&"backup-uncovered::lab::116"), "{ids:?}");
        assert!(ids.contains(&"backup-queue::lab::hyp1::a::b"), "{ids:?}");
        assert!(seen.iter().all(|r| r["method"] == "GET"));
    }

    #[test]
    fn diagnose_endpoint_reports_stale_failed_and_unreadable() {
        let routes = vec![
            (
                "GET",
                "/cluster/backup",
                vec![reply(
                    200,
                    json!([
                        {"id": "a", "enabled": 1, "schedule": "03:35", "vmid": "110", "storage": "pbs"},
                        {"id": "b", "enabled": 1, "schedule": "12:00", "vmid": "111", "storage": "gone"},
                    ]),
                )],
            ),
            (
                "GET",
                "/cluster/resources",
                vec![reply(
                    200,
                    json!([
                        {"id": "lxc/110", "type": "lxc", "node": "hyp1", "vmid": 110, "status": "running"},
                        {"id": "lxc/111", "type": "lxc", "node": "hyp1", "vmid": 111, "status": "running"},
                    ]),
                )],
            ),
            (
                "GET",
                "/cluster/status",
                vec![reply(
                    200,
                    json!([{"type": "cluster", "name": "lab", "id": "cluster"}]),
                )],
            ),
            (
                "GET",
                "/nodes/hyp1/tasks",
                vec![reply(
                    200,
                    json!([{"type": "vzdump", "starttime": 0, "endtime": 60, "status": "job errors", "upid": "UPID:hyp1:1"}]),
                )],
            ),
            (
                "GET",
                "/nodes/hyp1/storage/pbs/content",
                vec![reply(200, json!([{"vmid": 110, "ctime": 1_000}]))],
            ),
            (
                "GET",
                "/nodes/hyp1/storage/gone/content",
                vec![reply(500, json!(null))],
            ),
        ];
        let (res, _) = run_against(routes, async || diagnose_endpoint("pve"));
        let findings = res.unwrap();
        let ids: Vec<&str> = findings.iter().map(|f| f.subject.as_str()).collect();
        assert!(ids.contains(&"backup-stale::lab::110"), "{ids:?}");
        assert!(!ids.contains(&"backup-stale::lab::111"), "{ids:?}");
        assert!(ids.contains(&"backup-task-failed::lab::hyp1"), "{ids:?}");
        assert!(
            ids.contains(&"backup-storage-unreadable::lab::hyp1::gone"),
            "{ids:?}"
        );
    }
}
