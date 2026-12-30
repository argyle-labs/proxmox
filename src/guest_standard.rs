use std::time::Duration;

use plugin_toolkit::contract::plan::{ExecutionPlan, PlannedChange};
use plugin_toolkit::contract::{BackupRef, UnitFacts, UnitGuard};
use plugin_toolkit::prelude::*;

use crate::execute;

pub const COMMUNITY_UPDATER: &str = "/usr/bin/update";
pub const BACKUP_MARKER: &str = "/run/orca-update-backup.json";

pub const UPDATE_UNIT: &str = "orca-guest-update.service";
pub const UPDATE_UNIT_PATH: &str = "/run/systemd/system/orca-guest-update.service";
const UPDATE_START_TIMEOUT: Duration = if cfg!(test) {
    Duration::from_millis(30)
} else {
    Duration::from_secs(60)
};
const UPDATE_DEADLINE: Duration = Duration::from_secs(2 * 3600);
const UPDATE_POLL: Duration = if cfg!(test) {
    Duration::from_millis(1)
} else {
    Duration::from_secs(5)
};

#[orca_struct(eq, rename_all = "snake_case")]
pub enum Os {
    Debian,
    Alpine,
    Other,
}

#[orca_struct(eq, verbatim)]
pub struct StandardFacts {
    pub os: Os,
    pub has_root_console: bool,
    #[orca(description = "The orca `update` gate is installed.")]
    pub has_update_command: bool,
    #[orca(description = "community-scripts' `/usr/bin/update` is present.")]
    pub community_updater: bool,
    #[orca(description = "The hand-rolled gate's ssh key is still in the container.")]
    #[serde(default)]
    pub legacy_backup_key: bool,
    #[orca(description = "A `/usr/local/bin/update` exists that is not orca's gate.")]
    #[serde(default)]
    pub foreign_gate: bool,
    #[orca(description = "inittab getty lines that already set another login program.")]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub console_drift: Vec<String>,
}

pub fn unit_facts(
    cpu: Option<u32>,
    mem_mb: Option<u64>,
    probed: Option<&StandardFacts>,
) -> UnitFacts {
    UnitFacts {
        cpu,
        mem_mb,
        has_root_console: probed.is_some_and(|f| f.has_root_console),
        has_update_command: probed.is_some_and(|f| f.has_update_command),
    }
}

pub fn standard_guard(base: UnitGuard) -> UnitGuard {
    UnitGuard {
        require_root_console: true,
        require_update_command: true,
        ..base
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Write {
        path: String,
        contents: String,
        mode: &'static str,
        before: Option<String>,
    },
    Exec {
        argv: Vec<String>,
        why: &'static str,
    },
    VerifyUnit,
    RunUnit,
    Refuse {
        target: String,
        reason: String,
    },
}

impl Step {
    fn exec(argv: &[&str], why: &'static str) -> Self {
        Step::Exec {
            argv: argv.iter().map(|s| s.to_string()).collect(),
            why,
        }
    }

    fn blocker(&self) -> Option<String> {
        match self {
            Step::Refuse { target, reason } => Some(format!("{target}: {reason}")),
            _ => None,
        }
    }

    fn to_change(&self, ctid: u64) -> PlannedChange {
        match self {
            Step::Write {
                path,
                contents,
                mode,
                before,
            } => match before {
                Some(b) => PlannedChange::new(format!("ct/{ctid}:{path}"), "overwrite")
                    .with_detail(format!(
                        "mode {mode}; {}",
                        crate::backup_jobs::line_diff(b, contents)
                    )),
                None => PlannedChange::new(format!("ct/{ctid}:{path}"), "create")
                    .with_detail(format!("mode {mode}")),
            },
            Step::Exec { argv, why } => {
                PlannedChange::new(format!("ct/{ctid}: {}", argv.join(" ")), "exec")
                    .with_detail(why.to_string())
            }
            Step::VerifyUnit => PlannedChange::new(format!("ct/{ctid}: {UPDATE_UNIT}"), "verify")
                .with_detail(format!(
                    "`systemctl show -p FragmentPath -p DropInPaths`: loaded from \
                     {UPDATE_UNIT_PATH} with no drop-ins"
                )),
            Step::RunUnit => PlannedChange::new(format!("ct/{ctid}: {UPDATE_UNIT}"), "run")
                .with_detail(format!(
                    "refuse if activating; `systemctl stop --job-mode=fail` an earlier finished \
                     run; `systemctl start --no-block --job-mode=fail {UPDATE_UNIT}`; a new \
                     InvocationID within {}s (else its queued start job is cancelled), then poll \
                     `systemctl show` every {}s for up to {}h until ActiveState=active \
                     Result=success; output from `systemctl status --lines=40`",
                    UPDATE_START_TIMEOUT.as_secs(),
                    UPDATE_POLL.as_secs(),
                    UPDATE_DEADLINE.as_secs() / 3600
                )),
            Step::Refuse { target, reason } => {
                PlannedChange::new(format!("ct/{ctid}:{target}"), "refused").with_detail(reason)
            }
        }
    }
}

fn blockers(steps: &[Step]) -> Vec<String> {
    steps.iter().filter_map(Step::blocker).collect()
}

#[orca_struct(verbatim)]
pub struct StepOutcome {
    pub target: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
}

#[orca_struct(verbatim)]
pub struct GuestApplied {
    pub ctid: u64,
    pub steps: Vec<StepOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupRef>,
}

#[orca_struct(copy, default, eq, rename_all = "snake_case")]
pub enum Updater {
    #[orca(description = "community-scripts' updater when present, else the OS package manager.")]
    #[default]
    Auto,
    Community,
    Apt,
    Apk,
}

impl std::str::FromStr for Updater {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "auto" => Ok(Updater::Auto),
            "community" => Ok(Updater::Community),
            "apt" => Ok(Updater::Apt),
            "apk" => Ok(Updater::Apk),
            other => bail!("updater '{other}' must be auto | community | apt | apk"),
        }
    }
}

#[orca_struct(default, verbatim)]
pub struct GuestUpdatePayload {
    #[serde(default)]
    pub updater: Updater,
    #[orca(
        description = "Backup storage for the pre-update vzdump; default: the node's first backup storage."
    )]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<String>,
    #[serde(default)]
    #[orca(
        description = "Preview: return the plan and change nothing.",
        rename = "dryRun"
    )]
    pub dry_run: bool,
}

pub fn updater_commands(updater: Updater, facts: &StandardFacts) -> Result<Vec<Step>> {
    let resolved = match (updater, &facts.os) {
        (Updater::Auto, _) if facts.community_updater => Updater::Community,
        (Updater::Auto, Os::Alpine) => Updater::Apk,
        (Updater::Auto, Os::Debian) => Updater::Apt,
        (Updater::Auto, Os::Other) => {
            bail!("no updater for this OS: no {COMMUNITY_UPDATER}, and not Debian or Alpine")
        }
        (Updater::Community, _) if !facts.community_updater => {
            bail!("updater 'community' needs {COMMUNITY_UPDATER}, which is not present")
        }
        (Updater::Apt, os) if *os != Os::Debian => bail!("updater 'apt' needs Debian/Ubuntu"),
        (Updater::Apk, os) if *os != Os::Alpine => bail!("updater 'apk' needs Alpine"),
        (u, _) => u,
    };
    Ok(match resolved {
        Updater::Community => vec![Step::exec(&[COMMUNITY_UPDATER], "the app's own updater")],
        Updater::Apk => vec![
            Step::exec(&["/sbin/apk", "update"], "refresh package index"),
            Step::exec(&["/sbin/apk", "upgrade"], "upgrade packages"),
        ],
        _ => vec![
            Step::exec(&["/usr/bin/apt-get", "update"], "refresh package index"),
            Step::exec(
                &[
                    "/usr/bin/apt-get",
                    "-y",
                    "-o",
                    "Dpkg::Options::=--force-confdef",
                    "-o",
                    "Dpkg::Options::=--force-confold",
                    "dist-upgrade",
                ],
                "upgrade packages, keeping changed config files",
            ),
        ],
    })
}

pub fn update_unit(commands: &[Step]) -> String {
    let mut unit = String::from(
        "[Unit]
Description=orca guest update (runs after an orca backup)

[Service]
Type=oneshot
RemainAfterExit=yes
Environment=DEBIAN_FRONTEND=noninteractive
StandardOutput=journal
StandardError=journal
",
    );
    for c in commands {
        if let Step::Exec { argv, .. } = c {
            unit.push_str(&format!("ExecStart={}\n", argv.join(" ")));
        }
    }
    unit
}

pub fn updater_steps(commands: Vec<Step>, os: &Os) -> Vec<Step> {
    if *os != Os::Debian {
        return commands;
    }
    vec![
        Step::Write {
            path: UPDATE_UNIT_PATH.into(),
            contents: update_unit(&commands),
            mode: "0644",
            before: None,
        },
        Step::exec(
            &["systemctl", "daemon-reload"],
            "load the transient update unit",
        ),
        Step::VerifyUnit,
        Step::RunUnit,
    ]
}

pub fn plan_update<A: Serialize>(
    tool: &str,
    inputs: &A,
    ctid: u64,
    payload: &GuestUpdatePayload,
    facts: Option<&StandardFacts>,
) -> Result<ExecutionPlan> {
    let mut changes = vec![
        PlannedChange::new(format!("lxc/{ctid}"), "backup").with_detail(format!(
            "vzdump snapshot to {}, waited on; a failed backup aborts the update",
            payload
                .storage
                .as_deref()
                .unwrap_or("the node's first backup storage")
        )),
        PlannedChange::new(format!("ct/{ctid}:{BACKUP_MARKER}"), "create")
            .with_detail("the backup reference; opens the in-guest `update` gate for an hour"),
    ];
    let mut summary = format!("back up then update CT {ctid}");
    match facts {
        Some(f) => {
            let commands = updater_commands(payload.updater, f)?;
            for b in blockers(&commands) {
                summary.push_str("; ");
                summary.push_str(&b);
            }
            changes.extend(
                updater_steps(commands, &f.os)
                    .iter()
                    .map(|s| s.to_change(ctid)),
            );
        }
        None => changes.push(
            PlannedChange::new(format!("ct/{ctid}: updater"), "exec").with_detail(format!(
                "{:?}, resolved from a probe at apply time: {COMMUNITY_UPDATER} when present, else \
                 apt-get (Debian/Ubuntu, as {UPDATE_UNIT}) or apk (Alpine)",
                payload.updater
            )),
        ),
    }
    execute::plan(tool, inputs, summary, changes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(os: Os) -> StandardFacts {
        StandardFacts {
            os,
            has_root_console: false,
            has_update_command: false,
            community_updater: false,
            legacy_backup_key: false,
            foreign_gate: false,
            console_drift: Vec::new(),
        }
    }

    #[test]
    fn guard_requires_console_and_update_only_when_probed() {
        let base = UnitGuard::min_resources("lxc", 1, 512);
        let g = standard_guard(base.clone());
        let none = unit_facts(Some(1), Some(1024), None);
        assert_eq!(g.check(&none).len(), 2);
        let ok = StandardFacts {
            has_root_console: true,
            has_update_command: true,
            ..facts(Os::Debian)
        };
        assert!(g.is_satisfied(&unit_facts(Some(1), Some(1024), Some(&ok))));
        assert!(
            base.is_satisfied(&none),
            "the provisioning guard is unchanged"
        );
    }

    #[test]
    fn plan_without_a_probe_names_how_the_updater_is_chosen() {
        let p = plan_update(
            "unit.update",
            &serde_json::json!({}),
            116,
            &GuestUpdatePayload::default(),
            None,
        )
        .unwrap();
        assert!(p.dry_run);
        assert_eq!(p.changes.len(), 3);
        assert_eq!(p.changes[0].action, "backup");
    }
}
