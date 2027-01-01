use std::time::Duration;

use plugin_toolkit::contract::plan::{ExecutionPlan, PlannedChange};
use plugin_toolkit::contract::{BackupRef, UnitFacts, UnitGuard};
use plugin_toolkit::prelude::*;

use crate::execute::{self};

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
#[orca::object(eq, rename_all = "snake_case")]
pub enum Os {
    Debian,
    Alpine,
    Other,
}

#[orca::object(eq, verbatim)]
pub struct StandardFacts {
    pub os: Os,
    pub has_root_console: bool,
    #[orca(description = "The orca `update` gate is installed.")]
    pub has_update_command: bool,
    #[orca(description = "community-scripts' `/usr/bin/update` is present.")]
    pub community_updater: bool,
    #[orca(description = "The hand-rolled gate's ssh key is still in the container.")]
    #[orca(default)]
    pub legacy_backup_key: bool,
    #[orca(description = "A `/usr/local/bin/update` exists that is not orca's gate.")]
    #[orca(default)]
    pub foreign_gate: bool,
    #[orca(description = "inittab getty lines that already set another login program.")]
    #[orca(default, skip_if = "Vec::is_empty")]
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
}

impl Step {
    fn exec(argv: &[&str], why: &'static str) -> Self {
        Step::Exec {
            argv: argv.iter().map(|s| s.to_string()).collect(),
            why,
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
        }
    }
}

#[orca::object(verbatim)]
pub struct StepOutcome {
    pub target: String,
    pub action: String,
    #[orca(skip_if = "Option::is_none")]
    pub output: Option<String>,
}

#[orca::object(verbatim)]
pub struct GuestApplied {
    pub ctid: u64,
    pub steps: Vec<StepOutcome>,
    #[orca(skip_if = "Option::is_none")]
    pub backup: Option<BackupRef>,
}

#[orca::object(copy, default, eq, rename_all = "snake_case")]
pub enum Updater {
    #[orca(description = "community-scripts' updater when present, else the OS package manager.")]
    #[default]
    Auto,
    Community,
    Apt,
    Apk,
}

#[orca::object(default, verbatim)]
pub struct GuestUpdatePayload {
    #[orca(default)]
    pub updater: Updater,
    #[orca(
        description = "Backup storage for the pre-update vzdump; default: the node's first backup storage."
    )]
    #[orca(optional)]
    pub storage: Option<String>,
    #[orca(default)]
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
    let summary = format!("back up then update CT {ctid}");
    match facts {
        Some(f) => {
            let commands = updater_commands(payload.updater, f)?;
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
