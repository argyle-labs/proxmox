//! `proxmox.guest.unprivileged` — convert a privileged LXC to unprivileged
//! through PVE's own path: back up, restore the archive with `unprivileged=1`
//! (PVE shifts rootfs and volume ownership during the restore), start, check.
//! Any failure after the CT is stopped restores the original archive.
//!
//! What PVE's restore cannot do is planned but left to orca's root host seam
//! (orca#762): a custom `lxc.idmap`, and resetting raw `lxc.*` keys such as
//! AppArmor and seccomp.

use plugin_toolkit::contract::plan::PlannedChange;
use plugin_toolkit::prelude::*;

use crate::execute::Change;
use crate::pve_config::{LxcConfig, MountSource, PveStr};

/// The baldur/freyr mapping: container uid 99 and gid 100 pass through to the
/// host, everything else shifts by 100000.
pub const FLEET_IDMAP: &[&str] = &[
    "u 0 100000 99",
    "u 99 99 1",
    "u 100 100100 65436",
    "g 0 100000 100",
    "g 100 100 1",
    "g 101 100101 65435",
];

/// What PVE applies to an unprivileged CT with no `lxc.idmap`.
pub const PVE_DEFAULT_IDMAP: &[&str] = &["u 0 100000 65536", "g 0 100000 65536"];

/// A host bind and what the conversion does with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HostBind {
    pub key: String,
    pub source: String,
    pub target: String,
    pub action: String,
}

/// A `devN` passthrough and the gid it presents inside the CT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DevicePassthrough {
    pub key: String,
    pub value: String,
    pub note: String,
}

/// A raw `lxc.*` line in the current config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RawKey {
    pub key: String,
    pub value: String,
    /// Set when changing it needs orca's root host seam.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub needs_root_seam: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct UnprivilegedPlan {
    pub vmid: u64,
    pub node: String,
    pub already_unprivileged: bool,
    /// The idmap asked for.
    pub target_idmap: Vec<String>,
    /// The idmap the restore applies.
    pub applied_idmap: Vec<String>,
    /// `features` after the conversion.
    pub features: String,
    pub features_dropped: Vec<String>,
    pub devices: Vec<DevicePassthrough>,
    pub host_binds: Vec<HostBind>,
    pub raw_keys: Vec<RawKey>,
    /// Everything the conversion leaves undone until the root host seam lands.
    pub needs_root_seam: Vec<String>,
    pub steps: Vec<String>,
}

const ROOT_SEAM: &str = "orca#762 root host seam";

fn raw_key_need(key: &str, value: &str) -> Option<String> {
    match key {
        "lxc.apparmor.profile" if value.trim() != "generated" => Some(format!(
            "reset AppArmor from '{}' to PVE's generated profile ({ROOT_SEAM})",
            value.trim()
        )),
        "lxc.seccomp.profile" => Some(format!(
            "reset seccomp from '{}' to PVE's default ({ROOT_SEAM})",
            value.trim()
        )),
        "lxc.idmap" => Some(format!("replace the existing lxc.idmap ({ROOT_SEAM})")),
        k if k.starts_with("lxc.cgroup") || k == "lxc.mount.entry" || k.starts_with("lxc.cap") => {
            Some(format!("review {k} for an unprivileged CT ({ROOT_SEAM})"))
        }
        _ => None,
    }
}

/// The conversion of `cfg` to unprivileged with `idmap` as the wanted mapping.
pub fn plan(vmid: u64, node: &str, cfg: &LxcConfig, idmap: &[String]) -> UnprivilegedPlan {
    let already_unprivileged = cfg.unprivileged == Some(true);
    let mut needs = Vec::new();
    let applied: Vec<String> = PVE_DEFAULT_IDMAP.iter().map(|s| s.to_string()).collect();
    if idmap != applied.as_slice() {
        needs.push(format!(
            "apply idmap [{}]; the restore applies PVE's default [{}] ({ROOT_SEAM}, plus \
             matching /etc/subuid and /etc/subgid entries)",
            idmap.join("; "),
            applied.join("; ")
        ));
    }
    let mut features = cfg.features.clone().unwrap_or_default();
    let mut features_dropped = Vec::new();
    if let Some(m) = features.mount.take() {
        features_dropped.push(format!("mount={}", m.render()));
    }
    let host_binds = cfg
        .mp
        .iter()
        .filter_map(|(i, m)| match &m.volume {
            MountSource::Path(p) if !p.as_str().starts_with("/dev/") => Some(HostBind {
                key: format!("mp{i}"),
                source: p.to_string(),
                target: m.mp.as_ref().map(|t| t.to_string()).unwrap_or_default(),
                action: "kept as is; host ownership is not shifted, so files owned by uids \
                         outside the idmap's passthrough read as nobody inside the CT"
                    .into(),
            }),
            _ => None,
        })
        .collect();
    let devices = cfg
        .dev
        .iter()
        .map(|(i, d)| DevicePassthrough {
            key: format!("dev{i}"),
            value: d.render(),
            note: "kept; a gid= option must name a gid the idmap maps".into(),
        })
        .collect();
    let raw_keys: Vec<RawKey> = cfg
        .lxc
        .iter()
        .flat_map(|r| r.0.iter())
        .map(|(k, v)| RawKey {
            key: k.as_str().to_string(),
            value: v.as_str().to_string(),
            needs_root_seam: raw_key_need(k.as_str(), v.as_str()),
        })
        .collect();
    needs.extend(raw_keys.iter().filter_map(|r| r.needs_root_seam.clone()));
    let steps = if already_unprivileged {
        Vec::new()
    } else {
        vec![
            format!("back up CT {vmid} (vzdump mode=stop); refuse if it fails"),
            format!("stop CT {vmid}"),
            format!(
                "restore CT {vmid} from that archive with unprivileged=1, features={}",
                features.render()
            ),
            format!("start CT {vmid} and wait for it to run"),
            "on any failure after the stop, restore the original archive and start it".into(),
        ]
    };
    UnprivilegedPlan {
        vmid,
        node: node.to_string(),
        already_unprivileged,
        target_idmap: idmap.to_vec(),
        applied_idmap: applied,
        features: features.render(),
        features_dropped,
        devices,
        host_binds,
        raw_keys,
        needs_root_seam: needs,
        steps,
    }
}

/// The PVE calls a conversion makes.
pub(crate) trait ConvertIo {
    async fn backup(&self) -> Result<String>;
    async fn stop(&self) -> Result<()>;
    /// Restore `archive` over the CT; `convert` carries the unprivileged
    /// `features`, `None` restores the archive as it was.
    async fn restore(&self, archive: &str, convert: Option<&str>) -> Result<()>;
    async fn start(&self) -> Result<()>;
    async fn running(&self) -> Result<bool>;
}

fn audit(vmid: u64, step: &str, outcome: &str) {
    tracing::info!(target: "audit", provider = "proxmox", vmid, step, outcome, "guest.unprivileged");
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct UnprivilegedApplied {
    pub vmid: u64,
    pub backup: String,
    pub needs_root_seam: Vec<String>,
}

/// Run `plan` through `io`. The backup must succeed before anything changes;
/// after the stop, any failure restores the original archive.
pub(crate) async fn convert<I: ConvertIo>(
    io: &I,
    plan: &UnprivilegedPlan,
) -> Result<UnprivilegedApplied> {
    let vmid = plan.vmid;
    let archive = match io.backup().await {
        Ok(a) => {
            audit(vmid, "backup", &a);
            a
        }
        Err(e) => {
            audit(vmid, "backup", "failed; nothing changed");
            return Err(e.context(format!("CT {vmid}: backup failed, conversion refused")));
        }
    };
    io.stop().await.map_err(|e| {
        audit(vmid, "stop", "failed; nothing changed");
        e.context(format!("CT {vmid}: stop failed"))
    })?;
    audit(vmid, "stop", "ok");
    let converted = async {
        io.restore(&archive, Some(&plan.features)).await?;
        audit(vmid, "restore-unprivileged", "ok");
        io.start().await?;
        audit(vmid, "start", "ok");
        if !io.running().await? {
            bail!("CT {vmid} is not running after the conversion");
        }
        audit(vmid, "health", "running");
        Ok(())
    }
    .await;
    if let Err(e) = converted {
        audit(vmid, "convert", &format!("failed: {e:#}; rolling back"));
        let rolled = async {
            io.restore(&archive, None).await?;
            io.start().await
        }
        .await;
        return Err(match rolled {
            Ok(()) => {
                audit(vmid, "rollback", "restored the original archive");
                e.context(format!("CT {vmid}: restored the original from {archive}"))
            }
            Err(r) => {
                audit(vmid, "rollback", &format!("failed: {r:#}"));
                e.context(format!(
                    "CT {vmid}: rollback from {archive} also failed: {r:#}"
                ))
            }
        });
    }
    Ok(UnprivilegedApplied {
        vmid,
        backup: archive,
        needs_root_seam: plan.needs_root_seam.clone(),
    })
}

/// The real conversion for one CT. Restores run as `root@pam`, which bind
/// mounts need.
struct PveConvert {
    endpoint: String,
    node: String,
    vmid: u64,
    storage: Option<String>,
    cfg: crate::Config,
}

impl ConvertIo for PveConvert {
    async fn backup(&self) -> Result<String> {
        let b = crate::unit_provider::ProxmoxUnitProvider
            .backup_lxc_mode(&self.endpoint, self.vmid, self.storage.as_deref(), "stop")
            .await?;
        Ok(b.locator)
    }

    async fn stop(&self) -> Result<()> {
        crate::unit_provider::lifecycle(
            &self.endpoint,
            &self.node,
            self.vmid,
            crate::GuestKind::Lxc,
            "stop",
        )
    }

    async fn restore(&self, archive: &str, convert: Option<&str>) -> Result<()> {
        let http = crate::guest_mount::root_client(&self.endpoint, &self.cfg)
            .await
            .map_err(|e| anyhow!("{e}"))?;
        let url = format!(
            "{}/nodes/{}/lxc",
            self.cfg.base_url.trim_end_matches('/'),
            crate::backup::enc(&self.node)
        );
        let mut pairs = vec![
            ("vmid".to_string(), self.vmid.to_string()),
            ("ostemplate".to_string(), archive.to_string()),
            ("restore".to_string(), "1".to_string()),
            ("force".to_string(), "1".to_string()),
        ];
        if let Some(features) = convert {
            pairs.push(("unprivileged".into(), "1".into()));
            if !features.is_empty() {
                pairs.push(("features".into(), features.to_string()));
            }
        }
        let upid = crate::backup::post_form_data(&http, &url, &pairs).await?;
        let upid = upid
            .as_str()
            .ok_or_else(|| anyhow!("restore of CT {} returned no task", self.vmid))?;
        crate::unit_provider::wait_for_restore(&self.endpoint, &self.node, upid).await
    }

    async fn start(&self) -> Result<()> {
        crate::unit_provider::lifecycle(
            &self.endpoint,
            &self.node,
            self.vmid,
            crate::GuestKind::Lxc,
            "start",
        )
    }

    async fn running(&self) -> Result<bool> {
        let deadline = plugin_toolkit::time::Deadline::after(std::time::Duration::from_secs(120));
        loop {
            let status: serde_json::Value = plugin_toolkit::api::call(
                "proxmox.get_vm_status_nodes_node_lxc_vmid_status_current",
                &self.endpoint,
                json!({ "node": self.node, "vmid": self.vmid }),
            )?;
            if status.get("status").and_then(|s| s.as_str()) == Some("running") {
                return Ok(true);
            }
            if deadline.reached() {
                return Ok(false);
            }
            plugin_toolkit::time::sleep(std::time::Duration::from_secs(3)).await;
        }
    }
}

/// The conversion as planned, and the dry-run plan or what was applied.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UnprivilegedResult {
    pub conversion: UnprivilegedPlan,
    pub outcome: Change<UnprivilegedApplied>,
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct GuestUnprivilegedArgs {
    #[arg(long)]
    pub endpoint: String,
    /// LXC container id.
    #[arg(long)]
    pub vmid: u64,
    /// Wanted idmap lines (`u|g <ct> <host> <count>`); defaults to the fleet
    /// mapping that passes uid 99 and gid 100 through.
    #[arg(long = "idmap")]
    #[serde(default)]
    pub idmap: Vec<String>,
    /// Backup storage; defaults to the node's first backup storage.
    #[arg(long)]
    pub storage: Option<String>,
    /// Convert even though the plan lists work left for the root host seam.
    #[arg(long)]
    #[serde(default)]
    pub accept_root_seam_gaps: bool,
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

/// [MUTATES STATE] Convert a privileged LXC to unprivileged: back up, stop,
/// restore with `unprivileged=1` (PVE shifts rootfs and volume ownership),
/// start and check it runs; roll back to the backup on any failure. Host-path
/// binds are never shifted. A plan unless `execute`; executing with
/// `needsRootSeam` items needs `acceptRootSeamGaps`.
#[orca_tool(
    domain = "proxmox",
    verb = "guest.unprivileged",
    execute_gated = false,
    role = "admin"
)]
async fn proxmox_guest_unprivileged(
    args: GuestUnprivilegedArgs,
    ctx: &ToolCtx,
) -> Result<UnprivilegedResult> {
    const TOOL: &str = "proxmox.guest.unprivileged";
    crate::execute::require_admin(TOOL, ctx.caller().as_ref())?;
    let ct = crate::lxc_guest::find_ct(&args.endpoint, args.vmid)?;
    let crate::pve_config::GuestConfig::Lxc(cfg) = crate::pve_config::GuestConfig::fetch(
        crate::GuestKind::Lxc,
        &args.endpoint,
        &ct.node,
        args.vmid,
    )?
    else {
        bail!("guest {} is not an LXC", args.vmid);
    };
    let idmap: Vec<String> = if args.idmap.is_empty() {
        FLEET_IDMAP.iter().map(|s| s.to_string()).collect()
    } else {
        args.idmap.clone()
    };
    let p = plan(args.vmid, &ct.node, &cfg, &idmap);
    if !args.execute || p.already_unprivileged {
        let changes = p
            .steps
            .iter()
            .map(|s| {
                PlannedChange::new(format!("ct/{}", args.vmid), "convert").with_detail(s.clone())
            })
            .collect();
        let plan_out = crate::execute::plan(
            TOOL,
            &args,
            format!("convert CT {} to unprivileged", args.vmid),
            changes,
        )?;
        return Ok(UnprivilegedResult {
            conversion: p,
            outcome: Change::Plan(plan_out),
        });
    }
    crate::execute::authorize_execute(TOOL, ctx.caller().as_ref())?;
    if !p.needs_root_seam.is_empty() && !args.accept_root_seam_gaps {
        bail!(
            "CT {} conversion leaves work for the root host seam: {}; pass acceptRootSeamGaps to convert anyway",
            args.vmid,
            p.needs_root_seam.join("; ")
        );
    }
    let io = PveConvert {
        cfg: crate::tools::resolve_config(&args.endpoint).await?,
        endpoint: args.endpoint.clone(),
        node: ct.node.clone(),
        vmid: args.vmid,
        storage: args.storage.clone(),
    };
    let applied = convert(&io, &p).await?;
    Ok(UnprivilegedResult {
        conversion: p,
        outcome: Change::Applied(applied),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const NJORD: &str = "arch: amd64\nhostname: njord\nfeatures: mount=cifs,nesting=1\n\
        rootfs: local-lvm:vm-115-disk-0,size=8G\nmp0: /mnt/data,mp=/mnt/data\n\
        mp1: /mnt/local-config,mp=/var/lib/plexmediaserver\n\
        dev0: /dev/dri/renderD128,gid=104\n\
        lxc.apparmor.profile: unconfined\nlxc.seccomp.profile: \n";

    fn fleet() -> Vec<String> {
        FLEET_IDMAP.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn plan_lists_binds_devices_dropped_features_and_root_seam_work() {
        let cfg = crate::pve_config::lxc_from_conf("t", NJORD);
        let p = plan(115, "frigg", &cfg, &fleet());
        assert!(!p.already_unprivileged);
        assert_eq!(p.features_dropped, ["mount=cifs"]);
        assert_eq!(p.features, "nesting=1");
        let binds: Vec<&str> = p.host_binds.iter().map(|b| b.source.as_str()).collect();
        assert_eq!(binds, ["/mnt/data", "/mnt/local-config"]);
        assert_eq!(p.devices[0].key, "dev0");
        let needs = p.needs_root_seam.join("\n");
        assert!(needs.contains("u 99 99 1"), "{needs}");
        assert!(
            needs.contains("AppArmor") && needs.contains("seccomp"),
            "{needs}"
        );
        assert_eq!(p.steps.len(), 5);
    }

    #[test]
    fn the_pve_default_idmap_needs_no_root_seam_on_a_clean_ct() {
        let cfg = crate::pve_config::lxc_from_conf("t", "arch: amd64\nmp0: /srv/a,mp=/a\n");
        let default: Vec<String> = PVE_DEFAULT_IDMAP.iter().map(|s| s.to_string()).collect();
        assert!(plan(1, "n", &cfg, &default).needs_root_seam.is_empty());
    }

    #[test]
    fn an_unprivileged_ct_has_nothing_to_do() {
        let cfg = crate::pve_config::lxc_from_conf("t", "unprivileged: 1\n");
        let p = plan(1, "n", &cfg, &fleet());
        assert!(p.already_unprivileged && p.steps.is_empty());
    }

    #[derive(Default)]
    struct Fake {
        calls: Mutex<Vec<String>>,
        fail: Option<&'static str>,
        running: bool,
    }

    impl Fake {
        fn hit(&self, step: &str) -> Result<()> {
            self.calls.lock().unwrap().push(step.to_string());
            if self.fail == Some(step) {
                bail!("{step} failed");
            }
            Ok(())
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl ConvertIo for Fake {
        async fn backup(&self) -> Result<String> {
            self.hit("backup")
                .map(|()| "local:backup/vzdump-lxc-115.tar.zst".into())
        }
        async fn stop(&self) -> Result<()> {
            self.hit("stop")
        }
        async fn restore(&self, _: &str, convert: Option<&str>) -> Result<()> {
            self.hit(if convert.is_some() {
                "restore-unprivileged"
            } else {
                "restore-original"
            })
        }
        async fn start(&self) -> Result<()> {
            self.hit("start")
        }
        async fn running(&self) -> Result<bool> {
            self.hit("running").map(|()| self.running)
        }
    }

    fn run(fake: &Fake) -> Result<UnprivilegedApplied> {
        let cfg = crate::pve_config::lxc_from_conf("t", NJORD);
        let p = plan(115, "frigg", &cfg, &fleet());
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(convert(fake, &p))
    }

    #[test]
    fn a_clean_conversion_backs_up_first_and_checks_health() {
        let fake = Fake {
            running: true,
            ..Default::default()
        };
        let out = run(&fake).unwrap();
        assert_eq!(
            fake.calls(),
            ["backup", "stop", "restore-unprivileged", "start", "running"]
        );
        assert!(out.backup.contains("vzdump") && !out.needs_root_seam.is_empty());
    }

    #[test]
    fn a_failed_backup_changes_nothing() {
        let fake = Fake {
            fail: Some("backup"),
            ..Default::default()
        };
        assert!(run(&fake).unwrap_err().to_string().contains("refused"));
        assert_eq!(fake.calls(), ["backup"]);
    }

    #[test]
    fn a_failed_restore_or_unhealthy_start_rolls_back_to_the_backup() {
        let fake = Fake {
            fail: Some("restore-unprivileged"),
            running: true,
            ..Default::default()
        };
        let e = run(&fake).unwrap_err();
        assert!(format!("{e:#}").contains("restored the original"), "{e:#}");
        assert_eq!(
            fake.calls(),
            [
                "backup",
                "stop",
                "restore-unprivileged",
                "restore-original",
                "start"
            ]
        );
        let fake = Fake::default();
        run(&fake).unwrap_err();
        assert_eq!(
            fake.calls(),
            [
                "backup",
                "stop",
                "restore-unprivileged",
                "start",
                "running",
                "restore-original",
                "start"
            ]
        );
    }
}
