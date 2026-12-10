//! `proxmox.guest.mount.to_volume` — replace a host-path bind `mpN` with a new
//! PVE volume at the same target. PVE allocates the volume from the
//! `<storage>:<GiB>` value in the same config write that swaps the slot. The
//! old host path is left in place for the operator to remove.
//!
//! Copying the bind's data into the volume with the CT's idmap ownership needs
//! orca's root host seam (orca#762); until it lands the volume starts empty.

use plugin_toolkit::contract::plan::PlannedChange;
use plugin_toolkit::prelude::*;

use crate::execute::Change;
use crate::pve_config::{Digest, LxcConfig, MountPoint, MountSource, PveStr, VolumeId};

const PENDING_COPY: &str = "copy the bind's data into the volume with the CT's idmap ownership: pending orca#762 \
     root host seam; the volume starts empty";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ToVolumePlan {
    pub vmid: u64,
    pub key: String,
    pub target: String,
    /// The host path the slot binds now; left on the host.
    pub old_source: String,
    /// The `mpN` value written.
    pub new_value: String,
    pub storage: String,
    pub read_only: bool,
    pub backup: bool,
    pub pending: Vec<String>,
}

/// The swap of `key` in `cfg` to a new `size_gib` volume on `storage`.
pub fn plan(
    vmid: u64,
    cfg: &LxcConfig,
    key: &str,
    storage: &str,
    size_gib: u64,
    backup: bool,
) -> Result<ToVolumePlan> {
    let index: u16 = key
        .strip_prefix("mp")
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| anyhow!("'{key}' is not an mpN key"))?;
    let current = cfg
        .mp
        .get(&index)
        .ok_or_else(|| anyhow!("CT {vmid} has no {key}"))?;
    let MountSource::Path(old) = &current.volume else {
        bail!("CT {vmid} {key} is already a volume");
    };
    if old.is_device() {
        bail!("CT {vmid} {key} is a device, not a host directory");
    }
    if size_gib == 0 {
        bail!("size must be at least 1 GiB");
    }
    let target = current
        .mp
        .clone()
        .ok_or_else(|| anyhow!("CT {vmid} {key} has no mount target"))?;
    let vol = VolumeId::parse_str(&format!("{storage}:{size_gib}"))
        .map_err(|why| anyhow!("storage '{storage}': {why}"))?;
    let mut m = MountPoint::new(MountSource::Volume(vol));
    m.mp = Some(target.clone());
    m.backup = Some(backup);
    m.ro = current.ro;
    Ok(ToVolumePlan {
        vmid,
        key: key.to_string(),
        target: target.to_string(),
        old_source: old.to_string(),
        new_value: m.render(),
        storage: storage.to_string(),
        read_only: current.ro == Some(true),
        backup,
        pending: vec![PENDING_COPY.to_string()],
    })
}

/// The CT config reads and writes a swap needs.
pub(crate) trait ToVolumeIo {
    async fn conf(&self) -> Result<(LxcConfig, Digest)>;
    async fn put(&self, digest: &Digest, key: &str, value: &str) -> Result<()>;
    async fn running(&self) -> Result<bool>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ToVolumeApplied {
    pub vmid: u64,
    pub key: String,
    /// The volume PVE allocated.
    pub volume: String,
    pub old_source: String,
    pub pending: Vec<String>,
}

fn audit(caller: &str, vmid: u64, key: &str, step: &str, outcome: &str) {
    tracing::info!(target: "audit", provider = "proxmox", caller, vmid, key, step, outcome, "guest.mount.to_volume");
}

/// What differs between the slot after the swap and the plan.
fn slot_mismatch(p: &ToVolumePlan, slot: Option<&MountPoint>) -> Option<String> {
    let Some(m) = slot else {
        return Some("the slot is gone".into());
    };
    let MountSource::Volume(v) = &m.volume else {
        return Some("the slot is not a volume".into());
    };
    let mut diffs = Vec::new();
    if v.to_string().split(':').next() != Some(p.storage.as_str()) {
        diffs.push(format!("storage is not {}", p.storage));
    }
    if m.mp.as_ref().map(|t| t.to_string()).as_deref() != Some(p.target.as_str()) {
        diffs.push(format!("target is not {}", p.target));
    }
    if (m.ro == Some(true)) != p.read_only {
        diffs.push(format!("ro is not {}", u8::from(p.read_only)));
    }
    if m.backup.unwrap_or(false) != p.backup {
        diffs.push(format!("backup is not {}", u8::from(p.backup)));
    }
    (!diffs.is_empty()).then(|| format!("{} (volume {v})", diffs.join(", ")))
}

/// Write the swap under the config digest the plan was made from, then check
/// the slot now holds a volume at the same target.
pub(crate) async fn swap<I: ToVolumeIo>(
    io: &I,
    p: &ToVolumePlan,
    digest: &Digest,
    caller: &str,
) -> Result<ToVolumeApplied> {
    io.put(digest, &p.key, &p.new_value)
        .await
        .inspect_err(|e| audit(caller, p.vmid, &p.key, "swap", &format!("failed: {e:#}")))?;
    audit(caller, p.vmid, &p.key, "swap", &p.new_value);
    let (after, _) = io
        .conf()
        .await
        .inspect_err(|e| audit(caller, p.vmid, &p.key, "verify", &format!("failed: {e:#}")))?;
    if io.running().await? {
        audit(
            caller,
            p.vmid,
            &p.key,
            "verify",
            "failed: the CT started during the swap",
        );
        bail!(
            "CT {} started during the swap, so the read config may hold it pending; check {} by hand",
            p.vmid,
            p.key
        );
    }
    let index: u16 = p.key[2..].parse()?;
    let slot = after.mp.get(&index);
    if let Some(diff) = slot_mismatch(p, slot) {
        audit(caller, p.vmid, &p.key, "verify", &format!("failed: {diff}"));
        bail!(
            "CT {} {} does not match the plan after the swap: {diff}; check it by hand",
            p.vmid,
            p.key
        );
    }
    let volume = slot.map(|m| m.volume.render()).unwrap_or_default();
    audit(caller, p.vmid, &p.key, "verify", &volume);
    Ok(ToVolumeApplied {
        vmid: p.vmid,
        key: p.key.clone(),
        volume,
        old_source: p.old_source.clone(),
        pending: p.pending.clone(),
    })
}

struct PveToVolume {
    endpoint: String,
    node: String,
    vmid: u64,
    cfg: crate::Config,
}

impl ToVolumeIo for PveToVolume {
    async fn conf(&self) -> Result<(LxcConfig, Digest)> {
        let typed = crate::pve_config::GuestConfig::fetch(
            crate::GuestKind::Lxc,
            &self.endpoint,
            &self.node,
            self.vmid,
        )?;
        let digest = typed
            .digest()
            .cloned()
            .ok_or_else(|| anyhow!("CT {} config has no digest", self.vmid))?;
        match typed {
            crate::pve_config::GuestConfig::Lxc(c) => Ok((*c, digest)),
            _ => bail!("guest {} is not an LXC", self.vmid),
        }
    }

    /// Replacing a bind `mpN` needs `root@pam`; without a stored root password
    /// the operator gets the `pct set` step.
    async fn put(&self, digest: &Digest, key: &str, value: &str) -> Result<()> {
        let Some(http) = crate::guest_mount::root_client(&self.endpoint, &self.cfg)
            .await
            .map_err(|e| anyhow!("{e}"))?
        else {
            let mut steps = crate::remediation::root_only_steps(
                &self.endpoint,
                true,
                &self.vmid.to_string(),
                &[(key.to_string(), value.to_string())],
            );
            steps["type"] = json!("manual");
            bail!(
                "CT {}: replacing a bind mount point needs root@pam and no root password is \
                 stored; run the step: {steps}",
                self.vmid
            );
        };
        let url = format!(
            "{}/nodes/{}/lxc/{}/config",
            self.cfg.base_url.trim_end_matches('/'),
            crate::backup::enc(&self.node),
            self.vmid
        );
        let pairs = vec![
            ("digest".to_string(), digest.render()),
            (key.to_string(), value.to_string()),
        ];
        crate::backup::put_form(&http, &url, &pairs).await
    }

    async fn running(&self) -> Result<bool> {
        Ok(crate::lxc_guest::find_ct(&self.endpoint, self.vmid)?.running)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ToVolumeResult {
    pub swap: ToVolumePlan,
    pub outcome: Change<ToVolumeApplied>,
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct GuestMountToVolumeArgs {
    #[arg(long)]
    pub endpoint: String,
    /// LXC container id.
    #[arg(long)]
    pub vmid: u64,
    /// The host-path bind slot to replace, `mpN`.
    #[arg(long)]
    pub key: String,
    #[arg(long)]
    pub storage: String,
    #[arg(long)]
    pub size_gib: u64,
    /// Include the volume in vzdump backups.
    #[arg(long)]
    #[serde(default)]
    pub backup: bool,
    /// Swap even though the volume starts empty until the data copy lands.
    #[arg(long)]
    #[serde(default)]
    pub accept_empty_volume: bool,
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

/// [MUTATES STATE] Replace a host-path bind `mpN` with a new PVE volume of
/// `sizeGib` on `storage` at the same target, with `backup` on or off, and
/// verify the slot. The old host path stays on the host. The data copy waits
/// on orca's root host seam, so executing needs `acceptEmptyVolume`. A running
/// CT is refused: PVE would leave the swap pending until the next start.
#[orca_tool(
    domain = "proxmox",
    verb = "guest.mount.to_volume",
    execute_gated = true,
    role = "admin"
)]
async fn proxmox_guest_mount_to_volume(
    args: GuestMountToVolumeArgs,
    ctx: &ToolCtx,
) -> Result<ToVolumeResult> {
    const TOOL: &str = "proxmox.guest.mount.to_volume";
    crate::execute::require_admin(TOOL, ctx.caller().as_ref())?;
    let ct = crate::lxc_guest::find_ct(&args.endpoint, args.vmid)?;
    let io = PveToVolume {
        cfg: crate::tools::resolve_config(&args.endpoint).await?,
        endpoint: args.endpoint.clone(),
        node: ct.node.clone(),
        vmid: args.vmid,
    };
    let (cfg, digest) = io.conf().await?;
    cfg.require_fully_typed(&format!("CT {}", args.vmid))?;
    let p = plan(
        args.vmid,
        &cfg,
        &args.key,
        &args.storage,
        args.size_gib,
        args.backup,
    )?;
    if !args.execute {
        let changes = vec![
            PlannedChange::new(format!("ct/{}/{}", args.vmid, p.key), "swap")
                .with_detail(format!("{} -> {}", p.old_source, p.new_value)),
        ];
        let summary = format!("move CT {} {} onto a new volume", args.vmid, p.key);
        return Ok(ToVolumeResult {
            outcome: Change::Plan(crate::execute::plan(TOOL, &args, summary, changes)?),
            swap: p,
        });
    }
    let caller = ctx.caller();
    crate::execute::authorize_execute(TOOL, caller.as_ref())?;
    if !args.accept_empty_volume {
        bail!("{PENDING_COPY}; pass acceptEmptyVolume to swap anyway");
    }
    if ct.running {
        bail!(
            "CT {} is running; stop it first so the swap applies now, not pending the next start",
            args.vmid
        );
    }
    let who = caller.map(|c| c.user_id).unwrap_or_default();
    let applied = swap(&io, &p, &digest, &who).await?;
    Ok(ToVolumeResult {
        swap: p,
        outcome: Change::Applied(applied),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const PLEX: &str = "arch: amd64\ndigest: 0123456789abcdef0123456789abcdef01234567\n\
        mp0: /mnt/data,mp=/mnt/data\nmp1: /mnt/local-config,mp=/var/lib/plexmediaserver\n\
        mp2: local-lvm:vm-115-disk-1,mp=/cache\n";

    fn cfg(text: &str) -> LxcConfig {
        crate::pve_config::lxc_from_conf("t", text)
    }

    #[test]
    fn plan_swaps_the_bind_for_a_new_volume_at_the_same_target() {
        let p = plan(115, &cfg(PLEX), "mp1", "local-lvm", 8, true).unwrap();
        assert_eq!(p.old_source, "/mnt/local-config");
        assert_eq!(
            p.new_value,
            "local-lvm:8,mp=/var/lib/plexmediaserver,backup=1"
        );
        assert_eq!(p.pending.len(), 1);
        let p = plan(115, &cfg(PLEX), "mp0", "local-lvm", 20, false).unwrap();
        assert!(p.new_value.ends_with("backup=0"), "{}", p.new_value);
    }

    #[test]
    fn plan_refuses_volumes_missing_slots_bad_storage_and_zero_size() {
        let c = cfg(PLEX);
        assert!(plan(115, &c, "mp2", "local-lvm", 8, true).is_err());
        assert!(plan(115, &c, "mp9", "local-lvm", 8, true).is_err());
        assert!(plan(115, &c, "rootfs", "local-lvm", 8, true).is_err());
        assert!(plan(115, &c, "mp1", "local-lvm,size=1", 8, true).is_err());
        assert!(plan(115, &c, "mp1", "local-lvm", 0, true).is_err());
    }

    struct Fake {
        after: String,
        puts: Mutex<Vec<String>>,
        started: bool,
    }

    impl ToVolumeIo for Fake {
        async fn conf(&self) -> Result<(LxcConfig, Digest)> {
            let c = cfg(&self.after);
            let d = c.digest.clone().unwrap();
            Ok((c, d))
        }
        async fn put(&self, d: &Digest, key: &str, value: &str) -> Result<()> {
            self.puts
                .lock()
                .unwrap()
                .push(format!("{} {key}={value}", d.render()));
            Ok(())
        }
        async fn running(&self) -> Result<bool> {
            Ok(self.started)
        }
    }

    fn run(after: &str) -> (Result<ToVolumeApplied>, Vec<String>) {
        run_with(after, false)
    }

    fn run_with(after: &str, started: bool) -> (Result<ToVolumeApplied>, Vec<String>) {
        let p = plan(115, &cfg(PLEX), "mp1", "local-lvm", 8, true).unwrap();
        let digest = cfg(PLEX).digest.unwrap();
        let fake = Fake {
            after: after.into(),
            puts: Mutex::new(Vec::new()),
            started,
        };
        let out = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(swap(&fake, &p, &digest, "op"));
        let puts = fake.puts.lock().unwrap().clone();
        (out, puts)
    }

    #[test]
    fn swap_writes_under_the_digest_and_verifies_the_new_volume() {
        let after = "digest: 1111111111111111111111111111111111111111\n\
            mp1: local-lvm:vm-115-disk-3,mp=/var/lib/plexmediaserver,backup=1\n";
        let (out, puts) = run(after);
        assert_eq!(
            puts,
            [
                "0123456789abcdef0123456789abcdef01234567 mp1=local-lvm:8,mp=/var/lib/plexmediaserver,backup=1"
            ]
        );
        let out = out.unwrap();
        assert_eq!(out.volume, "local-lvm:vm-115-disk-3");
        assert_eq!(out.old_source, "/mnt/local-config");
    }

    #[test]
    fn swap_fails_when_the_slot_is_not_a_volume_afterwards() {
        let (out, _) = run(PLEX);
        assert!(out.unwrap_err().to_string().contains("not a volume"));
    }

    #[test]
    fn swap_refuses_to_verify_a_ct_that_started_meanwhile() {
        let (out, _) = run_with(PLEX, true);
        assert!(
            out.unwrap_err()
                .to_string()
                .contains("started during the swap")
        );
    }

    #[test]
    fn swap_names_the_allocated_volume_when_storage_ro_or_backup_differ() {
        let after = "digest: 1111111111111111111111111111111111111111\n\
            mp1: other:vm-115-disk-3,mp=/var/lib/plexmediaserver,ro=1\n";
        let e = run(after).0.unwrap_err().to_string();
        for want in [
            "storage is not local-lvm",
            "ro is not 0",
            "backup is not 1",
            "other:vm-115-disk-3",
        ] {
            assert!(e.contains(want), "{want}: {e}");
        }
    }
}
