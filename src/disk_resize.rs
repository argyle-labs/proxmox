//! `proxmox.guest.disk_resize`: grow one guest disk, refused when the grow
//! would over-commit the LVM-thin pool it lives on (see [`crate::thin_pool`]).
//!
//! Dry-run by default. PVE only grows disks, so a target at or below the
//! current size is rejected rather than planned.

use plugin_toolkit::contract::CallerIdentity;
use plugin_toolkit::contract::plan::PlannedChange;
use plugin_toolkit::prelude::*;
use plugin_toolkit::reqwest;
use plugin_toolkit::serde_json::Value;

use crate::Config;
use crate::backup::{enc, put_form, raw_get_data};
use crate::execute::{self, Change};
use crate::thin_pool::{self, PoolCommit};
use crate::tools::resolve_config;

const TOOL: &str = "proxmox.guest.disk_resize";

#[derive(clap::Args, Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DiskResizeArgs {
    #[arg(long)]
    pub endpoint: String,
    #[arg(long)]
    pub node: String,
    #[arg(long)]
    pub vmid: u64,
    /// `qemu` or `lxc`.
    #[arg(long)]
    pub kind: String,
    /// Config key of the disk: `scsi0`, `virtio1`, `rootfs`, `mp0`, ...
    #[arg(long)]
    pub disk: String,
    /// `+10G` grows by that much; `64G` grows to that size. Units K/M/G/T
    /// (binary); a bare number is bytes.
    #[arg(long)]
    pub size: String,
    /// Apply. Omitted, returns the plan and changes nothing.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct DiskResizeApplied {
    pub dry_run: bool,
    pub node: String,
    pub vmid: u64,
    pub disk: String,
    pub from_bytes: u64,
    pub to_bytes: u64,
}

/// Bytes in a PVE size string (`32G`, `512M`, `1T`, `4096`).
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, mult) = match s.chars().last()? {
        'K' | 'k' => (&s[..s.len() - 1], 1u64 << 10),
        'M' | 'm' => (&s[..s.len() - 1], 1 << 20),
        'G' | 'g' => (&s[..s.len() - 1], 1 << 30),
        'T' | 't' => (&s[..s.len() - 1], 1 << 40),
        _ => (s, 1),
    };
    let v: f64 = num.parse().ok()?;
    (v >= 0.0).then_some((v * mult as f64) as u64)
}

/// `(storage, size_bytes)` of a disk config value such as
/// `local-lvm:vm-100-disk-0,size=32G`.
pub fn parse_disk(value: &str) -> Option<(String, u64)> {
    let mut parts = value.split(',');
    let (storage, _) = parts.next()?.split_once(':')?;
    let size = parts
        .find_map(|p| p.strip_prefix("size="))
        .and_then(parse_size)?;
    Some((storage.to_string(), size))
}

/// Target size for `spec` applied to a disk of `current` bytes.
pub fn target_bytes(current: u64, spec: &str) -> Result<u64> {
    let to = match spec.trim().strip_prefix('+') {
        Some(delta) => current
            .saturating_add(parse_size(delta).ok_or_else(|| anyhow!("unparseable size '{spec}'"))?),
        None => parse_size(spec).ok_or_else(|| anyhow!("unparseable size '{spec}'"))?,
    };
    if to <= current {
        bail!(
            "target {to} bytes is not larger than the current {current} bytes; PVE cannot shrink a disk"
        );
    }
    Ok(to)
}

fn kind_path(kind: &str) -> Result<&'static str> {
    match kind {
        "qemu" => Ok("qemu"),
        "lxc" => Ok("lxc"),
        k => bail!("kind must be 'qemu' or 'lxc', got '{k}'"),
    }
}

/// The pool's commitment, or `None` when `storage` is not LVM-thin.
async fn pool_for(
    http: &reqwest::Client,
    cfg: &Config,
    node: &str,
    storage: &str,
) -> Result<Option<PoolCommit>> {
    let status = raw_get_data(
        http,
        &cfg.base_url,
        &format!("nodes/{}/storage/{}/status", enc(node), enc(storage)),
    )
    .await?;
    if status.get("type").and_then(Value::as_str) != Some("lvmthin") {
        return Ok(None);
    }
    let content = raw_get_data(
        http,
        &cfg.base_url,
        &format!("nodes/{}/storage/{}/content", enc(node), enc(storage)),
    )
    .await?;
    Ok(Some(PoolCommit {
        node: node.to_string(),
        storage: storage.to_string(),
        size_bytes: status.get("total").and_then(Value::as_u64).unwrap_or(0),
        used_bytes: status.get("used").and_then(Value::as_u64).unwrap_or(0),
        provisioned_bytes: thin_pool::provisioned_bytes(&content),
    }))
}

pub async fn resize(
    cfg: &Config,
    args: &DiskResizeArgs,
    caller: Option<&CallerIdentity>,
) -> Result<Change<DiskResizeApplied>> {
    execute::require_admin(TOOL, caller)?;
    let kind = kind_path(&args.kind)?;
    let http = cfg.build_reqwest_client()?;
    let guest = format!("nodes/{}/{kind}/{}", enc(&args.node), args.vmid);
    let config = raw_get_data(&http, &cfg.base_url, &format!("{guest}/config")).await?;
    let value = config
        .get(&args.disk)
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("guest {} has no disk '{}'", args.vmid, args.disk))?;
    let (storage, from) = parse_disk(value)
        .ok_or_else(|| anyhow!("cannot read storage/size from '{}': {value}", args.disk))?;
    let to = target_bytes(from, &args.size)?;
    if let Some(pool) = pool_for(&http, cfg, &args.node, &storage).await? {
        thin_pool::check_grow(&pool, to - from).map_err(|e| anyhow!(e))?;
    }

    if !args.execute {
        return Ok(Change::Plan(execute::plan(
            TOOL,
            args,
            format!(
                "grow {kind} {} disk '{}' on '{storage}' from {from} to {to} bytes",
                args.vmid, args.disk
            ),
            vec![
                PlannedChange::new(format!("{guest}/resize"), "set")
                    .with_detail(format!("{}: {from} -> {to} bytes", args.disk)),
            ],
        )?));
    }
    execute::authorize_execute(TOOL, caller)?;
    let root = cfg.base_url.trim_end_matches('/');
    put_form(
        &http,
        &format!("{root}/{guest}/resize"),
        &[
            ("disk".into(), args.disk.clone()),
            ("size".into(), to.to_string()),
        ],
    )
    .await?;
    Ok(Change::Applied(DiskResizeApplied {
        dry_run: false,
        node: args.node.clone(),
        vmid: args.vmid,
        disk: args.disk.clone(),
        from_bytes: from,
        to_bytes: to,
    }))
}

/// [MUTATES STATE] Grow a guest disk. Refused when the grow would over-commit
/// its LVM-thin pool. Without `execute` returns the plan.
#[orca_tool(
    domain = "proxmox",
    verb = "guest.disk_resize",
    role = "admin",
    execute_gated = false
)]
async fn proxmox_guest_disk_resize(
    args: DiskResizeArgs,
    ctx: &ToolCtx,
) -> Result<Change<DiskResizeApplied>> {
    execute::require_admin(TOOL, ctx.caller().as_ref())?;
    let cfg = resolve_config(&args.endpoint).await?;
    resize(&cfg, &args, ctx.caller().as_ref()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    #[test]
    fn parses_pve_sizes_and_disk_values() {
        assert_eq!(parse_size("32G"), Some(32 * GIB));
        assert_eq!(parse_size("512M"), Some(512 << 20));
        assert_eq!(parse_size("4096"), Some(4096));
        assert_eq!(parse_size("x"), None);
        assert_eq!(
            parse_disk("local-lvm:vm-100-disk-0,iothread=1,size=32G"),
            Some(("local-lvm".into(), 32 * GIB))
        );
        assert_eq!(parse_disk("none,media=cdrom"), None);
    }

    #[test]
    fn target_is_relative_with_plus_and_refuses_shrink() {
        assert_eq!(target_bytes(32 * GIB, "+8G").unwrap(), 40 * GIB);
        assert_eq!(target_bytes(32 * GIB, "64G").unwrap(), 64 * GIB);
        assert!(target_bytes(32 * GIB, "32G").is_err());
        assert!(target_bytes(32 * GIB, "16G").is_err());
    }

    #[tokio::test]
    async fn dry_run_is_refused_without_admin_before_any_request() {
        let cfg = Config {
            base_url: "https://127.0.0.1:1/api2/json".into(),
            token_id: "t".into(),
            token_secret: "s".into(),
            insecure: true,
        };
        let args = DiskResizeArgs {
            endpoint: "e".into(),
            node: "n".into(),
            vmid: 100,
            kind: "qemu".into(),
            disk: "scsi0".into(),
            size: "+1G".into(),
            execute: false,
        };
        let none = resize(&cfg, &args, None).await.unwrap_err().to_string();
        assert!(none.contains("no caller identity"), "{none}");
        let reader = CallerIdentity {
            user_id: "u".into(),
            username: "op".into(),
            role: "read".into(),
            can_mutate: false,
        };
        let e = resize(&cfg, &args, Some(&reader))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("requires role 'admin'"), "{e}");
    }

    #[test]
    fn kind_is_validated() {
        assert!(kind_path("qemu").is_ok());
        assert!(kind_path("vm").is_err());
    }
}
