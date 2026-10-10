//! Plan for moving a QEMU disk from `sataN` to `scsiN` on virtio-scsi, which
//! passes TRIM through to a thin pool. The move changes the device the guest
//! boots from, so it is only planned here: applying it needs a console window
//! to fix the guest's boot or fstab if it does not come back.

use std::collections::BTreeMap;

use plugin_toolkit::prelude::*;

/// One config edit, in apply order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "op")]
pub enum ConfigEdit {
    Set { key: String, value: String },
    Delete { key: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BusMovePlan {
    pub from: String,
    pub to: String,
    pub edits: Vec<ConfigEdit>,
    /// Steps outside the config that a person must do.
    pub manual: Vec<String>,
}

fn set(key: &str, value: impl Into<String>) -> ConfigEdit {
    ConfigEdit::Set {
        key: key.into(),
        value: value.into(),
    }
}

/// `value` with `discard=on` and `ssd=1` set, keeping every other option.
fn with_trim(value: &str) -> String {
    let mut parts: Vec<&str> = value
        .split(',')
        .filter(|p| !p.starts_with("discard=") && !p.starts_with("ssd="))
        .collect();
    parts.extend(["discard=on", "ssd=1"]);
    parts.join(",")
}

/// Plan moving `from` (a `sataN` key) of a VM `config` to the lowest free
/// `scsiN`. `config` is the `/nodes/{n}/qemu/{id}/config` key/value object.
pub fn plan(config: &BTreeMap<String, String>, from: &str) -> Result<BusMovePlan> {
    if !from.starts_with("sata") {
        bail!("'{from}' is not a sata disk");
    }
    let value = config
        .get(from)
        .ok_or_else(|| anyhow!("VM has no '{from}'"))?;
    if value.contains("media=cdrom") {
        bail!("'{from}' is a CD-ROM, not a disk");
    }
    let to = (0..31)
        .map(|i| format!("scsi{i}"))
        .find(|k| !config.contains_key(k))
        .ok_or_else(|| anyhow!("no free scsi slot"))?;

    let mut edits = Vec::new();
    if config.get("scsihw").map(String::as_str) != Some("virtio-scsi-single") {
        edits.push(set("scsihw", "virtio-scsi-single"));
    }
    edits.push(set(&to, with_trim(value)));
    edits.push(ConfigEdit::Delete { key: from.into() });
    if let Some(boot) = config.get("boot") {
        let new = boot.replace(from, &to);
        if &new != boot {
            edits.push(set("boot", new));
        }
    }
    Ok(BusMovePlan {
        from: from.into(),
        manual: vec![
            "Take a backup of the VM before applying.".into(),
            "Apply only with console access: the guest sees a new disk device.".into(),
            format!(
                "If the guest names its root by device (e.g. /dev/ada0 on FreeBSD/OPNsense), \
                 update its fstab to the {to} device name before rebooting."
            ),
            "After boot, confirm TRIM is on inside the guest (FreeBSD: tunefs -t enable).".into(),
        ],
        to,
        edits,
    })
}

#[derive(clap::Args, Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DiskBusPlanArgs {
    #[arg(long)]
    pub endpoint: String,
    #[arg(long)]
    pub node: String,
    #[arg(long)]
    pub vmid: u64,
    /// The `sataN` disk to move.
    #[arg(long)]
    pub disk: String,
}

/// Plan a sata to virtio-scsi move for one VM disk. Read-only: there is no
/// execute; the plan lists the config edits and the manual console steps.
#[orca_tool(
    domain = "proxmox",
    verb = "guest.disk_bus_plan",
    execute_gated = false,
    role = "read"
)]
async fn proxmox_guest_disk_bus_plan(args: DiskBusPlanArgs, _ctx: &ToolCtx) -> Result<BusMovePlan> {
    let cfg = crate::tools::resolve_config(&args.endpoint).await?;
    let http = cfg.build_reqwest_client()?;
    let path = format!(
        "nodes/{}/qemu/{}/config",
        crate::backup::enc(&args.node),
        args.vmid
    );
    let data = crate::backup::raw_get_data(&http, &cfg.base_url, &path).await?;
    let config = data
        .as_object()
        .ok_or_else(|| anyhow!("VM {} config is not an object", args.vmid))?
        .iter()
        .filter_map(|(k, v)| match v {
            plugin_toolkit::serde_json::Value::String(s) => Some((k.clone(), s.clone())),
            plugin_toolkit::serde_json::Value::Number(n) => Some((k.clone(), n.to_string())),
            _ => None,
        })
        .collect();
    plan(&config, &args.disk)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn opnsense_sata0_moves_to_scsi0_with_trim_and_boot_order() {
        let c = cfg(&[
            ("sata0", "local-lvm:vm-103-disk-0,size=32G,ssd=0"),
            ("boot", "order=sata0;net0"),
            ("scsihw", "lsi"),
        ]);
        let p = plan(&c, "sata0").unwrap();
        assert_eq!(p.to, "scsi0");
        assert_eq!(
            p.edits,
            vec![
                set("scsihw", "virtio-scsi-single"),
                set("scsi0", "local-lvm:vm-103-disk-0,size=32G,discard=on,ssd=1"),
                ConfigEdit::Delete {
                    key: "sata0".into()
                },
                set("boot", "order=scsi0;net0"),
            ]
        );
        assert!(!p.manual.is_empty());
    }

    #[test]
    fn picks_a_free_slot_and_refuses_non_disks() {
        let c = cfg(&[
            ("sata1", "local-lvm:d,size=1G"),
            ("scsi0", "x"),
            ("scsihw", "virtio-scsi-single"),
        ]);
        let p = plan(&c, "sata1").unwrap();
        assert_eq!(p.to, "scsi1");
        assert!(
            !p.edits
                .iter()
                .any(|e| matches!(e, ConfigEdit::Set { key, .. } if key == "scsihw"))
        );
        assert!(plan(&cfg(&[("sata2", "none,media=cdrom")]), "sata2").is_err());
        assert!(plan(&c, "scsi0").is_err());
        assert!(plan(&c, "sata9").is_err());
    }
}
