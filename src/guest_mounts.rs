//! `proxmox.guest.mounts` — every `mpN` and `lxc.mount.entry` of a CT, typed:
//! what it mounts, where, and whether this endpoint's bind rules allow it.

use plugin_toolkit::prelude::*;

use crate::pve_config::{
    AbsPath, BindRoots, LxcConfig, MountSource, PveStr, ResolvedBind, check_bind_source,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum MountKind {
    /// A PVE storage volume.
    Volume,
    /// A host directory or file bound in.
    HostPath,
    /// A host device node bound in.
    Device,
    /// A raw `lxc.mount.entry` line.
    RawEntry,
}

/// Whether a host path passes [`check_bind_source`] for this endpoint, or why
/// not. `None` when it was not checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Coverage {
    pub allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Owner and permission bits of a host path, as stat'ed on the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct MountView {
    /// `mpN`, `rootfs`, or `lxc.mount.entry[i]`.
    pub key: String,
    pub kind: MountKind,
    /// Full source: a volume id or host path. Shown to admins only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// `sensitive` or `ordinary` for a host path, shown in place of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    pub target: String,
    pub read_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<Coverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<Owner>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct GuestMountsView {
    pub endpoint: String,
    pub node: String,
    pub vmid: u64,
    pub privileged: bool,
    /// Why host paths were not checked or stat'ed, when they were not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_unchecked: Option<String>,
    pub mounts: Vec<MountView>,
}

/// Host-side facts about a source path, read only on the CT's node.
pub trait HostProbe {
    fn coverage(&self, src: &AbsPath) -> Coverage;
    fn owner(&self, src: &AbsPath) -> Option<Owner>;
}

/// This host, proven to be the CT's node, with the endpoint's bind roots.
struct NodeProbe {
    roots: Result<BindRoots, String>,
}

impl HostProbe for NodeProbe {
    fn coverage(&self, src: &AbsPath) -> Coverage {
        let verdict = self.roots.clone().and_then(|roots| {
            check_bind_source(&ResolvedBind::on_this_host(src)?, &roots).map(drop)
        });
        Coverage {
            allowed: verdict.is_ok(),
            reason: verdict.err(),
        }
    }

    fn owner(&self, src: &AbsPath) -> Option<Owner> {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(src.as_str()).ok()?;
        Some(Owner {
            uid: m.uid(),
            gid: m.gid(),
            mode: m.mode() & 0o7777,
        })
    }
}

fn mount_view(
    key: String,
    m: &crate::pve_config::MountPoint,
    host: Option<&dyn HostProbe>,
) -> MountView {
    let target = m.mp.as_ref().map(|t| t.to_string()).unwrap_or_default();
    let (kind, path) = match &m.volume {
        MountSource::Volume(_) => (MountKind::Volume, None),
        MountSource::Path(p) if p.as_str().starts_with("/dev/") => (MountKind::Device, Some(p)),
        MountSource::Path(p) => (MountKind::HostPath, Some(p)),
    };
    MountView {
        key,
        kind,
        source: Some(m.volume.render()),
        class: None,
        target,
        read_only: m.ro == Some(true),
        backup: m.backup,
        coverage: match (kind, path, host) {
            (MountKind::HostPath, Some(p), Some(h)) => Some(h.coverage(p)),
            _ => None,
        },
        owner: path.zip(host).and_then(|(p, h)| h.owner(p)),
    }
}

/// `src target fstype options …` of one `lxc.mount.entry`.
fn raw_entry_view(i: usize, line: &str, host: Option<&dyn HostProbe>) -> MountView {
    let f: Vec<&str> = line.split_whitespace().collect();
    let source = f.first().copied().unwrap_or_default();
    let read_only = f.get(3).is_some_and(|o| o.split(',').any(|o| o == "ro"));
    let path = AbsPath::parse_str(source).ok();
    MountView {
        key: format!("lxc.mount.entry[{i}]"),
        kind: MountKind::RawEntry,
        source: Some(source.to_string()),
        class: None,
        target: f.get(1).copied().unwrap_or_default().to_string(),
        read_only,
        backup: None,
        coverage: None,
        owner: path.as_ref().zip(host).and_then(|(p, h)| h.owner(p)),
    }
}

/// Every mount of `cfg`, with host facts from `host` when given.
pub fn view(cfg: &LxcConfig, host: Option<&dyn HostProbe>) -> (bool, Vec<MountView>) {
    let mut out = Vec::new();
    if let Some(r) = &cfg.rootfs {
        out.push(mount_view("rootfs".into(), r, host));
    }
    for (i, m) in &cfg.mp {
        out.push(mount_view(format!("mp{i}"), m, host));
    }
    if let Some(raw) = &cfg.lxc {
        let entries = raw
            .0
            .iter()
            .filter(|(k, _)| k.as_str() == "lxc.mount.entry");
        for (i, (_, v)) in entries.enumerate() {
            out.push(raw_entry_view(i, v.as_str(), host));
        }
    }
    (cfg.unprivileged != Some(true), out)
}

/// `views` as a non-admin sees them: host paths reduced to their class.
pub fn redacted(views: Vec<MountView>) -> Vec<MountView> {
    views
        .into_iter()
        .map(|mut v| {
            if v.kind != MountKind::Volume {
                v.class = v
                    .source
                    .take()
                    .map(|p| crate::guest_config::host_path_class(&p).to_string());
                v.owner = None;
                v.coverage = None;
            }
            v
        })
        .collect()
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct GuestMountsArgs {
    #[arg(long)]
    pub endpoint: String,
    /// LXC container id.
    #[arg(long)]
    pub vmid: u64,
}

#[orca_tool(
    id = "01a26423-00fa-7f01-a62f-63893615c74b",
    description = "Every `mpN` and `lxc.mount.entry` of an LXC: full source, target, read-only, volume vs host path vs device, whether the CT is privileged, and for host paths whether the endpoint's bind roots and the privileged-overlap rule allow them and who owns them. Host paths are checked and stat'ed only when this host is proven to be the CT's node.",
    domain = "proxmox",
    verb = "guest.mounts",
    execute_gated = false,
    role = "admin",
    reaches = [
        "proxmox.get_resources_cluster_resources",
        "proxmox.get_vm_config_nodes_node_lxc_vmid_config"
    ]
)]
pub(crate) async fn proxmox_guest_mounts(
    args: GuestMountsArgs,
    ctx: &ToolCtx,
) -> Result<GuestMountsView> {
    plugin_toolkit::authz::require_admin("proxmox.guest.mounts", ctx)?;
    let ct = crate::lxc_guest::find_ct(&args.endpoint, args.vmid)?;
    let typed = crate::pve_config::GuestConfig::fetch(
        crate::GuestKind::Lxc,
        &args.endpoint,
        &ct.node,
        args.vmid,
    )?;
    typed.require_fully_typed(&format!("CT {}", args.vmid))?;
    let crate::pve_config::GuestConfig::Lxc(cfg) = typed else {
        bail!("guest {} is not an LXC", args.vmid);
    };
    let probe = crate::bind_host::prove_node(&ct.node).map(|()| NodeProbe {
        roots: crate::tools::endpoint_db::require(&args.endpoint)
            .map_err(|e| format!("{e:#}"))
            .and_then(|row| crate::guest_mount::endpoint_bind_roots(&row)),
    });
    let (privileged, mounts) = view(&cfg, probe.as_ref().ok().map(|p| p as &dyn HostProbe));
    Ok(GuestMountsView {
        endpoint: args.endpoint,
        node: ct.node,
        vmid: args.vmid,
        privileged,
        host_unchecked: probe.err(),
        mounts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeHost;

    impl HostProbe for FakeHost {
        fn coverage(&self, src: &AbsPath) -> Coverage {
            let allowed = src.as_str().starts_with("/srv/");
            Coverage {
                allowed,
                reason: (!allowed).then(|| "outside the endpoint's bind roots".to_string()),
            }
        }
        fn owner(&self, _: &AbsPath) -> Option<Owner> {
            Some(Owner {
                uid: 100_000,
                gid: 100_000,
                mode: 0o755,
            })
        }
    }

    const CONF: &str = "arch: amd64\nrootfs: local-lvm:vm-115-disk-0,size=8G\n\
        mp0: /mnt/data,mp=/data\nmp1: /srv/plex,mp=/config,backup=0\n\
        mp2: local-lvm:vm-115-disk-1,mp=/cache,backup=1,ro=1\n\
        lxc.mount.entry: /dev/dri dev/dri none bind,optional,create=dir 0 0\n\
        lxc.mount.entry: /mnt/media mnt/media none bind,ro 0 0\n";

    #[test]
    fn every_mount_is_typed_with_its_full_source() {
        let cfg = crate::pve_config::lxc_from_conf("t", CONF);
        let (privileged, v) = view(&cfg, Some(&FakeHost));
        assert!(privileged);
        let by_key = |k: &str| v.iter().find(|m| m.key == k).unwrap();
        assert_eq!(by_key("rootfs").kind, MountKind::Volume);
        let data = by_key("mp0");
        assert_eq!(
            (data.kind, data.source.as_deref(), data.target.as_str()),
            (MountKind::HostPath, Some("/mnt/data"), "/data")
        );
        assert!(!data.coverage.as_ref().unwrap().allowed);
        assert!(by_key("mp1").coverage.as_ref().unwrap().allowed);
        assert_eq!(by_key("mp1").backup, Some(false));
        let cache = by_key("mp2");
        assert!(cache.read_only && cache.coverage.is_none());
        let dri = by_key("lxc.mount.entry[0]");
        assert_eq!(
            (dri.kind, dri.target.as_str()),
            (MountKind::RawEntry, "dev/dri")
        );
        assert!(by_key("lxc.mount.entry[1]").read_only);
        assert_eq!(data.owner.unwrap().uid, 100_000);
    }

    #[test]
    fn non_admins_see_only_the_class_of_host_paths() {
        let cfg = crate::pve_config::lxc_from_conf("t", CONF);
        let (_, v) = view(&cfg, Some(&FakeHost));
        let v = redacted(v);
        let text = serde_json::to_string(&v).unwrap();
        for path in ["/mnt/data", "/srv/plex", "/dev/dri", "/mnt/media"] {
            assert!(!text.contains(path), "{path} in {text}");
        }
        let rootfs = v.iter().find(|m| m.key == "rootfs").unwrap();
        assert_eq!(rootfs.source.as_deref(), Some("local-lvm:vm-115-disk-0"));
        let dri = v.iter().find(|m| m.key == "lxc.mount.entry[0]").unwrap();
        assert_eq!(dri.class.as_deref(), Some("sensitive"));
        assert!(
            v.iter()
                .all(|m| m.owner.is_none() || m.kind == MountKind::Volume)
        );
    }

    #[test]
    fn off_node_host_paths_are_listed_but_not_checked() {
        let cfg = crate::pve_config::lxc_from_conf("t", "unprivileged: 1\nmp0: /srv/a,mp=/a\n");
        let (privileged, v) = view(&cfg, None);
        assert!(!privileged);
        assert_eq!(v[0].source.as_deref(), Some("/srv/a"));
        assert!(v[0].coverage.is_none() && v[0].owner.is_none());
    }
}
