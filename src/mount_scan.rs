use std::os::unix::fs::MetadataExt;

use plugin_toolkit::mount_audit::{MountKind, MountSpec};

use crate::pve_config::PveStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawMount {
    pub key: String,
    pub source: String,
    pub target: String,
    pub size_bytes: Option<u64>,
    pub read_only: bool,
    pub backup: bool,
}

fn parse_size(v: &str) -> Option<u64> {
    let v = v.trim();
    let (num, mult) = match v.chars().last()? {
        'T' | 't' => (&v[..v.len() - 1], 1u64 << 40),
        'G' | 'g' => (&v[..v.len() - 1], 1u64 << 30),
        'M' | 'm' => (&v[..v.len() - 1], 1u64 << 20),
        'K' | 'k' => (&v[..v.len() - 1], 1u64 << 10),
        '0'..='9' => (v, 1),
        _ => return None,
    };
    num.trim().parse::<f64>().ok().and_then(|n| {
        if n.is_finite() && n >= 0.0 {
            Some((n * mult as f64) as u64)
        } else {
            None
        }
    })
}

pub fn parse_mountpoints(conf: &str) -> Vec<RawMount> {
    let cfg = crate::pve_config::lxc_from_conf("lxc.conf", conf);
    cfg.mp
        .iter()
        .filter_map(|(i, m)| {
            Some(RawMount {
                key: format!("mp{i}"),
                source: m.volume.render(),
                target: m.mp.as_ref()?.to_string(),
                size_bytes: m.size.as_ref().and_then(|s| parse_size(s.as_str())),
                read_only: m.ro == Some(true),
                backup: m.backup == Some(true),
            })
        })
        .collect()
}

pub fn kind_of(source: &str) -> MountKind {
    if source.starts_with('/') {
        MountKind::Bind
    } else {
        MountKind::Volume
    }
}

fn dev_of(path: &str) -> Option<u64> {
    std::fs::metadata(path).ok().map(|m| m.dev())
}

pub fn specs_for_guest(vmid: u64, conf: &str, root_dev: Option<u64>) -> Vec<MountSpec> {
    parse_mountpoints(conf)
        .into_iter()
        .map(|m| {
            let kind = kind_of(&m.source);
            let on_host_root_fs = kind == MountKind::Bind
                && match (root_dev, dev_of(&m.source)) {
                    (Some(r), Some(d)) => r == d,
                    _ => false,
                };
            MountSpec {
                id: format!("{vmid}:{}", m.key),
                source: m.source,
                target: m.target,
                kind,
                size_limit_bytes: m.size_bytes,
                read_only: m.read_only,
                on_host_root_fs,
                consumed: None,
            }
        })
        .collect()
}

pub fn root_device() -> Option<u64> {
    dev_of("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    const CT113: &str = "\
arch: amd64
hostname: jellyfin
memory: 8192
mp0: /mnt/backups/jellyfin,mp=/mnt/backups
mp1: /mnt/data,mp=/mnt/data
mp2: /srv/jellyfin-transcode,mp=/transcode
rootfs: local-lvm:vm-113-disk-0,size=64G,mountoptions=discard
";

    #[test]
    fn parses_the_real_ct113_mountpoints_and_skips_rootfs() {
        let got = parse_mountpoints(CT113);
        assert_eq!(got.len(), 3, "rootfs must not be included: {got:?}");
        assert_eq!(got[2].key, "mp2");
        assert_eq!(got[2].source, "/srv/jellyfin-transcode");
        assert_eq!(got[2].target, "/transcode");
        assert_eq!(got[2].size_bytes, None, "the missing cap IS the defect");
        assert!(!got[2].read_only);
    }

    #[test]
    fn a_bind_mount_on_the_root_device_is_marked_and_off_it_is_not() {
        let root = dev_of("/").expect("root must stat");
        let conf = "mp0: /,mp=/host-root\n";
        let on = specs_for_guest(113, conf, Some(root));
        assert!(on[0].on_host_root_fs, "source IS the root fs");

        let off = specs_for_guest(113, conf, Some(root.wrapping_add(1)));
        assert!(!off[0].on_host_root_fs);
    }

    #[test]
    fn an_unstattable_source_is_not_assumed_to_be_on_the_root_fs() {
        let conf = "mp0: /nonexistent/path/that/cannot/exist,mp=/x\n";
        let got = specs_for_guest(1, conf, dev_of("/"));
        assert!(!got[0].on_host_root_fs);
        assert_eq!(got[0].kind, MountKind::Bind);
    }

    #[test]
    fn a_managed_volume_is_not_a_bind_mount() {
        let conf = "mp0: local-lvm:vm-113-disk-1,mp=/data,size=32G\n";
        let got = specs_for_guest(113, conf, dev_of("/"));
        assert_eq!(got[0].kind, MountKind::Volume);
        assert_eq!(got[0].size_limit_bytes, Some(32 << 30));
        assert!(
            !got[0].on_host_root_fs,
            "a volume is never host-root scratch"
        );
    }

    #[test]
    fn read_only_and_size_options_are_parsed() {
        let conf = "mp0: /mnt/data,mp=/mnt/data,ro=1\nmp1: /srv/x,mp=/x,size=512M\n";
        let got = parse_mountpoints(conf);
        assert!(got[0].read_only);
        assert_eq!(got[0].size_bytes, None);
        assert!(!got[1].read_only);
        assert_eq!(got[1].size_bytes, Some(512 << 20));
    }

    #[test]
    fn backup_flag_is_parsed() {
        let conf = "mp0: local-lvm:vm-1-disk-1,mp=/d,backup=1,size=8G\nmp1: local-lvm:vm-1-disk-2,mp=/e,size=8G\n";
        let got = parse_mountpoints(conf);
        assert!(got[0].backup);
        assert!(!got[1].backup);
    }

    #[test]
    fn size_suffixes_parse_and_junk_does_not() {
        assert_eq!(parse_size("1T"), Some(1 << 40));
        assert_eq!(parse_size("32G"), Some(32 << 30));
        assert_eq!(parse_size("512M"), Some(512 << 20));
        assert_eq!(parse_size("8k"), Some(8 << 10));
        assert_eq!(parse_size("4096"), Some(4096));
        assert_eq!(parse_size("lots"), None);
        assert_eq!(parse_size(""), None);
        assert_eq!(parse_size("G"), None);
    }

    #[test]
    fn only_numbered_mp_keys_are_mountpoints() {
        let conf = "\
mp: /a,mp=/a
mpx: /b,mp=/b
mp_extra: /c,mp=/c
lxc.mount.entry: tmpfs dev/shm tmpfs size=6g 0 0
mp10: /d,mp=/d
";
        let got = parse_mountpoints(conf);
        assert_eq!(got.len(), 1, "got {got:?}");
        assert_eq!(got[0].key, "mp10");
    }

    #[test]
    fn an_entry_without_an_in_guest_mountpoint_is_skipped() {
        assert_eq!(parse_mountpoints("mp0: /srv/x\n"), vec![]);
        assert_eq!(parse_mountpoints("mp0: ,mp=/x\n"), vec![]);
    }

    #[test]
    fn a_conf_with_no_mountpoints_yields_nothing() {
        assert_eq!(parse_mountpoints("arch: amd64\nmemory: 512\n"), vec![]);
        assert_eq!(parse_mountpoints(""), vec![]);
    }

    #[test]
    fn the_ct113_transcode_mount_classifies_as_the_top_risk() {
        use plugin_toolkit::mount_audit::{Risk, audit};
        let root = dev_of("/").expect("root must stat");
        let conf = "mp2: /,mp=/transcode\n";
        let findings = audit(&specs_for_guest(113, conf, Some(root)));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].risk, Risk::UnboundedOnHostRootFs);
        assert_eq!(findings[0].id, "113:mp2");
    }

    #[test]
    fn capped_and_readonly_mounts_produce_no_findings() {
        use plugin_toolkit::mount_audit::audit;
        let conf = "mp0: /mnt/data,mp=/mnt/data,ro=1\nmp1: local-lvm:vm-1-disk-1,mp=/d,size=8G\n";
        assert_eq!(audit(&specs_for_guest(1, conf, dev_of("/"))), vec![]);
    }
}
