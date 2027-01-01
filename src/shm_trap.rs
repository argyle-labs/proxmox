#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TmpfsMount {
    pub target: String,
    pub size_mb: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LxcMemProfile {
    pub memory_mb: Option<u64>,
    pub tmpfs: Vec<TmpfsMount>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShmTrap {
    pub target: String,
    pub tmpfs_mb: u64,
    pub memory_mb: u64,
}

fn parse_size_mb(raw: &str) -> Option<u64> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let (num, mult): (&str, u64) = match raw.chars().last().unwrap().to_ascii_lowercase() {
        'g' => (&raw[..raw.len() - 1], 1024),
        'm' => (&raw[..raw.len() - 1], 1),
        'k' => return raw[..raw.len() - 1].parse::<u64>().ok().map(|k| k / 1024),
        c if c.is_ascii_digit() => (raw, 0), // bare bytes
        _ => return None,
    };
    if mult == 0 {
        return num.parse::<u64>().ok().map(|b| b / (1024 * 1024));
    }
    num.parse::<u64>().ok().map(|n| n * mult)
}

fn tmpfs_size_from_opts(opts: &str) -> Option<u64> {
    opts.split(',')
        .find_map(|kv| kv.trim().strip_prefix("size="))
        .and_then(parse_size_mb)
}

pub fn parse_lxc_conf(conf: &str) -> LxcMemProfile {
    let mut profile = LxcMemProfile::default();
    for line in conf.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("memory:") {
            profile.memory_mb = v.trim().parse::<u64>().ok();
            continue;
        }
        let Some(entry) = line.strip_prefix("lxc.mount.entry:") else {
            continue;
        };
        let f: Vec<&str> = entry.split_whitespace().collect();
        if f.len() >= 4
            && f[0] == "tmpfs"
            && f[2] == "tmpfs"
            && let Some(size_mb) = tmpfs_size_from_opts(f[3])
        {
            profile.tmpfs.push(TmpfsMount {
                target: f[1].to_string(),
                size_mb,
            });
        }
    }
    profile
}

pub fn classify_traps(profile: &LxcMemProfile) -> Vec<ShmTrap> {
    let Some(mem) = profile.memory_mb else {
        return Vec::new();
    };
    profile
        .tmpfs
        .iter()
        .filter(|t| t.size_mb >= mem)
        .map(|t| ShmTrap {
            target: t.target.clone(),
            tmpfs_mb: t.size_mb,
            memory_mb: mem,
        })
        .collect()
}

pub fn suggested_memory_mb(tmpfs_mb: u64) -> u64 {
    tmpfs_mb.saturating_mul(2).max(tmpfs_mb.saturating_add(256))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_parsing_handles_units_and_bytes() {
        assert_eq!(parse_size_mb("6g"), Some(6144));
        assert_eq!(parse_size_mb("512m"), Some(512));
        assert_eq!(parse_size_mb("1048576k"), Some(1024));
        assert_eq!(parse_size_mb("2G"), Some(2048));
        assert_eq!(parse_size_mb("1073741824"), Some(1024)); // bare bytes
        assert_eq!(parse_size_mb("bogus"), None);
        assert_eq!(parse_size_mb(""), None);
    }

    #[test]
    fn size_field_extracted_from_option_list() {
        assert_eq!(
            tmpfs_size_from_opts("nodev,nosuid,size=6g,mode=1777,create=dir"),
            Some(6144)
        );
        assert_eq!(tmpfs_size_from_opts("nodev,nosuid,mode=1777"), None);
    }

    const MIMIR_CONF: &str = "\
arch: amd64
cores: 6
memory: 4096
swap: 512
rootfs: local-lvm:vm-110-disk-0,size=32G
lxc.mount.entry: tmpfs dev/shm tmpfs nodev,nosuid,size=6g,mode=1777,create=dir 0 0
";

    #[test]
    fn parses_mimir_and_flags_the_trap() {
        let p = parse_lxc_conf(MIMIR_CONF);
        assert_eq!(p.memory_mb, Some(4096));
        assert_eq!(
            p.tmpfs,
            vec![TmpfsMount {
                target: "dev/shm".into(),
                size_mb: 6144
            }]
        );
        let traps = classify_traps(&p);
        assert_eq!(traps.len(), 1);
        assert_eq!(traps[0].target, "dev/shm");
        assert_eq!((traps[0].tmpfs_mb, traps[0].memory_mb), (6144, 4096));
    }

    #[test]
    fn njord_ratio_is_worse_but_same_trap() {
        let conf = "memory: 2048\n\
            lxc.mount.entry: tmpfs dev/shm tmpfs nodev,nosuid,size=4g,mode=1777,create=dir 0 0\n";
        let traps = classify_traps(&parse_lxc_conf(conf));
        assert_eq!(traps.len(), 1);
        assert_eq!(traps[0].tmpfs_mb, 4096);
    }

    #[test]
    fn healthy_config_has_no_trap() {
        let conf = "memory: 8192\n\
            lxc.mount.entry: tmpfs dev/shm tmpfs nodev,nosuid,size=4g,mode=1777,create=dir 0 0\n";
        assert!(classify_traps(&parse_lxc_conf(conf)).is_empty());
    }

    #[test]
    fn tmpfs_equal_to_cap_is_a_trap() {
        let conf = "memory: 4096\n\
            lxc.mount.entry: tmpfs dev/shm tmpfs size=4g,mode=1777 0 0\n";
        assert_eq!(classify_traps(&parse_lxc_conf(conf)).len(), 1);
    }

    #[test]
    fn no_memory_cap_means_no_trap() {
        let conf = "lxc.mount.entry: tmpfs dev/shm tmpfs size=64g 0 0\n";
        assert!(classify_traps(&parse_lxc_conf(conf)).is_empty());
    }

    #[test]
    fn suggested_memory_doubles_the_tmpfs_with_a_floor() {
        assert_eq!(suggested_memory_mb(6144), 12288);
        assert_eq!(suggested_memory_mb(2048), 4096);
        assert_eq!(suggested_memory_mb(64), 320);
    }
}
