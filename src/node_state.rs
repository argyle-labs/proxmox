//! Building blocks for the `pve-node-state` backup kind: what a node's state
//! capture contains, its `SHA256SUMS` manifest, and the keep-N retention plan.
//!
//! The kind is not registered yet. `config.db` must be captured with SQLite's
//! online backup (a plain copy of a live pmxcfs database can be torn), and the
//! plugin's thin toolkit profile does not link SQLite.

use std::path::{Path, PathBuf};

use plugin_toolkit::prelude::*;

/// Snapshots kept per node.
pub const KEEP: usize = 14;

/// The pmxcfs database; needs an online SQLite backup, never a file copy.
pub const CONFIG_DB: &str = "/var/lib/pve-cluster/config.db";

/// Host config outside pmxcfs that a rebuilt node needs back.
pub const HOST_CONFIG_PATHS: &[&str] = &[
    "/etc/hostname",
    "/etc/hosts",
    "/etc/network/interfaces",
    "/etc/network/interfaces.d",
    "/etc/resolv.conf",
    "/etc/apt/sources.list",
    "/etc/apt/sources.list.d",
    "/etc/modprobe.d",
    "/etc/modules",
    "/etc/default/grub",
    "/etc/kernel/cmdline",
    "/etc/fstab",
    "/etc/lvm/lvm.conf",
    "/etc/vzdump.conf",
    "/etc/systemd/system",
    "/root/.ssh/authorized_keys",
];

/// `SHA256SUMS` body in `sha256sum -c` format, sorted by path.
pub fn render_sha256sums(entries: &[(String, String)]) -> String {
    let mut sorted: Vec<_> = entries.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    sorted
        .into_iter()
        .map(|(path, hex)| format!("{hex}  {path}\n"))
        .collect()
}

fn files_under(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for e in std::fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let p = e?.path();
        if p.is_dir() {
            files_under(&p, out)?;
        } else if p.file_name().is_some_and(|n| n != "SHA256SUMS") {
            out.push(p);
        }
    }
    Ok(())
}

/// Hash every file under `dir` and write `dir/SHA256SUMS` with paths relative
/// to `dir`. Returns the number of files listed.
pub fn write_sha256sums(dir: &Path) -> Result<usize> {
    let mut files = Vec::new();
    files_under(dir, &mut files)?;
    let entries = files
        .iter()
        .map(|p| {
            let rel = p.strip_prefix(dir)?.to_string_lossy().into_owned();
            Ok((rel, plugin_toolkit::hash::sha256_file(p)?))
        })
        .collect::<Result<Vec<_>>>()?;
    std::fs::write(dir.join("SHA256SUMS"), render_sha256sums(&entries))?;
    Ok(entries.len())
}

/// Snapshots to delete so `keep` remain. Names must sort chronologically
/// (UTC timestamps); the newest are kept.
pub fn prune_plan(mut snapshots: Vec<String>, keep: usize) -> Vec<String> {
    snapshots.sort();
    let excess = snapshots.len().saturating_sub(keep);
    snapshots.truncate(excess);
    snapshots
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_are_sorted_in_sha256sum_format() {
        let body = render_sha256sums(&[("b".into(), "22".into()), ("a/x".into(), "11".into())]);
        assert_eq!(body, "11  a/x\n22  b\n");
    }

    #[test]
    fn writes_sums_for_nested_files_and_skips_itself() {
        let dir = std::env::temp_dir().join(format!("node-state-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        std::fs::write(dir.join("etc/hosts"), b"abc").unwrap();
        assert_eq!(write_sha256sums(&dir).unwrap(), 1);
        assert_eq!(
            write_sha256sums(&dir).unwrap(),
            1,
            "re-run ignores SHA256SUMS"
        );
        let sums = std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
        assert_eq!(
            sums,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  etc/hosts\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prune_keeps_the_newest() {
        let snaps: Vec<String> = (1..=16).map(|d| format!("2026-10-{d:02}T0300Z")).collect();
        assert_eq!(
            prune_plan(snaps, KEEP),
            vec![
                "2026-10-01T0300Z".to_string(),
                "2026-10-02T0300Z".to_string()
            ]
        );
        assert!(prune_plan(vec!["a".into()], KEEP).is_empty());
    }

    #[test]
    fn config_db_is_not_in_the_file_copy_set() {
        assert!(!HOST_CONFIG_PATHS.contains(&CONFIG_DB));
    }
}
