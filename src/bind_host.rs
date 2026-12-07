//! Facts about this PVE node read from its local files, never the network:
//! which node this host is, the host uid/gid ranges containers map to, and the
//! host paths privileged containers bind.

use std::path::Path;

const MEMBERS: &str = "/etc/pve/.members";
const COROSYNC_CONF: &str = "/etc/pve/corosync.conf";
const SUBUID: &str = "/etc/subuid";
const SUBGID: &str = "/etc/subgid";
const LXC_DIR: &str = "/etc/pve/lxc";
/// PVE's mapping for an unprivileged CT without a custom `lxc.idmap`.
const PVE_DEFAULT_RANGE: IdRange = IdRange {
    start: 100_000,
    count: 65_536,
};

/// Proof that this host is PVE node `node`: pmxcfs names it in `.members`,
/// and on a cluster corosync's node list carries it too.
pub fn prove_node(node: &str) -> Result<(), String> {
    let members = std::fs::read_to_string(MEMBERS)
        .map_err(|e| format!("cannot prove this host is node '{node}': read {MEMBERS}: {e}"))?;
    let corosync = std::fs::read_to_string(COROSYNC_CONF).ok();
    members_prove(&members, corosync.as_deref(), node)
}

fn members_prove(members: &str, corosync: Option<&str>, node: &str) -> Result<(), String> {
    let v: serde_json::Value =
        serde_json::from_str(members).map_err(|e| format!("{MEMBERS}: {e}"))?;
    let local = v.get("nodename").and_then(|n| n.as_str());
    if local != Some(node) {
        return Err(format!(
            "this host is node '{}', not '{node}'",
            local.unwrap_or("?")
        ));
    }
    let listed = v
        .get("nodelist")
        .and_then(|l| l.as_object())
        .is_none_or(|l| l.contains_key(node));
    if !listed {
        return Err(format!("{MEMBERS} does not list node '{node}'"));
    }
    if let Some(conf) = corosync
        && !corosync_nodes(conf).iter().any(|n| n == node)
    {
        return Err(format!("{COROSYNC_CONF} does not list node '{node}'"));
    }
    Ok(())
}

/// `name:` values inside corosync's `nodelist { node { … } }` blocks.
fn corosync_nodes(conf: &str) -> Vec<String> {
    let mut depth = 0usize;
    let mut in_nodelist = None;
    let mut out = Vec::new();
    for line in conf.lines() {
        let line = line.trim();
        if line.starts_with("nodelist") && line.ends_with('{') {
            in_nodelist = Some(depth);
        }
        if let Some(d) = in_nodelist
            && depth == d + 2
            && let Some(name) = line.strip_prefix("name:")
        {
            out.push(name.trim().to_string());
        }
        depth += line.matches('{').count();
        depth = depth.saturating_sub(line.matches('}').count());
        if in_nodelist.is_some_and(|d| depth <= d) && line.contains('}') {
            in_nodelist = None;
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IdRange {
    start: u32,
    count: u32,
}

impl IdRange {
    fn contains(&self, id: u32) -> bool {
        id >= self.start && id - self.start < self.count
    }
}

/// Host ids a container can act as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestIds {
    uids: Vec<IdRange>,
    gids: Vec<IdRange>,
}

impl GuestIds {
    /// From `/etc/subuid`, `/etc/subgid` and every CT's `lxc.idmap`; missing
    /// files leave PVE's default range.
    pub fn load() -> Self {
        let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
        let confs: Vec<String> = ct_confs().into_iter().map(|(_, c)| c).collect();
        let confs: Vec<&str> = confs.iter().map(String::as_str).collect();
        Self::parse(&read(SUBUID), &read(SUBGID), &confs)
    }

    fn parse(subuid: &str, subgid: &str, confs: &[&str]) -> Self {
        let mut uids = vec![PVE_DEFAULT_RANGE];
        let mut gids = vec![PVE_DEFAULT_RANGE];
        uids.extend(sub_ranges(subuid));
        gids.extend(sub_ranges(subgid));
        for conf in confs {
            for (kind, range) in idmaps(conf) {
                match kind {
                    'u' => uids.push(range),
                    'g' => gids.push(range),
                    _ => {}
                }
            }
        }
        Self { uids, gids }
    }

    pub fn has_uid(&self, uid: u32) -> bool {
        self.uids.iter().any(|r| r.contains(uid))
    }

    pub fn has_gid(&self, gid: u32) -> bool {
        self.gids.iter().any(|r| r.contains(gid))
    }

    #[cfg(test)]
    pub fn pve_default() -> Self {
        Self::parse("", "", &[])
    }
}

/// `name:start:count` lines.
fn sub_ranges(text: &str) -> Vec<IdRange> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.trim().split(':').skip(1);
            Some(IdRange {
                start: f.next()?.parse().ok()?,
                count: f.next()?.parse().ok()?,
            })
        })
        .collect()
}

/// Host-side ranges of `lxc.idmap: <u|g> <ct start> <host start> <count>`.
fn idmaps(conf: &str) -> Vec<(char, IdRange)> {
    conf.lines()
        .take_while(|l| !l.trim_start().starts_with('['))
        .filter_map(|l| {
            let rest = l.trim().strip_prefix("lxc.idmap")?;
            let rest = rest.trim_start().strip_prefix([':', '='])?;
            let f: Vec<&str> = rest.split_whitespace().collect();
            let [kind, _, host, count] = f.as_slice() else {
                return None;
            };
            Some((
                kind.chars().next()?,
                IdRange {
                    start: host.parse().ok()?,
                    count: count.parse().ok()?,
                },
            ))
        })
        .collect()
}

/// Host-path bind sources of every privileged CT on this node.
pub fn privileged_binds() -> Vec<(u64, String)> {
    privileged_binds_in(&ct_confs())
}

fn privileged_binds_in(confs: &[(u64, String)]) -> Vec<(u64, String)> {
    confs
        .iter()
        .filter(|(vmid, conf)| {
            crate::pve_config::lxc_from_conf(&format!("lxc/{vmid}"), conf).unprivileged
                != Some(true)
        })
        .flat_map(|(vmid, conf)| {
            crate::mount_scan::parse_mountpoints(conf)
                .into_iter()
                .filter(|m| m.source.starts_with('/'))
                .map(|m| (*vmid, m.source))
        })
        .collect()
}

fn ct_confs() -> Vec<(u64, String)> {
    let Ok(dir) = std::fs::read_dir(LXC_DIR) else {
        return Vec::new();
    };
    dir.filter_map(|e| {
        let path = e.ok()?.path();
        let vmid = Path::new(path.file_name()?)
            .file_stem()?
            .to_str()?
            .parse()
            .ok()?;
        (path.extension()? == "conf").then_some(())?;
        Some((vmid, std::fs::read_to_string(&path).ok()?))
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MEMBERS_JSON: &str = r#"{"nodename":"pve1","version":5,
        "cluster":{"name":"home","version":3,"nodes":2,"quorate":1},
        "nodelist":{"pve1":{"id":1,"online":1},"pve2":{"id":2,"online":1}}}"#;

    const COROSYNC: &str = "totem {\n  cluster_name: home\n}\nnodelist {\n  node {\n    name: pve1\n    nodeid: 1\n  }\n  node {\n    name: pve2\n    nodeid: 2\n  }\n}\nquorum {\n  provider: corosync_votequorum\n}\n";

    #[test]
    fn node_proof_reads_members_and_corosync() {
        assert!(members_prove(MEMBERS_JSON, Some(COROSYNC), "pve1").is_ok());
        assert!(members_prove(MEMBERS_JSON, Some(COROSYNC), "pve2").is_err());
        let not_in_corosync = COROSYNC.replace("name: pve1", "name: other");
        assert!(members_prove(MEMBERS_JSON, Some(&not_in_corosync), "pve1").is_err());
        let standalone = r#"{"nodename":"pve1","version":1}"#;
        assert!(members_prove(standalone, None, "pve1").is_ok());
        assert!(members_prove(standalone, None, "pve2").is_err());
        assert!(members_prove("not json", None, "pve1").is_err());
        assert_eq!(corosync_nodes(COROSYNC), ["pve1", "pve2"]);
    }

    #[test]
    fn guest_ids_come_from_subid_files_and_ct_idmaps() {
        let conf = "arch: amd64\nunprivileged: 1\nlxc.idmap: u 0 200000 1000\nlxc.idmap = g 0 300000 1000\n";
        let ids = GuestIds::parse("root:400000:65536\n", "root:500000:10\n", &[conf]);
        for uid in [100_000, 165_535, 200_999, 400_000] {
            assert!(ids.has_uid(uid), "{uid}");
        }
        assert!(!ids.has_uid(0));
        assert!(!ids.has_uid(201_000));
        assert!(ids.has_gid(300_500) && ids.has_gid(500_009));
        assert!(!ids.has_gid(500_010));
    }

    #[test]
    fn privileged_cts_report_their_bind_sources() {
        let confs = vec![
            (101, "arch: amd64\nmp0: /srv/data,mp=/data\n".to_string()),
            (102, "unprivileged: 1\nmp0: /srv/other,mp=/o\n".to_string()),
            (
                103,
                "unprivileged: 0\nmp0: local-lvm:vm-103-disk-1,mp=/v\n".to_string(),
            ),
        ];
        assert_eq!(
            privileged_binds_in(&confs),
            vec![(101, "/srv/data".to_string())]
        );
    }
}
