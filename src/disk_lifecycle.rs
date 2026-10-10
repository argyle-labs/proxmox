//! Disk lifecycle, detect side: volumes that outlived their purpose.
//!
//! * **orphaned**: an image volume whose owning vmid no longer exists. PVE
//!   leaves these behind when a guest is removed without purging, or a
//!   restore or migration fails midway.
//! * **detached**: a volume still listed as `unusedN` on its guest after a
//!   disk was replaced or removed.
//!
//! Both hold pool space that no guest uses. Removal is a later slice and will
//! be dry-run by default.

use std::collections::{BTreeMap, HashSet};

use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum Leftover {
    Orphaned {
        volid: String,
        vmid: u64,
        size_bytes: Option<u64>,
    },
    Detached {
        volid: String,
        vmid: u64,
        key: String,
    },
}

/// Image and rootdir volumes in a storage content listing whose vmid is not in
/// `live`. Backups, ISOs, and templates are left alone.
pub fn orphaned(content: &Value, live: &HashSet<u64>) -> Vec<Leftover> {
    content
        .as_array()
        .into_iter()
        .flatten()
        .filter(|i| {
            matches!(
                i.get("content").and_then(Value::as_str),
                Some("images" | "rootdir")
            )
        })
        .filter_map(|i| {
            let volid = i.get("volid")?.as_str()?.to_string();
            let vmid = i.get("vmid")?.as_u64()?;
            (!live.contains(&vmid)).then(|| Leftover::Orphaned {
                volid,
                vmid,
                size_bytes: i.get("size").and_then(Value::as_u64),
            })
        })
        .collect()
}

/// `unusedN` entries of one guest config.
pub fn detached(vmid: u64, config: &BTreeMap<String, String>) -> Vec<Leftover> {
    config
        .iter()
        .filter(|(k, _)| {
            k.strip_prefix("unused")
                .is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()))
        })
        .map(|(k, v)| Leftover::Detached {
            volid: v.split(',').next().unwrap_or(v).to_string(),
            vmid,
            key: k.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_toolkit::serde_json::json;

    #[test]
    fn only_images_of_missing_guests_are_orphaned() {
        let content = json!([
            {"volid": "local-lvm:vm-100-disk-0", "vmid": 100, "content": "images", "size": 10},
            {"volid": "local-lvm:vm-999-disk-0", "vmid": 999, "content": "images", "size": 20},
            {"volid": "local-lvm:vm-998-disk-0", "vmid": 998, "content": "rootdir"},
            {"volid": "pbs:backup/vm/997/x", "vmid": 997, "content": "backup"},
            {"volid": "local:iso/x.iso", "content": "iso"},
        ]);
        let o = orphaned(&content, &HashSet::from([100]));
        assert_eq!(
            o,
            vec![
                Leftover::Orphaned {
                    volid: "local-lvm:vm-999-disk-0".into(),
                    vmid: 999,
                    size_bytes: Some(20)
                },
                Leftover::Orphaned {
                    volid: "local-lvm:vm-998-disk-0".into(),
                    vmid: 998,
                    size_bytes: None
                },
            ]
        );
    }

    #[test]
    fn unused_keys_are_detached() {
        let c: BTreeMap<String, String> = [
            ("unused0", "local-lvm:vm-100-disk-2"),
            ("unused1", "local-lvm:vm-100-disk-3,size=4G"),
            ("scsi0", "local-lvm:vm-100-disk-0"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let d = detached(100, &c);
        assert_eq!(d.len(), 2);
        assert_eq!(
            d[1],
            Leftover::Detached {
                volid: "local-lvm:vm-100-disk-3".into(),
                vmid: 100,
                key: "unused1".into()
            }
        );
    }
}
