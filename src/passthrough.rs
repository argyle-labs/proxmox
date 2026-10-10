//! Passthrough legs of a guest: host devices handed to a VM (`hostpciN`,
//! `usbN`) or a container (`devN`). Parsed from guest config so the legs a
//! guest depends on are known before it is moved or the host is changed.

use std::collections::BTreeMap;

use plugin_toolkit::prelude::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Leg {
    /// PCI device(s) by host address (`0000:01:00`) or resource mapping name.
    Pci {
        key: String,
        host: Vec<String>,
        mapping: Option<String>,
        pcie: bool,
        primary_gpu: bool,
    },
    /// USB device by `vendor:product`, host port, or resource mapping name.
    Usb {
        key: String,
        host: Option<String>,
        mapping: Option<String>,
    },
    /// Container device node (`/dev/dri/renderD128`).
    Dev { key: String, path: String },
}

impl Leg {
    /// Whether the leg names hardware on one specific host. Mapped legs follow
    /// the cluster resource mapping instead.
    pub fn host_bound(&self) -> bool {
        match self {
            Leg::Pci { mapping, .. } | Leg::Usb { mapping, .. } => mapping.is_none(),
            Leg::Dev { .. } => true,
        }
    }
}

fn opts(value: &str) -> (Option<&str>, BTreeMap<&str, &str>) {
    let mut first = None;
    let mut map = BTreeMap::new();
    for (i, p) in value.split(',').enumerate() {
        match p.split_once('=') {
            Some((k, v)) => {
                map.insert(k, v);
            }
            None if i == 0 => first = Some(p),
            None => {}
        }
    }
    (first, map)
}

fn indexed(key: &str, prefix: &str) -> bool {
    key.strip_prefix(prefix)
        .is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()))
}

/// Every passthrough leg in a guest config, in key order.
pub fn legs(config: &BTreeMap<String, String>) -> Vec<Leg> {
    let mut out = Vec::new();
    for (k, v) in config {
        let (first, o) = opts(v);
        let on = |name: &str| o.get(name).is_some_and(|x| *x == "1");
        if indexed(k, "hostpci") {
            let host = o.get("host").copied().or(first);
            out.push(Leg::Pci {
                key: k.clone(),
                host: host
                    .map(|h| h.split(';').map(String::from).collect())
                    .unwrap_or_default(),
                mapping: o.get("mapping").map(|s| s.to_string()),
                pcie: on("pcie"),
                primary_gpu: on("x-vga"),
            });
        } else if indexed(k, "usb") {
            out.push(Leg::Usb {
                key: k.clone(),
                host: o.get("host").copied().or(first).map(String::from),
                mapping: o.get("mapping").map(|s| s.to_string()),
            });
        } else if indexed(k, "dev")
            && let Some(path) = o.get("path").copied().or(first)
        {
            out.push(Leg::Dev {
                key: k.clone(),
                path: path.to_string(),
            });
        }
    }
    out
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
    fn parses_pci_usb_and_dev_legs() {
        let l = legs(&cfg(&[
            ("hostpci0", "0000:01:00,pcie=1,x-vga=1"),
            ("hostpci1", "mapping=gpu-a"),
            ("usb0", "host=1a86:7523"),
            ("dev0", "/dev/dri/renderD128,gid=104"),
            ("hostpcix", "ignored"),
            ("net0", "virtio,bridge=vmbr0"),
        ]));
        assert_eq!(l.len(), 4);
        assert_eq!(
            l[0],
            Leg::Dev {
                key: "dev0".into(),
                path: "/dev/dri/renderD128".into()
            }
        );
        assert!(
            matches!(&l[1], Leg::Pci { host, pcie: true, primary_gpu: true, .. } if host == &["0000:01:00"])
        );
        assert!(l[1].host_bound());
        assert!(!l[2].host_bound(), "mapped PCI follows the mapping");
        assert_eq!(
            l[3],
            Leg::Usb {
                key: "usb0".into(),
                host: Some("1a86:7523".into()),
                mapping: None
            }
        );
    }

    #[test]
    fn multi_function_host_list_is_split() {
        let l = legs(&cfg(&[("hostpci0", "host=0000:01:00.0;0000:01:00.1")]));
        assert!(matches!(&l[0], Leg::Pci { host, .. } if host.len() == 2));
    }
}
