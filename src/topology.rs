use crate::endpoints::for_each_enabled_endpoint;
use crate::responses::{ResourceType, cluster_resources};
use crate::{GuestKind, fetch_guest_config};
use plugin_toolkit::contract::TopologyClaim;
use plugin_toolkit::contract::topology::{Route, TopologyCollector};
use plugin_toolkit::reqwest;
use std::net::IpAddr;

pub struct ProxmoxTopology;

#[plugin_toolkit::async_trait::async_trait]
impl TopologyCollector for ProxmoxTopology {
    fn name(&self) -> &str {
        "proxmox"
    }

    async fn collect_claims(&self) -> anyhow::Result<Vec<TopologyClaim>> {
        collect_claims().await
    }
}

pub async fn collect_claims() -> anyhow::Result<Vec<TopologyClaim>> {
    Ok(for_each_enabled_endpoint("topology", |cfg, ep| async move {
        let http = cfg.build_reqwest_client()?;
        collect_for_endpoint(&http, &cfg.base_url, &ep.name).await
    })
    .await)
}

async fn collect_for_endpoint(
    http: &reqwest::Client,
    base_url: &str,
    provider_instance: &str,
) -> anyhow::Result<Vec<TopologyClaim>> {
    let items = cluster_resources(provider_instance, Some("vm"))
        .map_err(|e| anyhow::anyhow!("proxmox {e:#}"))?;

    let guests: Vec<GuestRef> = items
        .into_iter()
        .filter_map(|e| {
            let kind = match e.type_ {
                ResourceType::Qemu => GuestKind::Qemu,
                ResourceType::Lxc => GuestKind::Lxc,
                _ => return None,
            };
            let node = e.node?;
            let vmid = e.vmid?;
            if node.is_empty() || vmid <= 0 {
                return None;
            }
            Some(GuestRef {
                node,
                vmid: vmid as u64,
                kind,
                name: e.name,
                status: e.status,
            })
        })
        .collect();

    let futs = guests.into_iter().map(|g| async move {
        let cfg = match fetch_guest_config(http, base_url, &g.node, g.kind, g.vmid).await {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(
                    node = %g.node,
                    vmid = g.vmid,
                    error = %e,
                    "proxmox topology: guest_config failed (guest may have been deleted)",
                );
                return None;
            }
        };
        let macs = cfg.macs();
        if macs.is_empty() {
            return None;
        }
        let routes = fetch_guest_routes(provider_instance, g.kind, &g.node, g.vmid);
        let state = normalize_state(g.status.as_deref());
        Some(TopologyClaim {
            kind: kind_to_claim_kind(g.kind).to_string(),
            id: g.vmid.to_string(),
            name: g
                .name
                .unwrap_or_else(|| format!("{}-{}", kind_to_claim_kind(g.kind), g.vmid)),
            macs,
            provider: "proxmox".to_string(),
            provider_instance: provider_instance.to_string(),
            runs_on: Some(g.node),
            routes: routes.into(),
            state,
            ..Default::default()
        })
    });
    let claims = plugin_toolkit::reactor::join_all(futs)
        .await
        .into_iter()
        .flatten()
        .collect();
    Ok(claims)
}

fn kind_to_claim_kind(k: GuestKind) -> &'static str {
    match k {
        GuestKind::Qemu => "vm",
        GuestKind::Lxc => "lxc",
    }
}

fn normalize_state(status: Option<&str>) -> Option<String> {
    match status.map(str::trim).map(str::to_lowercase).as_deref() {
        Some("running") => Some("running".to_string()),
        Some("stopped") => Some("stopped".to_string()),
        Some("paused" | "suspended") => Some("paused".to_string()),
        _ => None,
    }
}

fn fetch_guest_routes(endpoint: &str, kind: GuestKind, node: &str, vmid: u64) -> Vec<Route> {
    let op = match kind {
        GuestKind::Lxc => "proxmox.get_ip_nodes_node_lxc_vmid_interfaces",
        GuestKind::Qemu => {
            "proxmox.get_network_get_interfaces_nodes_node_qemu_vmid_agent_network_get_interfaces"
        }
    };
    let resp = crate::pve::call::<plugin_toolkit::serde_json::Value>(
        op,
        endpoint,
        plugin_toolkit::serde_json::json!({ "node": node, "vmid": vmid }),
    );
    match (kind, resp) {
        (GuestKind::Lxc, Ok(resp)) => routes_from_lxc_interfaces(&resp),
        (GuestKind::Qemu, Ok(resp)) => resp
            .as_object()
            .map(routes_from_qemu_agent)
            .unwrap_or_default(),
        (GuestKind::Lxc, Err(e)) => {
            tracing::debug!(node = %node, vmid, error = %e, "proxmox topology: lxc interfaces failed");
            Vec::new()
        }
        (GuestKind::Qemu, Err(e)) => {
            tracing::debug!(node = %node, vmid, error = %e, "proxmox topology: qemu guest-agent network-get-interfaces failed (agent absent?)");
            Vec::new()
        }
    }
}

fn routes_from_lxc_interfaces(resp: &plugin_toolkit::serde_json::Value) -> Vec<Route> {
    let ips = resp.as_array().into_iter().flatten().flat_map(|iface| {
        let typed = iface
            .get("ip-addresses")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter_map(|a| a.get("ip-address").and_then(|v| v.as_str()));
        let legacy = ["inet", "inet6"]
            .into_iter()
            .filter_map(|k| iface.get(k).and_then(|v| v.as_str()));
        typed.chain(legacy).map(String::from).collect::<Vec<_>>()
    });
    routes_from_ips(ips)
}

fn routes_from_qemu_agent(
    map: &plugin_toolkit::serde_json::Map<String, plugin_toolkit::serde_json::Value>,
) -> Vec<Route> {
    let ips = map
        .get("result")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|iface| iface.get("ip-addresses").and_then(|v| v.as_array()))
        .flatten()
        .filter_map(|a| {
            a.get("ip-address")
                .and_then(|v| v.as_str())
                .map(String::from)
        });
    routes_from_ips(ips)
}

fn routes_from_ips<I: IntoIterator<Item = String>>(ips: I) -> Vec<Route> {
    let mut out: Vec<Route> = Vec::new();
    for raw in ips {
        if let Some((kind, value)) = classify_ip(&raw)
            && !out.iter().any(|a| a.value == value)
        {
            out.push(Route {
                source: Some("proxmox".to_string()),
                ..Route::mesh(kind, value, None)
            });
        }
    }
    out
}

fn classify_ip(raw: &str) -> Option<(&'static str, String)> {
    let bare = raw.split('/').next().unwrap_or(raw).trim();
    let ip: IpAddr = bare.parse().ok()?;
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() {
                return None;
            }
            Some(("lan_v4", v4.to_string()))
        }
        IpAddr::V6(v6) => {
            let link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
            if v6.is_loopback() || v6.is_unspecified() || link_local {
                return None;
            }
            Some(("lan_v6", v6.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_toolkit::serde_json::json;

    #[test]
    fn normalize_state_maps_pve_status() {
        assert_eq!(normalize_state(Some("running")), Some("running".into()));
        assert_eq!(normalize_state(Some("stopped")), Some("stopped".into()));
        assert_eq!(normalize_state(Some("paused")), Some("paused".into()));
        assert_eq!(normalize_state(Some("suspended")), Some("paused".into()));
        assert_eq!(normalize_state(None), None);
        assert_eq!(normalize_state(Some("unknown")), None);
    }

    #[test]
    fn classify_filters_loopback_and_link_local() {
        assert_eq!(classify_ip("127.0.0.1"), None);
        assert_eq!(classify_ip("169.254.3.4"), None);
        assert_eq!(classify_ip("0.0.0.0"), None);
        assert_eq!(classify_ip("::1"), None);
        assert_eq!(classify_ip("fe80::1"), None);
        assert_eq!(classify_ip("not-an-ip"), None);
        assert_eq!(
            classify_ip("192.0.2.27/24"),
            Some(("lan_v4", "192.0.2.27".to_string()))
        );
        assert_eq!(
            classify_ip("2607:fb90::1"),
            Some(("lan_v6", "2607:fb90::1".to_string()))
        );
    }

    #[test]
    fn routes_dedupe_and_tag() {
        let got = routes_from_ips(
            [
                "10.0.0.5/24",
                "10.0.0.5", // dup of the above once CIDR is stripped
                "127.0.0.1",
                "fd00::5",
            ]
            .into_iter()
            .map(String::from),
        );
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].kind, "lan_v4");
        assert_eq!(got[0].value, "10.0.0.5");
        assert_eq!(got[0].source.as_deref(), Some("proxmox"));
        assert_eq!(got[1].kind, "lan_v6");
        assert_eq!(got[1].value, "fd00::5");
    }

    #[test]
    fn qemu_agent_payload_parsed() {
        let payload = json!({
            "result": [
                { "name": "lo", "ip-addresses": [ { "ip-address": "127.0.0.1", "ip-address-type": "ipv4" } ] },
                { "name": "eth0", "ip-addresses": [
                    { "ip-address": "192.0.2.5", "ip-address-type": "ipv4", "prefix": 24 },
                    { "ip-address": "fe80::abc", "ip-address-type": "ipv6" }
                ] }
            ]
        });
        let map = payload.as_object().unwrap().clone();
        let got = routes_from_qemu_agent(&map);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].value, "192.0.2.5");
        assert_eq!(got[0].kind, "lan_v4");
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GuestRef {
    node: String,
    vmid: u64,
    kind: GuestKind,
    name: Option<String>,
    status: Option<String>,
}
