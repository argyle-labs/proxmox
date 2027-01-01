use plugin_toolkit::contract::host_facts::HostFactsProvider;
use plugin_toolkit::contract::{ClusterEntry, ClusterNode, ClusterRoster, HostFacts};

use crate::endpoints::for_each_enabled_endpoint;

pub struct ProxmoxClusterRoster;

pub struct ProxmoxHostFacts;

#[plugin_toolkit::async_trait::async_trait]
impl HostFactsProvider for ProxmoxHostFacts {
    fn name(&self) -> &str {
        "proxmox"
    }

    async fn get_facts(&self) -> anyhow::Result<HostFacts> {
        let clusters = ProxmoxClusterRoster.list_clusters().await?;
        let cluster = clusters.into_iter().find_map(|c| c.name);
        Ok(HostFacts {
            cluster,
            disks: Vec::new(),
        })
    }
}

#[plugin_toolkit::async_trait::async_trait]
impl ClusterRoster for ProxmoxClusterRoster {
    fn name(&self) -> &str {
        "proxmox"
    }

    async fn list_clusters(&self) -> anyhow::Result<Vec<ClusterEntry>> {
        Ok(
            for_each_enabled_endpoint("list_clusters", |cfg, ep| async move {
                let s = crate::cluster::fetch_cluster_status(&cfg.endpoint)?;
                Ok(vec![ClusterEntry {
                    endpoint: ep.name,
                    name: s.name,
                    quorate: s.quorate,
                    nodes: s
                        .nodes
                        .into_iter()
                        .map(|n| ClusterNode {
                            name: n.name,
                            ip: n.ip,
                            online: n.online,
                        })
                        .collect(),
                }])
            })
            .await,
        )
    }
}
