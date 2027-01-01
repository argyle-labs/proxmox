use plugin_toolkit::prelude::orca;

#[orca::object(default, deserialize_only, no_schema, verbatim)]
pub struct ClusterResource {
    #[orca(default)]
    pub id: String,
    #[orca(rename = "type")]
    pub type_: ResourceType,
    pub node: Option<String>,
    pub vmid: Option<i64>,
    pub name: Option<String>,
    pub status: Option<String>,
    pub template: Option<bool>,
    pub plugintype: Option<String>,
    pub storage: Option<String>,
    pub pool: Option<String>,
    pub cpu: Option<f64>,
    pub maxcpu: Option<f64>,
    pub mem: Option<u64>,
    pub maxmem: Option<i64>,
    pub disk: Option<u64>,
    pub maxdisk: Option<u64>,
}

#[orca::object(
    copy,
    default,
    eq,
    deserialize_only,
    no_schema,
    rename_all = "lowercase"
)]
pub enum ResourceType {
    Node,
    Storage,
    Pool,
    Qemu,
    Lxc,
    Sdn,
    #[default]
    #[orca(other)]
    Other,
}

pub fn cluster_resources(
    endpoint: &str,
    type_filter: Option<&str>,
) -> anyhow::Result<Vec<ClusterResource>> {
    crate::pve::call(
        "proxmox.get_resources_cluster_resources",
        endpoint,
        crate::args(serde_json::json!({ "type_": type_filter })),
    )
    .map_err(|e| e.context("cluster resources"))
}

#[orca::object(
    default,
    verbatim,
    description = "Optional filters for `Client::journal`. All `None` → default window."
)]
pub struct JournalQuery {
    #[orca(description = "Unix timestamp lower bound.")]
    #[orca(default)]
    pub since: Option<u64>,
    #[orca(description = "Unix timestamp upper bound.")]
    #[orca(default)]
    pub until: Option<u64>,
    #[orca(description = "Cap on lines returned from the tail.")]
    #[orca(default)]
    pub lastentries: Option<u32>,
    #[orca(description = "Narrow to one unit / service name.")]
    #[orca(default)]
    pub service: Option<String>,
}

#[orca::object(default, verbatim)]
pub struct JournalResponse {
    #[orca(
        description = "Journal lines, oldest first. Proxmox returns `{ \"data\": [\"line1\", \"line2\", ...] }`."
    )]
    #[orca(default)]
    pub data: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_lines_round_trip() {
        let raw = r#"{"data": ["line a", "line b", "line c"]}"#;
        let resp: JournalResponse = serde_json::from_str(raw).unwrap();
        assert_eq!(resp.data, vec!["line a", "line b", "line c"]);
    }

    #[test]
    fn cluster_resources_decodes_a_pve_enveloped_reply() {
        let surface: plugin_toolkit::openapi::surface::ApiSurface =
            serde_json::from_slice(crate::API_SURFACE).unwrap();
        let op = surface
            .find("proxmox.get_resources_cluster_resources")
            .unwrap();
        let body = serde_json::json!({"data": [
            {"id": "qemu/101", "type": "qemu", "node": "pve1", "vmid": 101,
             "name": "web", "status": "running", "template": 0, "cpu": 0.02,
             "maxcpu": 4, "mem": 1073741824u64, "maxmem": 4294967296u64,
             "disk": 0, "maxdisk": 34359738368u64, "uptime": 86400, "tags": "orca;web"},
            {"id": "lxc/112", "type": "lxc", "node": "pve1", "vmid": 112,
             "name": "freyr", "status": "stopped", "template": 0},
            {"id": "node/pve1", "type": "node", "node": "pve1", "status": "online"},
            {"id": "storage/pve1/local", "type": "storage", "node": "pve1",
             "storage": "local", "plugintype": "dir", "status": "available"}
        ]});
        let decoded = surface
            .decode_response(op, body.to_string().as_bytes())
            .unwrap();
        let reply = decoded.to_string();
        let rows =
            plugin_toolkit::capsink::with_cap_sink(Box::new(move |_, _| Ok(reply.clone())), || {
                cluster_resources("pve", Some("vm"))
            })
            .unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].type_, ResourceType::Qemu);
        assert_eq!(rows[0].vmid, Some(101));
        assert_eq!(rows[0].template, Some(false));
        assert_eq!(rows[1].type_, ResourceType::Lxc);
        assert_eq!(rows[3].type_, ResourceType::Storage);
    }
}
