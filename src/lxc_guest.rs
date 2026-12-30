use plugin_toolkit::prelude::*;

use crate::responses::{ResourceType, cluster_resources};

pub fn unsupported(vmid: u64) -> anyhow::Error {
    anyhow!("CT {vmid}: {UNSUPPORTED}")
}

pub const UNSUPPORTED: &str = "unsupported: needs in-guest orca member (the PVE REST API cannot exec in or write files into an LXC)";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtRef {
    pub node: String,
    pub vmid: u64,
    pub name: Option<String>,
    pub running: bool,
}

pub fn find_ct_opt(endpoint: &str, vmid: u64) -> Result<Option<CtRef>> {
    let items = cluster_resources(endpoint, Some("vm"))?;
    let Some(item) = items.into_iter().find(|i| i.vmid == Some(vmid as i64)) else {
        let free = plugin_toolkit::api::call::<serde_json::Value>(
            "proxmox.get_nextid_cluster_nextid",
            endpoint,
            json!({ "vmid": vmid }),
        );
        require_free(vmid, free)?;
        return Ok(None);
    };
    if item.type_ != ResourceType::Lxc {
        bail!("guest {vmid} is not an LXC container; this operation is LXC-only");
    }
    Ok(Some(CtRef {
        node: item
            .node
            .ok_or_else(|| anyhow!("guest {vmid} reports no node"))?,
        vmid,
        name: item.name,
        running: item.status.as_deref() == Some("running"),
    }))
}

fn require_free(vmid: u64, nextid: Result<serde_json::Value>) -> Result<()> {
    let Err(e) = nextid else { return Ok(()) };
    if format!("{e:#}").contains(&format!("VM {vmid} already exists")) {
        bail!(
            "guest {vmid} not listed but its id is taken ({e:#}); the token lacks VM.Audit on \
             /vms/{vmid}"
        );
    }
    Err(e.context(format!("checking whether guest id {vmid} is free")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unlisted_guest_is_absent_only_when_its_id_is_free() {
        assert!(require_free(110, Ok(serde_json::json!(110))).is_ok());
        let err = require_free(
            110,
            Err(anyhow!(
                "upstream HTTP 400: VM 110 already exists on node 'a'"
            )),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("lacks VM.Audit"), "{err}");
    }

    #[test]
    fn other_nextid_errors_pass_through() {
        for raw in [
            "upstream HTTP 401",
            "upstream HTTP 500",
            "connection refused",
            "upstream HTTP 400: bad param",
        ] {
            let err = format!("{:#}", require_free(110, Err(anyhow!(raw))).unwrap_err());
            assert!(!err.contains("VM.Audit"), "{err}");
            assert!(err.contains(raw), "{err}");
            assert!(err.contains("guest id 110 is free"), "{err}");
        }
    }
}
