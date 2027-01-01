use plugin_toolkit::abi::BackendDef;
use plugin_toolkit::backend_def::deploy_backend_def;
use plugin_toolkit::deploy_target::{
    AdoptRequest, DeployCapability, DeployError, DeployOutcome, DeployTarget, ProvisioningConfig,
    ProxmoxProvisioning, Runtime, TargetKind, TargetStatus, WorkloadSpec, dispatch_op,
};
use plugin_toolkit::prelude::*;

use crate::GuestKind;
use crate::unit_provider::{ProvisionPayload, ProxmoxUnitProvider};

const DEPLOY_PREFIX: &str = "proxmox.__deploy";

#[orca::object(eq, no_default, verbatim)]
pub struct DeployTargetSpec {
    pub kind: String,
    pub node: String,
    pub storage: String,
    pub cores: u32,
    pub memory_mb: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployTargetRow {
    pub endpoint: String,
    pub kind: String,
    pub node: String,
    pub storage: String,
    pub cores: u32,
    pub memory_mb: u64,
}

impl DeployTargetRow {
    fn id(&self) -> String {
        format!("{}/{}", self.endpoint, self.kind)
    }
}

fn normalize_kind(kind: &str) -> Result<&'static str> {
    match kind {
        "lxc" | "container" => Ok("lxc"),
        "vm" | "qemu" => Ok("vm"),
        other => bail!("unknown proxmox deploy kind '{other}' (expected lxc | vm)"),
    }
}

mod deploy_db {
    use super::*;

    pub fn list() -> Result<Vec<DeployTargetRow>> {
        Ok(crate::endpoints::endpoint_db::list()?
            .into_iter()
            .filter(|e| e.enabled)
            .flat_map(|e| {
                e.deploy_targets.into_iter().map(move |t| DeployTargetRow {
                    endpoint: e.name.clone(),
                    kind: t.kind,
                    node: t.node,
                    storage: t.storage,
                    cores: t.cores,
                    memory_mb: t.memory_mb,
                })
            })
            .collect())
    }

    pub fn get(id: &str) -> Result<Option<DeployTargetRow>> {
        Ok(list()?.into_iter().find(|r| r.id() == id))
    }
}

pub struct ProxmoxDeployTarget {
    row: DeployTargetRow,
    runtime: Runtime,
}

impl ProxmoxDeployTarget {
    fn from_row(row: DeployTargetRow) -> Result<Self> {
        let runtime = match normalize_kind(&row.kind)? {
            "lxc" => Runtime::Lxc,
            "vm" => Runtime::Vm,
            _ => unreachable!("normalize_kind yields lxc|vm"),
        };
        Ok(Self { row, runtime })
    }

    fn guest_kind(&self) -> GuestKind {
        match self.runtime {
            Runtime::Vm => GuestKind::Qemu,
            _ => GuestKind::Lxc,
        }
    }

    async fn create_guest(
        &self,
        spec: &WorkloadSpec,
    ) -> std::result::Result<DeployOutcome, DeployError> {
        if !spec.env.is_empty() {
            return Err(DeployError::Other(
                "proxmox deploy target does not map WorkloadSpec.env (configure the guest \
                 template / cloud-init instead)"
                    .into(),
            ));
        }
        if !spec.mounts.is_empty() {
            return Err(DeployError::Other(
                "proxmox deploy target does not map WorkloadSpec.mounts (attach guest volumes \
                 out of band)"
                    .into(),
            ));
        }
        if !spec.ports.is_empty() {
            return Err(DeployError::Other(
                "proxmox deploy target does not map WorkloadSpec.ports (a guest is not \
                 port-published)"
                    .into(),
            ));
        }
        let image = spec
            .image
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DeployError::Other(
                    match self.runtime {
                        Runtime::Vm => {
                            "proxmox vm launch requires spec.image (install ISO volume id)"
                        }
                        _ => "proxmox lxc launch requires spec.image (LXC template volume id)",
                    }
                    .into(),
                )
            })?;

        let mut payload = ProvisionPayload {
            endpoint: self.row.endpoint.clone(),
            node: self.row.node.clone(),
            kind: self.row.kind.clone(),
            vmid: None,
            name: Some(spec.name.clone()),
            cores: Some(self.row.cores as u64),
            memory: Some(self.row.memory_mb as i64),
            storage: Some(self.row.storage.clone()),
            ostemplate: None,
            password: None,
            iso: None,
            host_reserve_mib: None,
            ..Default::default()
        };
        match self.runtime {
            Runtime::Vm => payload.iso = Some(image.to_string()),
            _ => payload.ostemplate = Some(image.to_string()),
        }

        let resp = ProxmoxUnitProvider::new()
            .provision_guest(payload)
            .await
            .map_err(|e| DeployError::Other(e.to_string()))?;
        Ok(DeployOutcome {
            workload: spec.name.clone(),
            id: Some(resp.vmid.to_string()),
            state: Some("provisioned".to_string()),
            detail: resp.upid,
        })
    }
}

#[async_trait]
impl DeployTarget for ProxmoxDeployTarget {
    fn host(&self) -> &str {
        &self.row.node
    }
    fn runtime(&self) -> Runtime {
        self.runtime
    }
    fn kind(&self) -> TargetKind {
        TargetKind::Proxmox
    }
    fn capabilities(&self) -> Vec<DeployCapability> {
        vec![
            DeployCapability::Launch,
            DeployCapability::Stop,
            DeployCapability::Restart,
            DeployCapability::Provision,
            DeployCapability::Destroy,
            DeployCapability::Adopt,
            DeployCapability::Status,
        ]
    }
    fn endpoint(&self) -> String {
        format!(
            "proxmox:{}/{}/{}",
            self.row.endpoint, self.row.node, self.row.kind
        )
    }
    fn provisioning(&self) -> Option<ProvisioningConfig> {
        Some(ProvisioningConfig::Proxmox(ProxmoxProvisioning {
            node: self.row.node.clone(),
            endpoint: self.row.endpoint.clone(),
            storage: self.row.storage.clone(),
            cores: self.row.cores,
            memory_mb: self.row.memory_mb,
        }))
    }

    async fn launch(&self, spec: &WorkloadSpec) -> std::result::Result<DeployOutcome, DeployError> {
        self.create_guest(spec).await
    }

    async fn provision(
        &self,
        spec: &WorkloadSpec,
    ) -> std::result::Result<DeployOutcome, DeployError> {
        self.create_guest(spec).await
    }

    async fn destroy(&self, workload: &str) -> std::result::Result<DeployOutcome, DeployError> {
        let (vmid, node) = ProxmoxUnitProvider::new()
            .destroy_by_name(&self.row.endpoint, self.guest_kind(), workload)
            .await
            .map_err(|e| DeployError::Other(e.to_string()))?;
        Ok(DeployOutcome {
            workload: workload.to_string(),
            id: Some(vmid.to_string()),
            state: Some("destroyed".to_string()),
            detail: Some(format!("on {node}")),
        })
    }

    async fn adopt(&self, req: &AdoptRequest) -> std::result::Result<DeployOutcome, DeployError> {
        let provider = ProxmoxUnitProvider::new();
        let kind = self.guest_kind();
        let found = match req.native_id.parse::<u64>() {
            Ok(vmid) => {
                provider
                    .find_guest_by_vmid(&self.row.endpoint, kind, vmid)
                    .await
            }
            Err(_) => {
                provider
                    .find_guest_by_name(&self.row.endpoint, kind, &req.native_id)
                    .await
            }
        }
        .map_err(|e| DeployError::Other(e.to_string()))?;
        let g = found.ok_or_else(|| {
            DeployError::NotFound(format!(
                "no {} '{}' on {} to adopt",
                self.row.kind, req.native_id, self.row.endpoint
            ))
        })?;
        Ok(DeployOutcome {
            workload: req.name.clone().unwrap_or_else(|| g.name.clone()),
            id: Some(g.vmid.to_string()),
            state: g.status.clone().or_else(|| Some("adopted".to_string())),
            detail: Some(format!(
                "adopted {} {} on {}",
                self.row.kind, g.vmid, g.node
            )),
        })
    }

    async fn status(&self, workload: &str) -> std::result::Result<TargetStatus, DeployError> {
        let found = ProxmoxUnitProvider::new()
            .find_guest_by_name(&self.row.endpoint, self.guest_kind(), workload)
            .await
            .map_err(|e| DeployError::Other(e.to_string()))?;
        Ok(match found {
            Some(g) => TargetStatus {
                workload: workload.to_string(),
                id: Some(g.vmid.to_string()),
                exists: true,
                state: g.status.clone().unwrap_or_else(|| "unknown".to_string()),
                detail: Some(format!("on {}", g.node)),
            },
            None => TargetStatus {
                workload: workload.to_string(),
                id: None,
                exists: false,
                state: "absent".to_string(),
                detail: None,
            },
        })
    }

    async fn stop(&self, workload: &str) -> std::result::Result<DeployOutcome, DeployError> {
        let (vmid, node) = ProxmoxUnitProvider::new()
            .lifecycle_by_name(&self.row.endpoint, self.guest_kind(), workload, "stop")
            .await
            .map_err(|e| DeployError::Other(e.to_string()))?;
        Ok(DeployOutcome {
            workload: workload.to_string(),
            id: Some(vmid.to_string()),
            state: Some("stopped".to_string()),
            detail: Some(format!("on {node}")),
        })
    }

    async fn restart(&self, workload: &str) -> std::result::Result<DeployOutcome, DeployError> {
        let (vmid, node) = ProxmoxUnitProvider::new()
            .lifecycle_by_name(&self.row.endpoint, self.guest_kind(), workload, "reboot")
            .await
            .map_err(|e| DeployError::Other(e.to_string()))?;
        Ok(DeployOutcome {
            workload: workload.to_string(),
            id: Some(vmid.to_string()),
            state: Some("running".to_string()),
            detail: Some(format!("on {node}")),
        })
    }
}

fn invoke_prefix(row: &DeployTargetRow) -> String {
    format!("{DEPLOY_PREFIX}.{}", row.id())
}

pub fn backend_defs() -> Vec<BackendDef> {
    let rows = match deploy_db::list() {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "proxmox deploy: target list failed; none advertised");
            return Vec::new();
        }
    };
    rows.into_iter()
        .filter_map(|row| match ProxmoxDeployTarget::from_row(row.clone()) {
            Ok(target) => Some(BackendDef {
                reaches: reaches(target.guest_kind()),
                ..deploy_backend_def(&target, &invoke_prefix(&row))
            }),
            Err(e) => {
                tracing::warn!(target = %row.id(), error = %e, "proxmox deploy: skipping malformed target");
                None
            }
        })
        .collect()
}

pub fn reaches(kind: GuestKind) -> Vec<String> {
    let create = match kind {
        GuestKind::Qemu => Some(crate::unit_provider::CREATE_QEMU_OP.to_string()),
        GuestKind::Lxc => None,
    };
    create
        .into_iter()
        .chain([crate::destroy_op(kind)])
        .chain(
            [crate::ProxmoxAction::Stop, crate::ProxmoxAction::Reboot]
                .map(|a| crate::lifecycle_op(kind, a)),
        )
        .collect()
}

pub fn dispatch(
    name: &str,
    args: plugin_toolkit::serde_json::Value,
) -> Option<Result<plugin_toolkit::serde_json::Value, plugin_toolkit::serde_json::Value>> {
    let rest = name
        .strip_prefix(DEPLOY_PREFIX)
        .and_then(|s| s.strip_prefix('.'))?;
    let (row_key, op) = match rest.rsplit_once('.') {
        Some(parts) => parts,
        None => return Some(Err(err_val(format!("malformed deploy op name '{name}'")))),
    };
    let row = match deploy_db::get(row_key) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return Some(Err(err_val(format!(
                "no proxmox deploy target '{row_key}'"
            ))));
        }
        Err(e) => {
            return Some(Err(err_val(format!(
                "deploy target lookup '{row_key}': {e}"
            ))));
        }
    };
    let target = match ProxmoxDeployTarget::from_row(row) {
        Ok(t) => t,
        Err(e) => return Some(Err(err_val(e.to_string()))),
    };
    Some(plugin_toolkit::reactor::block_on(dispatch_op(
        &target, op, args,
    )))
}

fn err_val(msg: impl Into<String>) -> plugin_toolkit::serde_json::Value {
    plugin_toolkit::serde_json::Value::String(msg.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(kind: &str) -> DeployTargetRow {
        DeployTargetRow {
            endpoint: "pve".into(),
            kind: kind.into(),
            node: "node-a".into(),
            storage: "local-zfs".into(),
            cores: 2,
            memory_mb: 24_576,
        }
    }

    #[test]
    fn advertises_full_lifecycle_surface() {
        let t = ProxmoxDeployTarget::from_row(row("lxc")).expect("lxc row parses");
        let caps = t.capabilities();
        for c in [
            DeployCapability::Launch,
            DeployCapability::Stop,
            DeployCapability::Restart,
            DeployCapability::Provision,
            DeployCapability::Destroy,
            DeployCapability::Adopt,
            DeployCapability::Status,
        ] {
            assert!(t.supports(c), "expected capability {c:?} advertised");
            assert!(caps.contains(&c));
        }
    }

    #[test]
    fn from_row_maps_kind_to_runtime() {
        assert_eq!(
            ProxmoxDeployTarget::from_row(row("lxc")).unwrap().runtime(),
            Runtime::Lxc
        );
        assert_eq!(
            ProxmoxDeployTarget::from_row(row("vm")).unwrap().runtime(),
            Runtime::Vm
        );
        assert_eq!(
            ProxmoxDeployTarget::from_row(row("qemu"))
                .unwrap()
                .runtime(),
            Runtime::Vm
        );
        assert!(ProxmoxDeployTarget::from_row(row("toaster")).is_err());
    }
}
