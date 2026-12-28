//! Generic `deploy_target` adapter for Proxmox VM/LXC guests.
//!
//! This is the north-star deploy front door ([[generics-are-generic-deployment-verbs]]):
//! orca hands any target a runtime-agnostic [`WorkloadSpec`] and asks it to
//! `launch`/`stop`/`restart`. proxmox's adapter binds that generic spec to a PVE
//! guest by DELEGATING into the existing `unit` provision path
//! ([`crate::unit_provider::ProxmoxUnitProvider::provision_guest`]) — no second
//! create implementation, no rip-out of the `unit` surface.
//!
//! ## What maps, what doesn't
//!
//! A [`WorkloadSpec`] is container-shaped: it says *what* to deploy (name, image)
//! but carries no placement or sizing. Those live on the **target**, not the
//! spec ([[topology-deploy-program-plan]] operator decision): each configured
//! deploy target persists a [`DeployTargetRow`] (node / storage / cores /
//! memory) in the plugin-owned `proxmox_deploy_target` table, surfaced as a
//! typed [`ProxmoxProvisioning`] on the registered target. At launch the adapter
//! fuses spec (`name`, `image`→`ostemplate`/`iso`) with the target's provisioning
//! (`node`/`endpoint`/`storage`/`cores`/`memory`) into a [`ProvisionPayload`].
//!
//! Fields a PVE guest has no generic home for — `env`, `mounts`, `ports` — are
//! rejected loudly rather than silently dropped: a container's env/bind-mounts
//! are not an LXC/VM concept here, so a spec that sets them is a mismatch to
//! surface, not swallow.

use plugin_toolkit::abi::{
    BackendDef, ColumnConstraints, ColumnDef, DbOp, DbRow, DbValue, TableDef,
};
use plugin_toolkit::backend_def::{deploy_backend_def, schemas_json as build_schemas_json};
use plugin_toolkit::deploy_target::{
    AdoptRequest, DeployCapability, DeployError, DeployOutcome, DeployTarget, ProvisioningConfig,
    ProxmoxProvisioning, Runtime, TargetKind, TargetStatus, WorkloadSpec, dispatch_op,
};
use plugin_toolkit::prelude::*;
use plugin_toolkit::runtime::{ToDbValue, db_op, field_from_row};

use crate::GuestKind;
use crate::unit_provider::{ProvisionPayload, ProxmoxUnitProvider};

/// Plugin data namespace for proxmox-owned tables — the isolation key core
/// derives `plug__proxmox__<table>` from.
pub(crate) const NAMESPACE: &str = "proxmox";
const TABLE: &str = "deploy_target";

/// Invoke-prefix root the loader routes a registered deploy target's
/// `launch`/`stop`/`restart` ops through. The concrete per-target prefix appends
/// the `{endpoint}/{kind}` row key so [`dispatch`] can recover which target a
/// call addresses.
const DEPLOY_PREFIX: &str = "proxmox.__deploy";

// ── Config row (plugin-owned table) ─────────────────────────────────────────

#[orca_struct(
    verbatim,
    description = "One configured Proxmox deploy target: the placement + sizing a guest is provisioned with. Keyed by `(endpoint, kind)` — the same endpoint offers a distinct target for `lxc` vs `vm`. Persisted in `proxmox_deploy_target`; the synthetic `id` column is `\"{endpoint}/{kind}\"`."
)]
pub struct DeployTargetRow {
    #[orca(description = "Registered proxmox endpoint the guest is provisioned on.")]
    pub endpoint: String,
    #[orca(description = "`lxc` or `vm`.")]
    pub kind: String,
    #[orca(description = "Proxmox node the guest lands on.")]
    pub node: String,
    #[orca(description = "Storage pool for the guest's root volume.")]
    pub storage: String,
    #[orca(description = "CPU cores to allocate.")]
    pub cores: u32,
    #[orca(description = "Memory to allocate, in megabytes.")]
    pub memory_mb: u64,
}

impl DeployTargetRow {
    /// Synthetic single-column primary key: `"{endpoint}/{kind}"`.
    fn id(&self) -> String {
        format!("{}/{}", self.endpoint, self.kind)
    }
}

/// The declared shape of `proxmox_deploy_target`, materialized by core at plugin
/// load ([[db-changes-must-migrate-to-clean-schema]] — real typed columns, no
/// KV blob). `not_null` columns carry defaults so an additive migration onto an
/// existing table is safe.
fn table_def() -> TableDef {
    let text_nn = |name: &str, default: &str| ColumnDef {
        name: name.to_string(),
        sql_type: "TEXT".to_string(),
        constraints: ColumnConstraints {
            not_null: true,
            primary_key: false,
        },
        default: Some(format!("'{default}'")),
        secret: false,
    };
    let int_nn = |name: &str, default: &str| ColumnDef {
        name: name.to_string(),
        sql_type: "INTEGER".to_string(),
        constraints: ColumnConstraints {
            not_null: true,
            primary_key: false,
        },
        default: Some(default.to_string()),
        secret: false,
    };
    TableDef {
        table: TABLE.to_string(),
        columns: vec![
            ColumnDef {
                name: "id".to_string(),
                sql_type: "TEXT".to_string(),
                constraints: ColumnConstraints {
                    not_null: true,
                    primary_key: true,
                },
                default: None,
                secret: false,
            },
            text_nn("endpoint", ""),
            text_nn("kind", "lxc"),
            text_nn("node", ""),
            text_nn("storage", ""),
            int_nn("cores", "1"),
            int_nn("memory_mb", "512"),
        ],
        indexes: vec![],
    }
}

/// The `schema_json` this plugin hands `serve_tool_plugin! { schemas: … }` so
/// core materializes `proxmox_deploy_target` at load.
pub fn schemas_json() -> String {
    build_schemas_json(NAMESPACE, vec![table_def()])
}

// ── Table access (mirrors the generated `endpoint_db` over `db_op`) ─────────

mod deploy_db {
    use super::*;

    fn to_dbrow(r: &DeployTargetRow) -> DbRow {
        let mut m = DbRow::new();
        m.insert("id".to_string(), DbValue::Text(r.id()));
        m.insert("endpoint".to_string(), DbValue::Text(r.endpoint.clone()));
        m.insert("kind".to_string(), DbValue::Text(r.kind.clone()));
        m.insert("node".to_string(), DbValue::Text(r.node.clone()));
        m.insert("storage".to_string(), DbValue::Text(r.storage.clone()));
        m.insert("cores".to_string(), ToDbValue::to_dbvalue(&r.cores));
        m.insert("memory_mb".to_string(), ToDbValue::to_dbvalue(&r.memory_mb));
        m
    }

    fn from_dbrow(m: &DbRow) -> Result<DeployTargetRow> {
        Ok(DeployTargetRow {
            endpoint: field_from_row(m, "endpoint")?,
            kind: field_from_row(m, "kind")?,
            node: field_from_row(m, "node")?,
            storage: field_from_row(m, "storage")?,
            cores: field_from_row(m, "cores")?,
            memory_mb: field_from_row(m, "memory_mb")?,
        })
    }

    pub fn list() -> Result<Vec<DeployTargetRow>> {
        let reply = db_op(&DbOp::List {
            namespace: NAMESPACE.to_string(),
            table: TABLE.to_string(),
        })?;
        reply.rows.iter().map(from_dbrow).collect()
    }

    pub fn get(id: &str) -> Result<Option<DeployTargetRow>> {
        let reply = db_op(&DbOp::Get {
            namespace: NAMESPACE.to_string(),
            table: TABLE.to_string(),
            key_col: "id".to_string(),
            key: id.to_string(),
        })?;
        match reply.rows.first() {
            Some(r) => Ok(Some(from_dbrow(r)?)),
            None => Ok(None),
        }
    }

    pub fn upsert(r: &DeployTargetRow) -> Result<()> {
        db_op(&DbOp::Upsert {
            namespace: NAMESPACE.to_string(),
            table: TABLE.to_string(),
            row: to_dbrow(r),
        })?;
        Ok(())
    }

    pub fn remove(id: &str) -> Result<bool> {
        let reply = db_op(&DbOp::Delete {
            namespace: NAMESPACE.to_string(),
            table: TABLE.to_string(),
            key_col: "id".to_string(),
            key: id.to_string(),
        })?;
        Ok(reply.affected > 0)
    }
}

/// Normalize + validate a deploy-target kind string to `lxc` | `vm`.
fn normalize_kind(kind: &str) -> Result<&'static str> {
    match kind {
        "lxc" | "container" => Ok("lxc"),
        "vm" | "qemu" => Ok("vm"),
        other => bail!("unknown proxmox deploy kind '{other}' (expected lxc | vm)"),
    }
}

// ── Config tools: proxmox.deploy_target_{upsert,list,delete} ────────────────

#[orca_struct(args, no_default, verbatim)]
pub struct DeployTargetUpsertArgs {
    #[orca(description = "Registered proxmox endpoint the guest is provisioned on.")]
    pub endpoint: String,
    #[orca(description = "`lxc` or `vm`.")]
    pub kind: String,
    #[orca(description = "Proxmox node the guest lands on.")]
    pub node: String,
    #[orca(description = "Storage pool for the guest's root volume.")]
    pub storage: String,
    #[orca(description = "CPU cores to allocate.")]
    pub cores: u32,
    #[orca(description = "Memory to allocate, in megabytes.")]
    pub memory_mb: u64,
}

#[orca_tool(
    id = "01a26423-00fd-7206-a407-af66c1db72c1",
    domain = "proxmox",
    verb = "deploy_target_upsert",
    role = "admin",
    description = "Register (or update) a Proxmox deploy target — the placement + sizing a generic `deploy`/`service` launch provisions a guest with on `(endpoint, kind)`. Takes effect for new targets on the next plugin load (registration reads this table); an existing target's sizing updates in place."
)]
pub(crate) async fn deploy_target_upsert(
    args: DeployTargetUpsertArgs,
    ctx: &ToolCtx,
) -> Result<DeployTargetRow> {
    plugin_toolkit::authz::require_admin("proxmox.deploy_target_upsert", ctx)?;
    let kind = normalize_kind(&args.kind)?;
    if args.endpoint.is_empty() || args.endpoint.contains('/') {
        bail!("endpoint must be a non-empty registered endpoint name without '/'");
    }
    // Fail loud if the endpoint isn't registered — a target that can't resolve a
    // client is misconfigured.
    crate::tools::endpoint_db::require(&args.endpoint)?;
    let row = DeployTargetRow {
        endpoint: args.endpoint,
        kind: kind.to_string(),
        node: args.node,
        storage: args.storage,
        cores: args.cores,
        memory_mb: args.memory_mb,
    };
    deploy_db::upsert(&row)?;
    Ok(row)
}

#[orca_struct(verbatim)]
pub struct DeployTargetListResult {
    pub targets: Vec<DeployTargetRow>,
}

#[orca_tool(
    id = "01a26423-00fd-721f-9697-6c00b0941fce",
    description = "List every configured Proxmox deploy target.",
    domain = "proxmox",
    verb = "deploy_target_list",
    core_planned = false,
    role = "read"
)]
async fn deploy_target_list(
    _args: DeployTargetListArgs,
    _ctx: &ToolCtx,
) -> Result<DeployTargetListResult> {
    Ok(DeployTargetListResult {
        targets: deploy_db::list()?,
    })
}

#[orca_struct(args, verbatim)]
pub struct DeployTargetListArgs {}

#[orca_struct(args, no_default, verbatim)]
pub struct DeployTargetDeleteArgs {
    pub endpoint: String,
    pub kind: String,
}

#[orca_struct(verbatim)]
pub struct DeployTargetDeleteResult {
    pub removed: bool,
}

#[orca_tool(
    id = "01a26423-00fd-7266-a581-ea74ed0ffd41",
    domain = "proxmox",
    verb = "deploy_target_delete",
    role = "admin",
    description = "Remove a configured Proxmox deploy target. Deregistration of the live target follows on the next plugin load."
)]
pub(crate) async fn deploy_target_delete(
    args: DeployTargetDeleteArgs,
    ctx: &ToolCtx,
) -> Result<DeployTargetDeleteResult> {
    plugin_toolkit::authz::require_admin("proxmox.deploy_target_delete", ctx)?;
    let kind = normalize_kind(&args.kind)?;
    let id = format!("{}/{}", args.endpoint, kind);
    Ok(DeployTargetDeleteResult {
        removed: deploy_db::remove(&id)?,
    })
}

// ── The DeployTarget adapter ────────────────────────────────────────────────

/// A single `(node, Lxc|Vm, Proxmox)` deploy target backed by a configured
/// [`DeployTargetRow`]. Delegates every operation into the existing `unit`
/// provision/lifecycle path.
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

    /// Materialize the guest from `spec` fused with this target's placement +
    /// sizing. Shared by [`launch`](DeployTarget::launch) and
    /// [`provision`](DeployTarget::provision): both create the PVE guest through
    /// the one `unit` provision path — `provision` names the create explicitly
    /// (the transfer engine's create-half), `launch` keeps its historical
    /// create-on-launch behavior. One implementation, two verbs.
    async fn create_guest(
        &self,
        spec: &WorkloadSpec,
    ) -> std::result::Result<DeployOutcome, DeployError> {
        // Fields a PVE guest has no generic mapping for — reject, never drop.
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
            // Lifecycle primitives (#418): a Proxmox guest can be created,
            // torn down, adopted, and observed — the full transfer surface.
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

    /// The transfer engine's explicit create-half: materialize a new guest from
    /// the spec + this target's placement/sizing. Same path as `launch`.
    async fn provision(
        &self,
        spec: &WorkloadSpec,
    ) -> std::result::Result<DeployOutcome, DeployError> {
        self.create_guest(spec).await
    }

    /// Tear the named guest down (`pct`/`qm destroy`). The retire-half of a
    /// transfer — run against the source once the destination verifies healthy.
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

    /// Bring an existing, orca-unmanaged guest under management. `native_id` is a
    /// PVE vmid; it falls back to a guest name so an operator can adopt by either
    /// handle. Observe-only — the `(endpoint, kind)` target row already encodes
    /// placement, so adoption resolves the live guest and reports it as managed,
    /// never recreating it. Idempotent. This is how `freyr`/`baldur` are picked up.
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

    /// Observe the named guest's lifecycle state without mutating it. The
    /// transfer engine's verify-half polls this against the destination before
    /// retiring the source. Reports `exists: false` when no such guest is found.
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
        // PVE's in-guest restart is `reboot` (a running guest); it is the
        // generic `restart` for a provisioned VM/LXC.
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

// ── Registration + dispatch (called from crate::registration) ───────────────

/// Per-target invoke prefix: `proxmox.__deploy.{endpoint}/{kind}`. The loader
/// routes `"{prefix}.{op}"`; [`dispatch`] strips it back to the row key.
fn invoke_prefix(row: &DeployTargetRow) -> String {
    format!("{DEPLOY_PREFIX}.{}", row.id())
}

/// One `deploy_target` [`BackendDef`] per configured target, for the plugin's
/// `backends()` payload. A config-read failure logs and yields none rather than
/// blanking the plugin's other backends.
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

/// Route a `proxmox.__deploy.{endpoint}/{kind}.{op}` backend call to the matching
/// target's [`dispatch_op`]. Returns `None` for names outside this prefix so the
/// caller falls through to other backends.
pub fn dispatch(
    name: &str,
    args: plugin_toolkit::serde_json::Value,
) -> Option<Result<plugin_toolkit::serde_json::Value, plugin_toolkit::serde_json::Value>> {
    let rest = name
        .strip_prefix(DEPLOY_PREFIX)
        .and_then(|s| s.strip_prefix('.'))?;
    // `rest` = "{endpoint}/{kind}.{op}"; op has no '.', so split at the last one.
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
    // `dispatch_op` now takes a parsed `Value` and returns `Result<Value, Value>`,
    // which is exactly this backend ABI's shape — pass it through directly.
    Some(plugin_toolkit::reactor::block_on(dispatch_op(
        &target, op, args,
    )))
}

/// A backend-ABI error value (message-only errors are a plain JSON string).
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
        // With slice-2 a Proxmox guest advertises the whole transfer surface:
        // the original launch/stop/restart PLUS provision/destroy/adopt/status.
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
