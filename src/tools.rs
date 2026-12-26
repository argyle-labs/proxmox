use plugin_toolkit::prelude::*;

use crate::Config;
use crate::pve_config::BindRoots;
use plugin_toolkit::api;

#[endpoint_resource(plugin = "proxmox", skip = "create,update")]
pub struct ProxmoxEndpoint {
    pub name: String,
    pub token_id: String,
    #[secret]
    pub token_secret: String,
    pub insecure: bool,
    /// Host data roots (comma- or space-separated absolute paths) that guest
    /// bind-mount sources must sit under. Unset: no host path is bound.
    pub bind_roots: Option<String>,
    pub enabled: bool,
}

/// `bind_roots` arrives typed, so a blank or unsafe value is refused before it
/// is stored.
#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProxmoxCreateArgs {
    #[arg(long)]
    pub name: String,
    #[arg(long)]
    pub token_id: String,
    #[arg(long)]
    pub token_secret: String,
    #[arg(long)]
    pub insecure: bool,
    #[arg(long)]
    pub bind_roots: Option<BindRoots>,
    /// Reachable path(s), tried in order. Repeatable: `--route kind=url` or a
    /// JSON object.
    #[arg(long = "route", value_parser = route::parse_route, action = clap::ArgAction::Append)]
    #[serde(default)]
    pub routes: Vec<route::Route>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProxmoxCreateOutput {
    pub endpoint: EndpointEntry,
}

#[orca_tool(
    id = "01a26423-00fd-7cf6-8fcf-435c5bb7a03b",
    domain = "proxmox",
    verb = "create",
    description = "[MUTATES STATE] Register a new proxmox endpoint."
)]
async fn proxmox_create(args: ProxmoxCreateArgs, _ctx: &ToolCtx) -> Result<ProxmoxCreateOutput> {
    plugin_toolkit::runtime::validate_endpoint_name(&args.name)?;
    let row = ProxmoxEndpoint {
        name: args.name,
        token_id: args.token_id,
        token_secret: args.token_secret,
        insecure: args.insecure,
        bind_roots: args.bind_roots.as_ref().map(BindRoots::to_string),
        routes: route::Routes::from(args.routes),
        enabled: true,
    };
    endpoint_db::insert(&row)
        .map_err(|e| plugin_toolkit::runtime::map_insert_conflict(e, "proxmox", &row.name))?;
    if let Some(roots) = &args.bind_roots {
        audit_bind_roots(&row.name, Some(roots));
    }
    if let Err(e) = endpoint_db::store_secrets(&row) {
        return Err(undo_if_unchanged(
            e,
            &row,
            endpoint_db::get,
            |_| endpoint_db::remove(&row.name).map(drop),
            "removed the half-created endpoint",
        ));
    }
    Ok(ProxmoxCreateOutput {
        endpoint: entry(&row),
    })
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ProxmoxUpdateArgs {
    #[arg(long)]
    pub name: String,
    #[arg(long)]
    pub token_id: Option<String>,
    #[arg(long)]
    pub token_secret: Option<String>,
    #[arg(long)]
    pub insecure: Option<bool>,
    #[arg(long, conflicts_with = "clear_bind_roots")]
    pub bind_roots: Option<BindRoots>,
    /// Unset `bind_roots`, so no host path is bound.
    #[arg(long)]
    pub clear_bind_roots: bool,
    /// Replace the reachable-path set. Repeatable: `--route kind=url` or a
    /// JSON object. Omit to leave routes unchanged.
    #[arg(long = "route", value_parser = route::parse_route, action = clap::ArgAction::Append)]
    #[serde(default)]
    pub routes: Vec<route::Route>,
    #[arg(long)]
    pub enabled: Option<bool>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProxmoxUpdateOutput {
    pub endpoint: EndpointEntry,
    pub applied: Vec<String>,
}

#[orca_tool(
    id = "01a26423-00fd-791a-a148-2ac6ce68aed5",
    domain = "proxmox",
    verb = "update",
    description = "[MUTATES STATE] Modify an existing proxmox endpoint. PATCH semantics — must already exist."
)]
async fn proxmox_update(args: ProxmoxUpdateArgs, _ctx: &ToolCtx) -> Result<ProxmoxUpdateOutput> {
    plugin_toolkit::runtime::validate_endpoint_name(&args.name)?;
    if args.bind_roots.is_some() && args.clear_bind_roots {
        bail!("pass --bind-roots or --clear-bind-roots, not both");
    }
    let mut row = endpoint_db::get(&args.name)?
        .ok_or_else(|| plugin_toolkit::runtime::missing_row_error("proxmox", &args.name))?;
    let before = row.clone();
    let mut applied = Vec::new();
    if let Some(v) = args.token_id {
        row.token_id = v;
        applied.push("token_id".to_string());
    }
    if let Some(v) = args.token_secret {
        row.token_secret = v;
        applied.push("token_secret".to_string());
    }
    if let Some(v) = args.insecure {
        row.insecure = v;
        applied.push("insecure".to_string());
    }
    let bind_roots = match (&args.bind_roots, args.clear_bind_roots) {
        (Some(_), true) => unreachable!("refused before reading the row"),
        (Some(v), false) => Some(Some(v)),
        (None, true) => Some(None),
        (None, false) => None,
    };
    if let Some(v) = bind_roots {
        row.bind_roots = v.map(BindRoots::to_string);
        applied.push("bind_roots".to_string());
    }
    if !args.routes.is_empty() {
        row.routes = route::Routes::from(args.routes);
        applied.push("routes".to_string());
    }
    if let Some(v) = args.enabled {
        row.enabled = v;
        applied.push("enabled".to_string());
    }
    if applied.is_empty() {
        bail!("no fields to update; pass at least one flag");
    }
    commit_update(
        &row,
        &before,
        endpoint_db::get,
        endpoint_db::update,
        endpoint_db::store_secrets,
        || {
            if let Some(v) = bind_roots {
                audit_bind_roots(&row.name, v);
            }
        },
    )?;
    Ok(ProxmoxUpdateOutput {
        endpoint: entry(&row),
        applied,
    })
}

/// Write `row`, audit once it is stored, then store its secrets; a secret
/// failure puts `before` back.
fn commit_update(
    row: &ProxmoxEndpoint,
    before: &ProxmoxEndpoint,
    get: impl Fn(&str) -> Result<Option<ProxmoxEndpoint>>,
    update: impl Fn(&ProxmoxEndpoint) -> Result<bool>,
    store_secrets: impl Fn(&ProxmoxEndpoint) -> Result<()>,
    audit: impl FnOnce(),
) -> Result<()> {
    if !update(row)? {
        bail!("update reported no row change for `{}`", row.name);
    }
    audit();
    if let Err(e) = store_secrets(row) {
        return Err(undo_if_unchanged(
            e,
            row,
            get,
            |_| update(before).map(drop),
            "restored the endpoint's previous config",
        ));
    }
    Ok(())
}

/// The stored config fields; the secret lives in the secrets store.
fn config_of(row: &ProxmoxEndpoint) -> String {
    format!(
        "{:?}",
        (
            &row.token_id,
            row.insecure,
            &row.bind_roots,
            &row.routes,
            row.enabled
        )
    )
}

/// Undo a write whose secrets failed, but only if the stored row is still
/// the one written: a concurrent change is left in place. Either way is
/// audited.
fn undo_if_unchanged(
    failed: anyhow::Error,
    written: &ProxmoxEndpoint,
    get: impl Fn(&str) -> Result<Option<ProxmoxEndpoint>>,
    undo: impl FnOnce(&ProxmoxEndpoint) -> Result<()>,
    what: &str,
) -> anyhow::Error {
    let name = &written.name;
    let current = match get(name) {
        Ok(c) => c,
        Err(e) => {
            return failed.context(format!("reading the endpoint back to undo failed: {e:#}"));
        }
    };
    if current.as_ref().map(config_of) != Some(config_of(written)) {
        tracing::warn!(
            target: "audit",
            provider = "proxmox",
            endpoint = %name,
            "endpoint write not undone: the stored row changed since"
        );
        return failed.context("the endpoint changed since this write, so it was left as is");
    }
    match undo(written) {
        Ok(()) => {
            tracing::info!(
                target: "audit",
                provider = "proxmox",
                endpoint = %name,
                "endpoint write undone: {what}"
            );
            failed.context(what.to_string())
        }
        Err(e) => failed.context(format!("undoing the write also failed: {e:#}")),
    }
}

/// Core dispatch logs refusals only, so a change of bind scope is recorded
/// here. `None` is a clear.
fn audit_bind_roots(endpoint: &str, roots: Option<&BindRoots>) {
    match roots {
        Some(roots) => tracing::info!(
            target: "audit",
            provider = "proxmox",
            endpoint,
            bind_roots = %roots,
            "bind roots set"
        ),
        None => tracing::info!(
            target: "audit",
            provider = "proxmox",
            endpoint,
            "bind roots cleared"
        ),
    }
}

fn entry(row: &ProxmoxEndpoint) -> EndpointEntry {
    EndpointEntry {
        name: row.name.clone(),
        token_id: row.token_id.clone(),
        insecure: row.insecure,
        bind_roots: row.bind_roots.clone(),
        routes: row.routes.clone(),
        enabled: row.enabled,
    }
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct ProxmoxActionResult {
    pub node: String,
    pub vmid: u64,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upid: Option<String>,
    pub status: u16,
}

impl From<crate::ProxmoxActionResult> for ProxmoxActionResult {
    fn from(r: crate::ProxmoxActionResult) -> Self {
        Self {
            node: r.node,
            vmid: r.vmid,
            action: r.action,
            upid: r.upid,
            status: r.status,
        }
    }
}

pub(crate) async fn resolve_config(name: &str) -> Result<Config> {
    let row = endpoint_db::require(name)?;
    let secret = resolve_token_secret(name)?;
    let reachable = route::resolve_reachable(name, &row.routes, row.insecure).await?;
    let base_url = api_root(&reachable);
    Ok(Config::new(base_url, row.token_id, secret)
        .insecure(row.insecure)
        .endpoint(name))
}

fn api_root(base: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    if trimmed.ends_with("/api2/json") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/api2/json")
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct EndpointFailure {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub error: String,
}

pub(crate) struct FanOut<T> {
    pub items: Vec<T>,
    pub failures: Vec<EndpointFailure>,
    pub attempted: usize,
}

pub(crate) async fn fan_out_enabled_endpoints<T, F, Fut>(op: &str, work: F) -> FanOut<T>
where
    F: Fn(Config, ProxmoxEndpoint) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<T>>>,
{
    let mut out = FanOut {
        items: Vec::new(),
        failures: Vec::new(),
        attempted: 0,
    };
    let endpoints = match endpoint_db::list() {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(op, error = %e, "proxmox fan-out: endpoint list failed");
            out.failures.push(EndpointFailure {
                endpoint: None,
                error: format!("endpoint list: {e:#}"),
            });
            return out;
        }
    };
    for ep in endpoints.into_iter().filter(|e| e.enabled) {
        out.attempted += 1;
        let name = ep.name.clone();
        let cfg = match resolve_config(&name).await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(op, endpoint = %name, error = %e, "proxmox fan-out: endpoint resolve failed");
                out.failures.push(EndpointFailure {
                    endpoint: Some(name),
                    error: format!("resolve: {e:#}"),
                });
                continue;
            }
        };
        match work(cfg, ep).await {
            Ok(items) => out.items.extend(items),
            Err(e) => {
                tracing::warn!(op, endpoint = %name, error = %e, "proxmox fan-out: op failed");
                out.failures.push(EndpointFailure {
                    endpoint: Some(name),
                    error: format!("{e:#}"),
                });
            }
        }
    }
    out
}

pub(crate) async fn for_each_enabled_endpoint<T, F, Fut>(op: &str, work: F) -> Vec<T>
where
    F: Fn(Config, ProxmoxEndpoint) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<T>>>,
{
    fan_out_enabled_endpoints(op, work).await.items
}

pub(crate) fn token_secret_name(endpoint: &str) -> Result<String> {
    plugin_toolkit::secrets::scoped_name("proxmox", endpoint, "token_secret").map(|r| r.to_string())
}

pub(crate) fn enabled_endpoint_names() -> Vec<String> {
    match endpoint_db::list() {
        Ok(eps) => eps
            .into_iter()
            .filter(|e| e.enabled)
            .map(|e| e.name)
            .collect(),
        Err(e) => {
            tracing::warn!(error = %e, "proxmox: enabled endpoint list failed");
            Vec::new()
        }
    }
}

fn resolve_token_secret(name: &str) -> Result<String> {
    let secret_name = token_secret_name(name)?;
    match plugin_toolkit::secrets::get(&secret_name)? {
        Some(s) => Ok(s.expose_secret().clone()),
        None => Err(anyhow::anyhow!(
            "proxmox endpoint '{name}' has no token secret '{secret_name}'; set it with \
             `proxmox.update --name {name} --token-secret <secret>`"
        )),
    }
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct ProxmoxNodesArgs {
    #[arg(long)]
    pub endpoint: String,
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct ProxmoxNodeRow {
    pub node: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<f64>,
}

#[orca_tool(
    id = "01a26423-00fd-7bac-850c-32b3064c8e97",
    description = "List Proxmox cluster nodes for a registered endpoint.",
    domain = "proxmox",
    verb = "nodes",
    execute_gated = false,
    role = "read"
)]
async fn proxmox_nodes(args: ProxmoxNodesArgs, _ctx: &ToolCtx) -> Result<Vec<ProxmoxNodeRow>> {
    let items: Vec<ProxmoxNodeRow> =
        api::call("proxmox.get_index_nodes", &args.endpoint, json!({}))
            .map_err(|e| anyhow::anyhow!("proxmox.nodes: {e}"))?;
    Ok(items)
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct ProxmoxNodeDetailArgs {
    #[arg(long)]
    pub endpoint: String,
    #[arg(long)]
    pub node: String,
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct ProxmoxGuestRow {
    pub vmid: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime: Option<i64>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProxmoxNodeDetailOutput {
    pub node: String,
    pub vms: Vec<ProxmoxGuestRow>,
    pub containers: Vec<ProxmoxGuestRow>,
}

#[orca_tool(
    id = "01a26423-00fd-7974-ae57-6341388178a7",
    description = "List VMs + containers on one node of a registered Proxmox endpoint.",
    domain = "proxmox",
    verb = "node_detail",
    execute_gated = false,
    role = "read"
)]
async fn proxmox_node_detail(
    args: ProxmoxNodeDetailArgs,
    _ctx: &ToolCtx,
) -> Result<ProxmoxNodeDetailOutput> {
    let node = json!({ "node": args.node });
    let vms: Vec<ProxmoxGuestRow> = api::call(
        "proxmox.get_vmlist_nodes_node_qemu",
        &args.endpoint,
        node.clone(),
    )
    .map_err(|e| anyhow::anyhow!("proxmox.node_detail vms: {e}"))?;
    let containers: Vec<ProxmoxGuestRow> =
        api::call("proxmox.get_vmlist_nodes_node_lxc", &args.endpoint, node)
            .map_err(|e| anyhow::anyhow!("proxmox.node_detail containers: {e}"))?;
    Ok(ProxmoxNodeDetailOutput {
        node: args.node,
        vms,
        containers,
    })
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct ProxmoxActionArgs {
    #[arg(long)]
    pub endpoint: String,
    #[arg(long)]
    pub node: String,
    /// QEMU VM id.
    #[arg(long)]
    pub vmid: Option<u64>,
    /// LXC container id.
    #[arg(long)]
    pub ctid: Option<u64>,
    /// `start` | `stop` | `shutdown` | `reboot`.
    #[arg(long)]
    pub action: String,
}

#[orca_tool(
    id = "01a26423-00fd-7873-a8e3-8e6bba85c5e7",
    description = "[MUTATES STATE] Run a lifecycle action against one VM (`vmid`) or container (`ctid`) on the named node.",
    domain = "proxmox",
    verb = "action",
    role = "admin",
    reaches = [
        "proxmox.post_vm_start_nodes_node_qemu_vmid_status_start",
        "proxmox.post_vm_stop_nodes_node_qemu_vmid_status_stop",
        "proxmox.post_vm_shutdown_nodes_node_qemu_vmid_status_shutdown",
        "proxmox.post_vm_reboot_nodes_node_qemu_vmid_status_reboot",
        "proxmox.post_vm_start_nodes_node_lxc_vmid_status_start",
        "proxmox.post_vm_stop_nodes_node_lxc_vmid_status_stop",
        "proxmox.post_vm_shutdown_nodes_node_lxc_vmid_status_shutdown",
        "proxmox.post_vm_reboot_nodes_node_lxc_vmid_status_reboot"
    ]
)]
pub(crate) async fn proxmox_action(
    args: ProxmoxActionArgs,
    ctx: &ToolCtx,
) -> Result<ProxmoxActionResult> {
    plugin_toolkit::authz::require_admin("proxmox.action", ctx)?;
    if args.vmid.is_some() && args.ctid.is_some() {
        bail!("set either `vmid` or `ctid`, not both");
    }
    let action: crate::ProxmoxAction = args.action.parse()?;
    let (vmid, is_lxc) = match (args.vmid, args.ctid) {
        (Some(v), None) => (v, false),
        (None, Some(c)) => (c, true),
        _ => bail!("`vmid` or `ctid` required"),
    };
    let kind = if is_lxc {
        crate::GuestKind::Lxc
    } else {
        crate::GuestKind::Qemu
    };
    let upid = crate::run_lifecycle(&args.endpoint, &args.node, kind, vmid, action)?;
    Ok(ProxmoxActionResult {
        node: args.node,
        vmid,
        action: action.as_str().to_string(),
        upid: Some(upid),
        status: 200,
    })
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct ProxmoxHostLogsArgs {
    #[arg(long)]
    pub endpoint: String,
    /// Proxmox node hostname (cluster member, e.g. the `node` field from
    /// `proxmox.nodes`).
    #[arg(long)]
    pub node: String,
    /// Cap on lines returned from the tail. Recommended for interactive
    /// callers — Proxmox can return a lot.
    #[arg(long)]
    pub lastentries: Option<u32>,
    /// Unix timestamp lower bound.
    #[arg(long)]
    pub since: Option<u64>,
    /// Unix timestamp upper bound.
    #[arg(long)]
    pub until: Option<u64>,
    /// Filter to one systemd unit / service name.
    #[arg(long)]
    pub service: Option<String>,
}

#[orca_tool(
    id = "01a26423-00fd-781d-9291-79ef0c844e09",
    description = "Pull the systemd journal for one Proxmox node. Mirrors `journalctl` over the HTTPS API — no SSH, no on-host shell. Used by operators today and by the LXC breaker once the API adapter takes over.",
    domain = "proxmox",
    verb = "host_logs",
    execute_gated = false,
    role = "admin"
)]
async fn proxmox_host_logs(
    args: ProxmoxHostLogsArgs,
    _ctx: &ToolCtx,
) -> Result<crate::responses::JournalResponse> {
    let q = crate::responses::JournalQuery {
        since: args.since,
        until: args.until,
        lastentries: args.lastentries,
        service: args.service,
    };
    Ok(crate::fetch_journal(&args.endpoint, &args.node, q)?)
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct ProxmoxClusterNode {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub online: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local: Option<bool>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct ProxmoxClusterStatusOutput {
    /// Cluster name. `null` when the endpoint is a standalone host
    /// without corosync clustering configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quorate: Option<bool>,
    pub nodes: Vec<ProxmoxClusterNode>,
}

impl From<crate::cluster::ClusterStatus> for ProxmoxClusterStatusOutput {
    fn from(s: crate::cluster::ClusterStatus) -> Self {
        Self {
            name: s.name,
            quorate: s.quorate,
            nodes: s
                .nodes
                .into_iter()
                .map(|n| ProxmoxClusterNode {
                    name: n.name,
                    ip: n.ip,
                    online: n.online,
                    node_id: n.node_id,
                    local: n.local,
                })
                .collect(),
        }
    }
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct ProxmoxClusterStatusArgs {
    #[arg(long)]
    pub endpoint: String,
}

#[orca_tool(
    id = "01a26423-00fd-7536-a047-235a0bf7d1fa",
    description = "Report cluster name, quorum, and node membership for one registered Proxmox endpoint. Returns `name: null` for standalone hosts.",
    domain = "proxmox",
    verb = "cluster_status",
    execute_gated = false,
    role = "read"
)]
async fn proxmox_cluster_status(
    args: ProxmoxClusterStatusArgs,
    _ctx: &ToolCtx,
) -> Result<ProxmoxClusterStatusOutput> {
    let status = crate::cluster::fetch_cluster_status(&args.endpoint)?;
    Ok(status.into())
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct ProxmoxClusterListArgs {}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct ProxmoxClusterListEntry {
    pub endpoint: String,
    pub status: ProxmoxClusterStatusOutput,
}

#[orca_tool(
    id = "01a26423-00fd-73fe-9391-5211fe086b23",
    description = "Walk every enabled Proxmox endpoint and return its cluster status. Endpoints that fail to fetch are skipped with a `warn!` log, mirroring the resilience pattern used by `topology::collect_claims` — a single flaky endpoint must not blank the fleet view.",
    domain = "proxmox",
    verb = "cluster_list",
    execute_gated = false,
    role = "read"
)]
async fn proxmox_cluster_list(
    _args: ProxmoxClusterListArgs,
    _ctx: &ToolCtx,
) -> Result<Vec<ProxmoxClusterListEntry>> {
    Ok(
        for_each_enabled_endpoint("cluster_list", |cfg, ep| async move {
            let status = crate::cluster::fetch_cluster_status(&cfg.endpoint)?;
            Ok(vec![ProxmoxClusterListEntry {
                endpoint: ep.name,
                status: status.into(),
            }])
        })
        .await,
    )
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct ProxmoxListClustersArgs {}

#[orca_tool(
    id = "01a26423-00fd-712d-8927-0c1b1f6c678e",
    description = "Cluster-roster backend op. Walks every enabled endpoint and maps each cluster into the plugin-neutral `ClusterEntry` shape `AggregateClusterRoster` concatenates. Reuses `ProxmoxClusterRoster` so the roster logic lives in one place.",
    domain = "proxmox",
    verb = "list_clusters",
    execute_gated = false,
    role = "read"
)]
async fn proxmox_list_clusters(
    _args: ProxmoxListClustersArgs,
    _ctx: &ToolCtx,
) -> Result<Vec<plugin_toolkit::contract::ClusterEntry>> {
    use plugin_toolkit::contract::ClusterRoster;
    crate::cluster_roster_impl::ProxmoxClusterRoster
        .list_clusters()
        .await
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct ProxmoxCollectClaimsArgs {}

#[orca_tool(
    id = "01a26423-00fd-7dbe-a828-53dfdf49e198",
    description = "Topology-collector backend op. Walks every enabled endpoint's guests and emits a `TopologyClaim` per VM/container, which orca's inference layer matches by MAC to nest guests under their host.",
    domain = "proxmox",
    verb = "collect_claims",
    execute_gated = false,
    role = "read"
)]
async fn proxmox_collect_claims(
    _args: ProxmoxCollectClaimsArgs,
    _ctx: &ToolCtx,
) -> Result<Vec<plugin_toolkit::contract::TopologyClaim>> {
    crate::topology::collect_claims().await
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct ProxmoxGetFactsArgs {}

#[orca_tool(
    id = "01a26423-00fd-72f7-a61c-6d678b7862f3",
    description = "Host-facts backend op. Reports facts about THIS host for its mesh-propagated `system` snapshot — currently the corosync cluster name, read from the PVE API (not the on-disk `corosync.conf`, which core must not parse). Lets any vantage group PVE peers by cluster without the proxmox plugin loaded there. Takes the first cluster with a name across enabled endpoints (the fleet runs one cluster); `None` when standalone.",
    domain = "proxmox",
    verb = "get_facts",
    execute_gated = false,
    role = "read"
)]
async fn proxmox_get_facts(
    _args: ProxmoxGetFactsArgs,
    _ctx: &ToolCtx,
) -> Result<plugin_toolkit::contract::HostFacts> {
    use plugin_toolkit::contract::ClusterRoster;
    let clusters = crate::cluster_roster_impl::ProxmoxClusterRoster
        .list_clusters()
        .await?;
    let cluster = clusters.into_iter().find_map(|c| c.name);
    Ok(plugin_toolkit::contract::HostFacts { cluster })
}

#[cfg(test)]
mod api_root_tests {
    use super::api_root;

    #[test]
    fn appends_api_root_to_bare_host() {
        assert_eq!(
            api_root("https://10.0.0.7:8006"),
            "https://10.0.0.7:8006/api2/json"
        );
    }

    #[test]
    fn trims_trailing_slash_before_appending() {
        assert_eq!(
            api_root("https://host:8006/"),
            "https://host:8006/api2/json"
        );
    }

    #[test]
    fn idempotent_when_suffix_present() {
        assert_eq!(
            api_root("https://host:8006/api2/json"),
            "https://host:8006/api2/json"
        );
    }
}

#[cfg(test)]
mod token_secret_tests {
    use super::resolve_token_secret;

    fn with_secret(value: Option<&'static str>) -> anyhow::Result<String> {
        plugin_toolkit::capsink::with_cap_sink(
            Box::new(move |cap: &str, raw: &str| {
                assert_eq!(cap, "secret.op");
                let op: serde_json::Value = serde_json::from_str(raw).unwrap();
                assert_eq!(op["op"], "get");
                assert_eq!(op["name"], "proxmox.pve.token_secret");
                Ok(serde_json::to_string(&plugin_toolkit::abi::SecretReply {
                    value: value.map(str::to_string),
                    found: value.is_some(),
                })
                .unwrap())
            }),
            || resolve_token_secret("pve"),
        )
    }

    #[test]
    fn resolves_from_the_name_core_auth_reads() {
        assert_eq!(with_secret(Some("s3cret")).unwrap(), "s3cret");
    }

    #[test]
    fn update_takes_token_secret_and_stores_it_in_the_secrets_domain() {
        use plugin_toolkit::clap::{self, Args, FromArgMatches};
        let m = super::ProxmoxUpdateArgs::augment_args(clap::Command::new("x"))
            .try_get_matches_from(["x", "--name", "pve", "--token-secret", "s3cret"])
            .unwrap();
        let args = super::ProxmoxUpdateArgs::from_arg_matches(&m).unwrap();
        assert_eq!(args.token_secret.as_deref(), Some("s3cret"));
        let row = super::ProxmoxEndpoint {
            name: "pve".into(),
            token_id: "orca@pve!t".into(),
            token_secret: "s3cret".into(),
            insecure: false,
            bind_roots: None,
            routes: Default::default(),
            enabled: true,
        };
        let sets = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = sets.clone();
        plugin_toolkit::capsink::with_cap_sink(
            Box::new(move |cap: &str, raw: &str| {
                assert_eq!(cap, "secret.op");
                let op: serde_json::Value = serde_json::from_str(raw).unwrap();
                log.lock()
                    .unwrap()
                    .push((op["op"].clone(), op["name"].clone()));
                Ok(serde_json::to_string(&plugin_toolkit::abi::SecretReply::default()).unwrap())
            }),
            || super::endpoint_db::store_secrets(&row),
        )
        .unwrap();
        assert_eq!(
            *sets.lock().unwrap(),
            vec![(
                serde_json::json!("set"),
                serde_json::json!("proxmox.pve.token_secret")
            )]
        );
    }

    #[test]
    fn update_refuses_blank_or_unsafe_bind_roots_before_storing() {
        use plugin_toolkit::clap::{self, Args, FromArgMatches};
        let parse = |v: &str| {
            super::ProxmoxUpdateArgs::augment_args(clap::Command::new("x"))
                .try_get_matches_from(["x", "--name", "pve", "--bind-roots", v])
                .map_err(|e| e.to_string())
                .and_then(|m| {
                    super::ProxmoxUpdateArgs::from_arg_matches(&m).map_err(|e| e.to_string())
                })
        };
        for bad in ["", " ", ",", " , ", "relative", "/srv,/etc", "/srv/../etc"] {
            assert!(parse(bad).is_err(), "cli {bad:?}");
            let json = serde_json::json!({ "name": "pve", "bindRoots": bad });
            assert!(
                serde_json::from_value::<super::ProxmoxUpdateArgs>(json).is_err(),
                "json {bad:?}"
            );
        }
        let args = parse("/srv/data, /mnt/media").unwrap();
        assert_eq!(
            args.bind_roots.map(|r| r.to_string()).as_deref(),
            Some("/srv/data,/mnt/media")
        );
    }

    fn row(roots: Option<&str>) -> super::ProxmoxEndpoint {
        super::ProxmoxEndpoint {
            name: "pve".into(),
            token_id: "orca@pve!t".into(),
            token_secret: String::new(),
            insecure: false,
            bind_roots: roots.map(str::to_string),
            routes: Default::default(),
            enabled: true,
        }
    }

    #[test]
    fn update_audits_then_restores_the_row_when_secrets_fail() {
        use std::sync::Mutex;
        let writes = Mutex::new(Vec::new());
        let audited = Mutex::new(false);
        let (new, old) = (row(Some("/srv")), row(None));
        let e = super::commit_update(
            &new,
            &old,
            |_| Ok(Some(row(Some("/srv")))),
            |r| {
                writes.lock().unwrap().push(r.bind_roots.clone());
                Ok(true)
            },
            |_| Err(anyhow::anyhow!("secret store down")),
            || *audited.lock().unwrap() = true,
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("restored"), "{e:#}");
        assert!(*audited.lock().unwrap());
        assert_eq!(
            *writes.lock().unwrap(),
            vec![Some("/srv".to_string()), None]
        );
    }

    #[test]
    fn a_row_changed_since_the_write_is_not_rolled_back() {
        use std::sync::Mutex;
        let writes = Mutex::new(Vec::new());
        let e = super::commit_update(
            &row(Some("/srv")),
            &row(None),
            |_| Ok(Some(row(Some("/other")))),
            |r| {
                writes.lock().unwrap().push(r.bind_roots.clone());
                Ok(true)
            },
            |_| Err(anyhow::anyhow!("secret store down")),
            || {},
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("left as is"), "{e:#}");
        assert_eq!(*writes.lock().unwrap(), vec![Some("/srv".to_string())]);
    }

    #[test]
    fn create_rollback_removes_only_the_row_it_wrote() {
        let removed = std::cell::Cell::new(false);
        let e = super::undo_if_unchanged(
            anyhow::anyhow!("secret store down"),
            &row(None),
            |_| Ok(Some(row(None))),
            |_| {
                removed.set(true);
                Ok(())
            },
            "removed the half-created endpoint",
        );
        assert!(
            removed.get() && format!("{e:#}").contains("removed"),
            "{e:#}"
        );
        let removed = std::cell::Cell::new(false);
        super::undo_if_unchanged(
            anyhow::anyhow!("x"),
            &row(None),
            |_| Ok(None),
            |_| {
                removed.set(true);
                Ok(())
            },
            "removed",
        );
        assert!(!removed.get());
    }

    #[test]
    fn update_refuses_set_and_clear_of_bind_roots_together() {
        let args = super::ProxmoxUpdateArgs {
            name: "pve".into(),
            bind_roots: Some(super::BindRoots::parse("/srv").unwrap()),
            clear_bind_roots: true,
            ..Default::default()
        };
        let ctx = plugin_toolkit::contract::ToolCtx::new(std::sync::Arc::new(
            plugin_toolkit::contract::config::Config::sandboxed(),
        ));
        let e = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(super::proxmox_update(args, &ctx))
            .err()
            .unwrap();
        assert!(e.to_string().contains("not both"), "{e}");
    }

    #[test]
    fn clear_bind_roots_parses_and_conflicts_with_a_value() {
        use plugin_toolkit::clap::{self, Args, FromArgMatches};
        let cmd = || super::ProxmoxUpdateArgs::augment_args(clap::Command::new("x"));
        let m = cmd()
            .try_get_matches_from(["x", "--name", "pve", "--clear-bind-roots"])
            .unwrap();
        assert!(
            super::ProxmoxUpdateArgs::from_arg_matches(&m)
                .unwrap()
                .clear_bind_roots
        );
        assert!(
            cmd()
                .try_get_matches_from([
                    "x",
                    "--name",
                    "pve",
                    "--clear-bind-roots",
                    "--bind-roots",
                    "/srv"
                ])
                .is_err()
        );
    }

    #[test]
    fn missing_secret_names_the_update_command() {
        let err = with_secret(None).unwrap_err().to_string();
        assert!(
            err.contains("proxmox.update --name pve --token-secret"),
            "{err}"
        );
    }
}
