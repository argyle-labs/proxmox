plugin_toolkit::instrument::bootstrap!();

use plugin_toolkit::abi::BackendDef;
use plugin_toolkit::contract::ClusterRoster;
use plugin_toolkit::contract::cluster_roster::ROSTER_OP;
use plugin_toolkit::contract::diagnostics::DiagnosticsProvider;
use plugin_toolkit::contract::guest_exec::GuestExec;
use plugin_toolkit::contract::unit::UnitProvider;
use plugin_toolkit::plugin::Plugin;
use plugin_toolkit::serde_json::Value;

type Dispatcher = Box<dyn Fn(&str, Value) -> Option<Result<Value, Value>>>;

fn route<F>(prefix: String, op: F) -> Dispatcher
where
    F: Fn(&str, Value) -> Result<Value, Value> + 'static,
{
    Box::new(move |tool: &str, args: Value| {
        let rest = tool.strip_prefix(&prefix)?.strip_prefix('.')?;
        Some(op(rest, args))
    })
}

fn main() -> plugin_toolkit::anyhow::Result<()> {
    let mut plugin = Plugin::named("proxmox")
        .api_surface("proxmox", proxmox::API_SURFACE)
        .schema_json(proxmox::deploy::schemas_json())
        .topology(proxmox::topology::ProxmoxTopology)
        .host_facts(proxmox::cluster_roster_impl::ProxmoxHostFacts)
        .backend(
            proxmox::guest_mount::guest_mount_backend_def(),
            Box::new(proxmox::guest_mount::dispatch),
        );

    let roster = proxmox::cluster_roster_impl::ProxmoxClusterRoster;
    let prefix = format!("cluster_roster.__backend.{}", roster.name());
    plugin = plugin.backend(
        BackendDef {
            domain: "cluster_roster".to_string(),
            name: roster.name().to_string(),
            invoke_prefix: prefix.clone(),
            ..Default::default()
        },
        route(prefix, move |op, _args| match op {
            ROSTER_OP => plugin_toolkit::reactor::block_on(roster.list_clusters())
                .and_then(|clusters| {
                    plugin_toolkit::serde_json::to_value(clusters).map_err(Into::into)
                })
                .map_err(|e| Value::String(format!("{e:#}"))),
            other => Err(Value::String(format!("unknown cluster_roster op: {other}"))),
        }),
    );

    let unit = proxmox::unit_provider::ProxmoxUnitProvider::new();
    let prefix = format!("unit.__backend.{}", unit.name());
    let def = BackendDef {
        reaches: proxmox::unit_provider::reaches(),
        ..plugin_toolkit::backend_def::unit_backend_def(&unit, &prefix)
    };
    plugin = plugin.backend(
        def,
        route(prefix, move |op, args| {
            plugin_toolkit::reactor::block_on(plugin_toolkit::contract::unit::dispatch_op(
                &unit, op, args,
            ))
        }),
    );

    let diagnostics = proxmox::diagnostics::ProxmoxDiagnostics;
    let prefix = format!("diagnostics.__backend.{}", diagnostics.name());
    plugin =
        plugin.backend(
            BackendDef {
                domain: "diagnostics".to_string(),
                name: diagnostics.name().to_string(),
                invoke_prefix: prefix.clone(),
                reaches: proxmox::diagnostics::REACHES.map(String::from).to_vec(),
                ..Default::default()
            },
            route(prefix, move |op, args| {
                plugin_toolkit::reactor::block_on(
                    plugin_toolkit::contract::diagnostics::dispatch_op(&diagnostics, op, args),
                )
            }),
        );

    let guest_exec = proxmox::guest_exec::ProxmoxGuestExec;
    let prefix = format!("guest_exec.__backend.{}", guest_exec.name());
    plugin =
        plugin.backend(
            BackendDef {
                domain: "guest_exec".to_string(),
                name: guest_exec.name().to_string(),
                invoke_prefix: prefix.clone(),
                reaches: proxmox::guest_exec::REACHES.map(String::from).to_vec(),
                ..Default::default()
            },
            route(prefix, move |op, args| {
                plugin_toolkit::reactor::block_on(
                    plugin_toolkit::contract::guest_exec::dispatch_op(&guest_exec, op, args),
                )
            }),
        );

    // Config-backup KINDs (`proxmox.__backup_*.*`) — dynamic set, shared router.
    for def in proxmox::backup::backend_defs() {
        plugin = plugin.backend(def, Box::new(proxmox::backup::dispatch));
    }
    // Generic deploy-target rows (`proxmox.__deploy.{endpoint}/{kind}.*`) — one
    // def per configured row, shared router keyed by the row id.
    for def in proxmox::deploy::backend_defs() {
        plugin = plugin.backend(def, Box::new(proxmox::deploy::dispatch));
    }

    plugin.serve()
}
