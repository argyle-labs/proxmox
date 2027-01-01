plugin_toolkit::instrument::bootstrap!();
use plugin_toolkit::plugin::PluginServer;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    let mut plugin = PluginServer::named("proxmox", plugin_toolkit::plugin_version!())
        .instance_config::<proxmox::endpoints::ProxmoxInstance>()
        .topology(proxmox::topology::ProxmoxTopology)
        .host_facts(proxmox::cluster_roster_impl::ProxmoxHostFacts)
        .unit(proxmox::unit_provider::ProxmoxUnitProvider::new())
        .diagnostics(proxmox::diagnostics::ProxmoxDiagnostics)
        .guest_exec(proxmox::guest_exec::ProxmoxGuestExec)
        .backend(
            proxmox::guest_mount::guest_mount_backend_def(),
            Box::new(proxmox::guest_mount::dispatch),
        );
    for def in proxmox::backup::backend_defs() {
        plugin = plugin.backend(def, Box::new(proxmox::backup::dispatch));
    }
    for def in proxmox::deploy::backend_defs() {
        plugin = plugin.backend(def, Box::new(proxmox::deploy::dispatch));
    }
    plugin.serve()
}
