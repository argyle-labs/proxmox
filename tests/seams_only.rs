use plugin_toolkit::openapi::surface::ApiSurface;
use plugin_toolkit::serde_json::{self, Value};

#[test]
fn the_api_surface_registers_no_operations() {
    let text = std::str::from_utf8(proxmox::API_SURFACE).expect("utf-8 table");
    let surface = ApiSurface::parse(text).expect("api surface parses");
    assert!(surface.endpoint.columns.iter().any(|c| c == "token_id"));
    assert!(!surface.ops.is_empty());
    let public: Vec<&str> = surface
        .ops
        .iter()
        .filter(|op| !op.internal)
        .map(|op| op.tool.as_str())
        .collect();
    assert!(public.is_empty(), "public api-surface ops: {public:?}");
}

#[test]
fn the_plugin_registers_no_tools() {
    let manifest = plugin_toolkit::tool_registry::registered_manifest_json();
    let tools: Vec<Value> = serde_json::from_str(&manifest).expect("manifest is a JSON array");
    let ours: Vec<&str> = tools
        .iter()
        .filter_map(|t| t["name"].as_str())
        .filter(|n| n.starts_with("proxmox."))
        .collect();
    assert!(ours.is_empty(), "registered tools: {ours:?}");
}
