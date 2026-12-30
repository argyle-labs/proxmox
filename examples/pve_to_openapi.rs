//! Convert a Proxmox VE `apidoc.js` (or `apidoc.json`) into an OpenAPI 3.x
//! spec and print it to stdout — the Proxmox-specific spec-refresh step.
//!
//! Proxmox ships its API description as `apidoc.js` (a JS `apidoc` tree), not
//! OpenAPI. This example walks that dialect and emits an `openapiv3` document.
//! It is Proxmox-only, so it lives with the proxmox plugin — not in orca's
//! generic `openapi` crate. The generic normalize → progenitor pass runs at
//! build time in `build.rs` (`plugin_toolkit_build::openapi::generate_all`),
//! so this tool only needs to parse and serialize.
//!
//! The output keeps only the paths in `specs/client_paths.txt` (the ones the
//! plugin's seams call) and marks every operation `x-orca-no-tool`, so the
//! table is a private client and registers no operations.
//!
//! Refresh the vendored spec:
//!   cargo run --example pve_to_openapi -- path/to/apidoc.js > specs/proxmox.openapi.json

#[path = "../spec-tools/from_pve.rs"]
mod from_pve;

use std::path::PathBuf;

fn main() -> anyhow::Result<()> {
    let path: PathBuf = std::env::args()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("usage: pve_to_openapi <apidoc.js>"))?
        .into();
    let raw = std::fs::read_to_string(&path)?;
    let mut spec = from_pve::parse_str(&raw)?;
    let client_paths = include_str!("../specs/client_paths.txt");
    let keep: Vec<&str> = client_paths.split_whitespace().collect();
    spec.paths
        .paths
        .retain(|path, _| keep.contains(&path.as_str()));
    for item in spec.paths.paths.values_mut() {
        if let openapiv3::ReferenceOr::Item(item) = item {
            for op in [
                &mut item.get,
                &mut item.put,
                &mut item.post,
                &mut item.delete,
                &mut item.patch,
            ]
            .into_iter()
            .flatten()
            {
                op.extensions
                    .insert("x-orca-no-tool".to_string(), serde_json::Value::Bool(true));
            }
        }
    }
    eprintln!("pve_to_openapi: paths={}", spec.paths.paths.len());
    let out = serde_json::to_string_pretty(&spec)?;
    println!("{out}");
    Ok(())
}
