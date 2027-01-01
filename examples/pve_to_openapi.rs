#[path = "../spec-tools/from_pve.rs"]
mod from_pve;

use std::path::PathBuf;

fn main() -> anyhow::Result<()> {
    let path: PathBuf = std::env::args()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("usage: pve_to_openapi <apidoc.js>"))?
        .into();
    let raw = std::fs::read_to_string(&path)?;
    let spec = from_pve::parse_str(&raw)?;
    eprintln!("pve_to_openapi: paths={}", spec.paths.paths.len());
    let out = serde_json::to_string_pretty(&spec)?;
    println!("{out}");
    Ok(())
}
