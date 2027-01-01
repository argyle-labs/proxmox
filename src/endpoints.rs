use anyhow::{Result, anyhow};
use plugin_toolkit::contract::config::OrcaEnv;
use plugin_toolkit::instances::{InstanceConfig, PluginInstance, instances};
use plugin_toolkit::prelude::orca;
use plugin_toolkit::tool_manifest::minimal_ctx;

use crate::Config;
use crate::deploy::DeployTargetSpec;

#[orca::object(verbatim, no_default)]
pub struct ProxmoxInstance {
    pub base_url: String,
    pub token_id: String,
    #[orca(default)]
    pub insecure: bool,
    pub bind_roots: Option<String>,
    #[orca(default)]
    pub deploy_targets: Vec<DeployTargetSpec>,
}

impl InstanceConfig for ProxmoxInstance {
    const PLUGIN: &'static str = "proxmox";
}

#[derive(Debug, Clone)]
pub struct ProxmoxEndpoint {
    pub name: String,
    pub base_url: String,
    pub token_id: String,
    pub insecure: bool,
    pub bind_roots: Option<String>,
    pub deploy_targets: Vec<DeployTargetSpec>,
    pub enabled: bool,
    pub token_secret: Option<String>,
}

impl From<PluginInstance<ProxmoxInstance>> for ProxmoxEndpoint {
    fn from(i: PluginInstance<ProxmoxInstance>) -> Self {
        Self {
            token_secret: i.secrets.get("token_secret").map(|d| d.path.to_string()),
            name: i.name,
            base_url: i.config.base_url,
            token_id: i.config.token_id,
            insecure: i.config.insecure,
            bind_roots: i.config.bind_roots,
            deploy_targets: i.config.deploy_targets,
            enabled: i.enabled,
        }
    }
}

pub mod endpoint_db {
    use super::*;

    pub fn list() -> Result<Vec<ProxmoxEndpoint>> {
        let mut ctx = minimal_ctx(OrcaEnv::default());
        ctx.set_plugin_principal(ProxmoxInstance::PLUGIN);
        Ok(instances::<ProxmoxInstance>(&ctx)?
            .into_iter()
            .map(ProxmoxEndpoint::from)
            .collect())
    }

    pub fn get(name: &str) -> Result<Option<ProxmoxEndpoint>> {
        Ok(list()?.into_iter().find(|e| e.name == name))
    }

    pub fn require(name: &str) -> Result<ProxmoxEndpoint> {
        get(name)?.ok_or_else(|| anyhow!("no proxmox instance `{name}`"))
    }
}

pub(crate) fn config_of(row: &ProxmoxEndpoint) -> Result<Config> {
    let secret_ref = row.token_secret.as_deref().ok_or_else(|| {
        anyhow!(
            "proxmox instance `{}` has no `token_secret` secret",
            row.name
        )
    })?;
    let secret = plugin_toolkit::secrets::get_required(secret_ref)?;
    Ok(Config::new(
        api_root(&row.base_url),
        row.token_id.clone(),
        secret.expose_secret().clone(),
    )
    .insecure(row.insecure)
    .endpoint(row.name.clone()))
}

pub(crate) fn config(name: &str) -> Result<Config> {
    config_of(&endpoint_db::require(name)?)
}

pub(crate) async fn resolve_config(name: &str) -> Result<Config> {
    config(name)
}

fn api_root(base: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    if trimmed.ends_with("/api2/json") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/api2/json")
    }
}

#[orca::object(partial_eq, verbatim)]
pub struct EndpointFailure {
    #[orca(skip_if = "Option::is_none")]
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
            tracing::warn!(op, error = %e, "proxmox fan-out: instance list failed");
            out.failures.push(EndpointFailure {
                endpoint: None,
                error: format!("instance list: {e:#}"),
            });
            return out;
        }
    };
    for ep in endpoints.into_iter().filter(|e| e.enabled) {
        out.attempted += 1;
        let name = ep.name.clone();
        let result = match config_of(&ep) {
            Ok(cfg) => work(cfg, ep).await,
            Err(e) => Err(e),
        };
        match result {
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

pub(crate) fn enabled_endpoint_names() -> Vec<String> {
    match endpoint_db::list() {
        Ok(eps) => eps
            .into_iter()
            .filter(|e| e.enabled)
            .map(|e| e.name)
            .collect(),
        Err(e) => {
            tracing::warn!(error = %e, "proxmox: instance list failed");
            Vec::new()
        }
    }
}
