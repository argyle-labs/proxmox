use plugin_toolkit::prelude::*;

use crate::Config;

#[endpoint_resource(plugin = "proxmox", skip = "list,detail,create,update,delete")]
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

#[orca_struct(partial_eq, verbatim)]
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
            "proxmox endpoint '{name}' has no token secret '{secret_name}'; store the token \
             secret under that name in the endpoint's config"
        )),
    }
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
    fn missing_secret_names_the_secret() {
        let err = with_secret(None).unwrap_err().to_string();
        assert!(err.contains("proxmox.pve.token_secret"), "{err}");
    }
}
