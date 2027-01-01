use std::sync::OnceLock;

use anyhow::{Context, Result, anyhow};
use plugin_toolkit::serde_json::{Map, Value};

struct Op {
    tool: String,
    method: String,
    path: String,
    segments: Vec<String>,
    types: Vec<(String, String)>,
    params: Vec<(String, String)>,
    form: bool,
}

fn ops() -> &'static [Op] {
    static OPS: OnceLock<Vec<Op>> = OnceLock::new();
    OPS.get_or_init(|| {
        let surface: Value =
            plugin_toolkit::serde_json::from_slice(crate::API_SURFACE).unwrap_or_default();
        surface["ops"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|o| {
                Some(Op {
                    tool: o["tool"].as_str()?.to_string(),
                    method: o["method"].as_str()?.to_ascii_uppercase(),
                    path: o["path"].as_str()?.to_string(),
                    segments: split(o["path"].as_str()?),
                    params: o["params"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|p| {
                            Some((
                                p["name"].as_str()?.to_string(),
                                p["in"].as_str()?.to_string(),
                            ))
                        })
                        .collect(),
                    form: o["body"]["content_type"]
                        .as_str()
                        .is_some_and(|c| c.contains("form")),
                    types: o["params"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|p| {
                            Some((
                                p["name"].as_str()?.to_string(),
                                p["schema"]["type"].as_str()?.to_string(),
                            ))
                        })
                        .collect(),
                })
            })
            .collect()
    })
}

fn split(path: &str) -> Vec<String> {
    path.trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn typed(op: &Op, name: &str, raw: &str) -> Value {
    let ty = op
        .types
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, t)| t.as_str());
    match ty {
        Some("integer") => raw.parse::<i64>().map_or_else(|_| raw.into(), Value::from),
        Some("number") => raw.parse::<f64>().map_or_else(|_| raw.into(), Value::from),
        Some("boolean") => match raw {
            "1" | "true" => Value::Bool(true),
            "0" | "false" => Value::Bool(false),
            _ => raw.into(),
        },
        _ => raw.into(),
    }
}

fn decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = bytes
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (bytes[i], hex) {
            (b'%', Some(b)) => {
                out.push(b);
                i += 3;
            }
            (b, _) => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn find(method: &str, path: &str) -> Result<(&'static Op, Map<String, Value>)> {
    let (route, query) = path.split_once('?').unwrap_or((path, ""));
    let segments = split(route);
    let op = ops()
        .iter()
        .filter(|o| o.method == method && o.segments.len() == segments.len())
        .filter_map(|o| {
            let mut literal = 0;
            for (t, s) in o.segments.iter().zip(&segments) {
                if t.starts_with('{') {
                    continue;
                }
                if t != s {
                    return None;
                }
                literal += 1;
            }
            Some((literal, o))
        })
        .max_by_key(|(literal, _)| *literal)
        .map(|(_, o)| o)
        .ok_or_else(|| anyhow!("no proxmox api op for {method} {route}"))?;
    let mut args = Map::new();
    for (t, s) in op.segments.iter().zip(&segments) {
        if let Some(name) = t.strip_prefix('{').and_then(|t| t.strip_suffix('}')) {
            args.insert(name.to_string(), typed(op, name, &decode(s)));
        }
    }
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let k = decode(k);
        let v = decode(v);
        args.insert(k.clone(), typed(op, &k, &v));
    }
    Ok((op, args))
}

#[cfg(test)]
pub(crate) fn resolve(method: &str, path: &str) -> Result<(String, Value)> {
    let (op, args) = find(method, path)?;
    Ok((op.tool.clone(), Value::Object(args)))
}

pub(crate) fn get(endpoint: &str, path: &str) -> Result<Value> {
    send("GET", endpoint, path, &[])
}

pub(crate) fn send(
    method: &str,
    endpoint: &str,
    path: &str,
    body: &[(String, String)],
) -> Result<Value> {
    let (op, mut args) = find(method, path)?;
    if !body.is_empty() {
        let body: Map<String, Value> = body
            .iter()
            .map(|(k, v)| (k.clone(), Value::from(v.as_str())))
            .collect();
        args.insert("body".into(), Value::Object(body));
    }
    call(&op.tool, endpoint, Value::Object(args)).with_context(|| format!("{method} {path}"))
}

fn wire(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => u8::from(*b).to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn push(out: &mut Vec<(String, String)>, key: &str, v: &Value) {
    match v {
        Value::Array(items) => out.extend(items.iter().map(|i| (key.to_string(), wire(i)))),
        other => out.push((key.to_string(), wire(other))),
    }
}

struct Request {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    body: Map<String, Value>,
    form: bool,
}

fn request(op_name: &str, args: Value) -> Result<Request> {
    let op = ops()
        .iter()
        .find(|o| o.tool == op_name)
        .ok_or_else(|| anyhow!("unknown proxmox api op `{op_name}`"))?;
    let mut args = match args {
        Value::Object(m) => m,
        Value::Null => Map::new(),
        other => return Err(anyhow!("{op_name}: args must be an object, got {other}")),
    };
    let mut body = match args.remove("body") {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };
    let mut path = op.path.clone();
    let mut query = Vec::new();
    for (k, v) in args.into_iter().filter(|(_, v)| !v.is_null()) {
        let location = op
            .params
            .iter()
            .find(|(n, _)| *n == k)
            .map(|(_, l)| l.as_str());
        match location {
            Some("path") => {
                path = path.replace(
                    &format!("{{{k}}}"),
                    &plugin_toolkit::utils::url::encode(&wire(&v)),
                );
            }
            Some("body") => {
                body.insert(k, v);
            }
            _ => push(&mut query, &k, &v),
        }
    }
    if path.contains('{') {
        return Err(anyhow!("{op_name}: unfilled path `{path}`"));
    }
    Ok(Request {
        method: op.method.clone(),
        path,
        query,
        body,
        form: op.form || !matches!(op.method.as_str(), "GET" | "DELETE"),
    })
}

#[cfg(test)]
pub fn call<T: serde::de::DeserializeOwned>(op: &str, endpoint: &str, args: Value) -> Result<T> {
    request(op, args.clone())?;
    plugin_toolkit::api::call(op, endpoint, args)
}

#[cfg(not(test))]
pub fn call<T: serde::de::DeserializeOwned>(op: &str, endpoint: &str, args: Value) -> Result<T> {
    let req = request(op, args)?;
    let cfg = crate::endpoints::config(endpoint)?;
    let http = cfg.build_reqwest_client()?;
    let mut url = format!("{}{}", cfg.base_url, req.path);
    if !req.query.is_empty() {
        url = format!(
            "{url}?{}",
            plugin_toolkit::utils::url::query_string(&req.query)
        );
    }
    let mut builder = match req.method.as_str() {
        "GET" => http.get(&url),
        "POST" => http.post(&url),
        "PUT" => http.put(&url),
        "DELETE" => http.delete(&url),
        other => return Err(anyhow!("{op}: unsupported method {other}")),
    };
    if !req.body.is_empty() {
        let mut pairs = Vec::new();
        for (k, v) in &req.body {
            push(&mut pairs, k, v);
        }
        builder = if req.form {
            builder
                .header(
                    "content-type",
                    plugin_toolkit::reqwest::header::HeaderValue::from_static(
                        "application/x-www-form-urlencoded",
                    ),
                )
                .body(plugin_toolkit::utils::url::query_string(&pairs))
        } else {
            builder
                .header(
                    "content-type",
                    plugin_toolkit::reqwest::header::HeaderValue::from_static("application/json"),
                )
                .body(plugin_toolkit::serde_json::to_vec(&req.body)?)
        };
    }
    let text = plugin_toolkit::reactor::block_on(async move {
        let resp = builder.send().await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        anyhow::Ok((status, text))
    })?;
    let (status, text) = text;
    if !(200..300).contains(&status) {
        return Err(anyhow!("{op}: upstream HTTP {status}: {text}"));
    }
    let value: Value = if text.is_empty() {
        Value::Null
    } else {
        plugin_toolkit::serde_json::from_str(&text)?
    };
    let data = match value {
        Value::Object(mut m) if m.contains_key("data") => m.remove("data").unwrap_or(Value::Null),
        other => other,
    };
    plugin_toolkit::serde_json::from_value(data).with_context(|| format!("{op}: decode reply"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_fill_the_path_and_split_query_from_form_body() {
        let req = request(
            "proxmox.post_vzdump_nodes_node_vzdump",
            json!({"node": "thor", "body": {"vmid": "110", "remove": true}}),
        )
        .unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/nodes/thor/vzdump");
        assert!(req.query.is_empty());
        assert!(req.form);
        assert_eq!(req.body["remove"], json!(true));
        let get = request(
            "proxmox.get_node_tasks_nodes_node_tasks",
            json!({"node": "thor", "limit": 5}),
        )
        .unwrap();
        assert_eq!(get.query, vec![("limit".to_string(), "5".to_string())]);
        assert!(!get.form);
        assert!(get.body.is_empty());
    }
    use plugin_toolkit::serde_json::json;

    #[test]
    fn resolves_path_params_and_typed_query() {
        let (op, args) = resolve("GET", "nodes/thor/tasks?typefilter=vzdump&limit=100").unwrap();
        assert_eq!(op, "proxmox.get_node_tasks_nodes_node_tasks");
        assert_eq!(
            args,
            json!({"node": "thor", "typefilter": "vzdump", "limit": 100})
        );
    }

    #[test]
    fn literal_segments_win_over_placeholders() {
        let (op, args) = resolve("GET", "nodes/thor/lxc/110/config").unwrap();
        assert_eq!(op, "proxmox.get_vm_config_nodes_node_lxc_vmid_config");
        assert_eq!(args, json!({"node": "thor", "vmid": 110}));
        let (op, _) = resolve("GET", "cluster/resources?type=vm").unwrap();
        assert_eq!(op, "proxmox.get_resources_cluster_resources");
    }

    #[test]
    fn body_pairs_ride_the_body_param_and_path_segments_decode() {
        let (_, calls) = crate::test_support::record_api_calls(
            |_, _| "null".to_string(),
            || {
                send(
                    "PUT",
                    "pve",
                    "cluster/backup/job%2Da",
                    &[
                        ("enabled".into(), "1".into()),
                        ("schedule".into(), "sun 01:00".into()),
                    ],
                )
            },
        );
        assert_eq!(calls[0].0, "PUT");
        assert_eq!(calls[0].1, "/cluster/backup/job-a");
        assert_eq!(
            calls[0].2,
            json!({"body": {"enabled": "1", "schedule": "sun 01:00"}})
        );
    }

    #[test]
    fn unknown_paths_are_an_error() {
        assert!(resolve("GET", "nope/at/all").is_err());
    }
}
