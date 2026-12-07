use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use plugin_toolkit::abi::BackendDef;
use plugin_toolkit::backend_def::backup_kind_backend_def;
use plugin_toolkit::reqwest;
use plugin_toolkit::serde_json::{self, Value, json};

use crate::GuestKind;

pub const PVECONFIG_PREFIX: &str = "proxmox.__backup_pveconfig";
pub const VM_PREFIX: &str = "proxmox.__backup_vm";
pub const LXC_PREFIX: &str = "proxmox.__backup_lxc";
pub const LXC_BIND_PREFIX: &str = "proxmox.__backup_lxcbind";
pub const NODE_STATE_PREFIX: &str = "proxmox.__backup_pvenodestate";

pub const PUT_CLUSTER_OPTIONS_OP: &str = "proxmox.put_set_options_cluster_options";

fn reaching(def: BackendDef, ops: &[&str]) -> BackendDef {
    BackendDef {
        reaches: ops.iter().map(|o| o.to_string()).collect(),
        ..def
    }
}

pub fn backend_defs() -> Vec<BackendDef> {
    vec![
        reaching(
            backup_kind_backend_def("pve-config", PVECONFIG_PREFIX),
            &[PUT_CLUSTER_OPTIONS_OP],
        ),
        reaching(
            backup_kind_backend_def("vm", VM_PREFIX),
            &[config_op(GuestKind::Qemu, "put")],
        ),
        reaching(
            backup_kind_backend_def("lxc", LXC_PREFIX),
            &[config_op(GuestKind::Lxc, "put")],
        ),
        backup_kind_backend_def("lxc-bind", LXC_BIND_PREFIX),
        reaching(
            backup_kind_backend_def("pve-node-state", NODE_STATE_PREFIX),
            &crate::node_state::REACHES,
        ),
    ]
}

pub fn dispatch(
    name: &str,
    args: plugin_toolkit::serde_json::Value,
) -> Option<Result<plugin_toolkit::serde_json::Value, plugin_toolkit::serde_json::Value>> {
    let (kind, op) = match_prefix(name)?;
    let args_json = args.to_string();
    Some(plugin_toolkit::reactor::block_on(async move {
        run(kind, op, &args_json)
            .await
            .map(|s| {
                plugin_toolkit::serde_json::from_str(&s)
                    .unwrap_or(plugin_toolkit::serde_json::Value::String(s))
            })
            .map_err(|e| plugin_toolkit::serde_json::Value::String(e.to_string()))
    }))
}

#[derive(Clone, Copy)]
enum Kind {
    PveConfig,
    Vm,
    Lxc,
    LxcBind,
    NodeState,
}

fn match_prefix(name: &str) -> Option<(Kind, &str)> {
    for (prefix, kind) in [
        (PVECONFIG_PREFIX, Kind::PveConfig),
        (VM_PREFIX, Kind::Vm),
        (LXC_PREFIX, Kind::Lxc),
        (LXC_BIND_PREFIX, Kind::LxcBind),
        (NODE_STATE_PREFIX, Kind::NodeState),
    ] {
        if let Some(op) = name.strip_prefix(prefix).and_then(|s| s.strip_prefix('.')) {
            return Some((kind, op));
        }
    }
    None
}

async fn run(kind: Kind, op: &str, args_json: &str) -> Result<String> {
    match (kind, op) {
        (Kind::PveConfig, "instances") => Ok(json!(["default"]).to_string()),
        (Kind::PveConfig, "layout") => Ok(json!(["cluster", "proxmox", "pve-config"]).to_string()),
        (Kind::PveConfig, "backup") => {
            let (dir, _instance) = decode_backup(args_json)?;
            pveconfig_backup(&dir).await
        }
        (Kind::PveConfig, "restore") => {
            let (dir, _instance) = decode_backup(args_json)?;
            pveconfig_restore(&dir).await
        }

        (Kind::Vm | Kind::Lxc, "instances") => guest_instances(guest_kind(kind)).await,
        (Kind::Vm | Kind::Lxc, "layout") => {
            let instance = decode_instance(args_json)?;
            let class = match kind {
                Kind::Vm => "proxmox-vm",
                _ => "proxmox-lxc",
            };
            Ok(json!(["guests", class, instance]).to_string())
        }
        (Kind::Vm | Kind::Lxc, "backup") => {
            let (dir, instance) = decode_backup(args_json)?;
            guest_backup(guest_kind(kind), &instance, &dir).await
        }
        (Kind::Vm | Kind::Lxc, "restore") => {
            let (dir, instance) = decode_backup(args_json)?;
            guest_restore(guest_kind(kind), &instance, &dir).await
        }

        (Kind::LxcBind, "instances") => Ok(serde_json::to_string(
            &crate::bind_mounts::kind_instances(&crate::bind_mounts::local_plans()),
        )?),
        (Kind::LxcBind, "layout") => {
            let instance = decode_instance(args_json)?;
            Ok(json!(["guests", "proxmox-lxc-bind", instance]).to_string())
        }
        (Kind::LxcBind, "backup") => {
            let (dir, instance) = decode_backup(args_json)?;
            let (plan, _) = crate::bind_mounts::local_plan(&instance).await?;
            let n = crate::bind_mounts::capture(
                &crate::bind_mounts::UnprivilegedTree,
                &plan,
                Path::new(&dir),
            )?;
            Ok(json!({
                "checksum": Value::Null,
                "note": format!("copied {n} file(s) of bind-mount app state for {instance}"),
            })
            .to_string())
        }
        (Kind::LxcBind, "restore") => {
            let (dir, instance) = decode_backup(args_json)?;
            let (plan, endpoint) = crate::bind_mounts::local_plan(&instance).await?;
            crate::bind_mounts::restore(
                &crate::bind_mounts::UnprivilegedTree,
                &plan,
                Path::new(&dir),
                &crate::bind_mounts::restore_check(&endpoint)?,
            )?;
            Ok(Value::Null.to_string())
        }

        (Kind::NodeState, "instances") => Ok(serde_json::to_string(
            &crate::node_state::instances().await,
        )?),
        (Kind::NodeState, "layout") => {
            let instance = decode_instance(args_json)?;
            Ok(json!(["hosts", "proxmox-node-state", instance]).to_string())
        }
        (Kind::NodeState, "backup") => {
            let (dir, instance) = decode_backup(args_json)?;
            Ok(crate::node_state::backup(&dir, &instance)
                .await?
                .to_string())
        }
        (Kind::NodeState, "restore") => {
            let (dir, _instance) = decode_backup(args_json)?;
            Ok(crate::node_state::restore(&dir)?.to_string())
        }

        (_, other) => Err(anyhow!("proxmox backup: unknown op '{other}'")),
    }
}

fn guest_kind(kind: Kind) -> GuestKind {
    match kind {
        Kind::Lxc => GuestKind::Lxc,
        _ => GuestKind::Qemu,
    }
}

fn decode_instance(args_json: &str) -> Result<String> {
    let v: Value = serde_json::from_str(args_json).context("backup: parse instance args")?;
    Ok(v.get("instance")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string())
}

fn decode_backup(args_json: &str) -> Result<(String, String)> {
    let v: Value = serde_json::from_str(args_json).context("backup: parse backup args")?;
    let dir = v
        .get("payload_dir")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("backup: missing payload_dir"))?
        .to_string();
    let instance = v
        .get("instance")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string();
    Ok((dir, instance))
}

async fn guest_instances(kind: GuestKind) -> Result<String> {
    use crate::responses::ResourceType;
    let want = match kind {
        GuestKind::Qemu => ResourceType::Qemu,
        GuestKind::Lxc => ResourceType::Lxc,
    };
    let mut ids = Vec::new();
    for name in crate::tools::enabled_endpoint_names() {
        let items = match crate::responses::cluster_resources(&name, Some("vm")) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(endpoint = %name, error = %e, "backup instances: cluster resources failed");
                continue;
            }
        };
        for r in items {
            if r.type_ != want {
                continue;
            }
            let (Some(node), Some(vmid)) = (r.node, r.vmid) else {
                continue;
            };
            if node.is_empty() || vmid <= 0 {
                continue;
            }
            ids.push(format!("{node}/{vmid}"));
        }
    }
    ids.sort();
    ids.dedup();
    Ok(serde_json::to_string(&ids)?)
}

async fn guest_backup(kind: GuestKind, instance: &str, dir: &str) -> Result<String> {
    let (node, vmid) = parse_instance(instance)?;
    let endpoint = resolve_endpoint_for_node(&node).await?;
    let data = plugin_toolkit::api::call::<Value>(
        config_op(kind, "get"),
        &endpoint,
        json!({ "node": node, "vmid": vmid }),
    )
    .with_context(|| format!("backup: fetch config for {instance}"))?;
    let keys = data.as_object().map(|m| m.len()).unwrap_or(0);
    let sum = write_json(dir, "config.json", &data)?;
    Ok(json!({
        "checksum": format!("sha256:{sum}"),
        "note": format!("captured {} config keys for {}/{}/{}", keys, node, kind.as_str(), vmid),
    })
    .to_string())
}

async fn guest_restore(kind: GuestKind, instance: &str, dir: &str) -> Result<String> {
    let (node, vmid) = parse_instance(instance)?;
    let data = read_json(dir, "config.json")?;
    let obj = data
        .as_object()
        .ok_or_else(|| anyhow!("restore: config.json is not an object"))?;

    let plan = restore_plan(kind, vmid, obj)?;
    let args = json!({ "node": node, "vmid": vmid, "body": plan.body });

    let endpoint = resolve_endpoint_for_node(&node).await?;
    plugin_toolkit::api::call::<Value>(config_op(kind, "put"), &endpoint, args)
        .with_context(|| format!("restore: put config for {instance}"))?;
    Ok(json!({
        "omitted": plan.omitted.iter().map(|(k, why)| format!("{k}: {why}")).collect::<Vec<_>>(),
        "resetRequired": plan.reset_required,
    })
    .to_string())
}

const PVECONFIG_CAPTURES: &[(&str, &str)] = &[
    ("storage", "storage.json"),
    ("access/users", "users.json"),
    ("access/acl", "acl.json"),
    ("cluster/options", "datacenter.json"),
];

async fn pveconfig_backup(dir: &str) -> Result<String> {
    let endpoint = first_enabled_endpoint()
        .await
        .context("pve-config backup: no reachable endpoint")?;
    let mut captured = Vec::new();
    for (path, file) in PVECONFIG_CAPTURES {
        match crate::api_path::get(&endpoint, path) {
            Ok(data) => {
                write_json(dir, file, &data)?;
                captured.push(*file);
            }
            Err(e) => {
                tracing::warn!(path, error = %e, "pve-config backup: capture failed; skipping");
            }
        }
    }
    Ok(json!({
        "checksum": Value::Null,
        "note": format!("captured cluster config: {}", captured.join(", ")),
    })
    .to_string())
}

async fn pveconfig_restore(dir: &str) -> Result<String> {
    let datacenter = if Path::new(dir).join("datacenter.json").exists() {
        Some(read_json(dir, "datacenter.json")?)
    } else {
        None
    };
    let args = match &datacenter {
        Some(Value::Object(obj)) => crate::pve_config::cluster_put_body(obj)
            .map_err(|e| anyhow!("pve-config restore: datacenter.json: {e}"))?,
        Some(_) => bail!("pve-config restore: datacenter.json is not an object"),
        None => serde_json::Map::new(),
    };
    if !args.is_empty() {
        let endpoint = first_enabled_endpoint()
            .await
            .context("pve-config restore: no reachable endpoint")?;
        plugin_toolkit::api::call::<Value>(
            PUT_CLUSTER_OPTIONS_OP,
            &endpoint,
            json!({ "body": args }),
        )
        .context("pve-config restore: put cluster options")?;
    }
    Ok(Value::Null.to_string())
}

pub(crate) fn enc(s: &str) -> String {
    plugin_toolkit::progenitor_client::encode_path(s)
}

pub(crate) fn form_pairs(
    obj: &serde_json::Map<String, Value>,
    skip: &[&str],
) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for (k, v) in obj {
        if skip.contains(&k.as_str()) {
            continue;
        }
        let s = match v {
            Value::String(s) => s.clone(),
            Value::Null => continue,
            other => other.to_string(),
        };
        pairs.push((k.clone(), s));
    }
    pairs
}

pub(crate) async fn put_form(
    http: &reqwest::Client,
    url: &str,
    pairs: &[(String, String)],
) -> Result<()> {
    send_form(http.put(url), "PUT", url, pairs)
        .await
        .map(|_| ())
}

pub(crate) async fn post_form_data(
    http: &reqwest::Client,
    url: &str,
    pairs: &[(String, String)],
) -> Result<Value> {
    let body = send_form(http.post(url), "POST", url, pairs).await?;
    let mut v: Value =
        serde_json::from_str(&body).map_err(|e| anyhow!("POST {url}: parse: {e}"))?;
    match v.as_object_mut().and_then(|m| m.remove("data")) {
        Some(data) => Ok(data),
        None => Err(anyhow!("POST {url}: response missing 'data' envelope")),
    }
}

async fn send_form(
    req: reqwest::RequestBuilder,
    method: &str,
    url: &str,
    pairs: &[(String, String)],
) -> Result<String> {
    use plugin_toolkit::delegated_http::header::HeaderValue;
    use plugin_toolkit::delegated_http::serialize::ToQuery;
    use plugin_toolkit::progenitor_client::QueryParam;
    let params: Vec<QueryParam> = pairs
        .iter()
        .map(|(k, v)| QueryParam::new(k.as_str(), v))
        .collect();
    let body = params
        .as_slice()
        .to_query_string()
        .map_err(|e| anyhow!("form encode: {e}"))?;
    let resp = req
        .header(
            "content-type",
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        )
        .body(body.into_bytes())
        .send()
        .await
        .map_err(|e| anyhow!("{method} {url}: {e}"))?;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(anyhow!("{method} {url}: HTTP {}: {body}", status.as_u16()));
    }
    Ok(body)
}

fn parse_instance(instance: &str) -> Result<(String, u64)> {
    let (node, vmid) = instance
        .split_once('/')
        .ok_or_else(|| anyhow!("backup: malformed instance '{instance}' (want <node>/<vmid>)"))?;
    let vmid: u64 = vmid
        .parse()
        .map_err(|_| anyhow!("backup: non-numeric vmid in '{instance}'"))?;
    Ok((node.to_string(), vmid))
}

pub(crate) async fn resolve_endpoint_for_node(node: &str) -> Result<String> {
    for name in crate::tools::enabled_endpoint_names() {
        match crate::api_path::get(&name, "nodes") {
            Ok(nodes) => {
                let hit = nodes.as_array().is_some_and(|arr| {
                    arr.iter()
                        .any(|n| n.get("node").and_then(Value::as_str) == Some(node))
                });
                if hit {
                    return Ok(name);
                }
            }
            Err(e) => {
                tracing::warn!(endpoint = %name, error = %e, "backup: list nodes failed");
            }
        }
    }
    Err(anyhow!("backup: no enabled endpoint hosts node '{node}'"))
}

async fn first_enabled_endpoint() -> Result<String> {
    for name in crate::tools::enabled_endpoint_names() {
        match crate::api_path::get(&name, "nodes") {
            Ok(_) => return Ok(name),
            Err(e) => {
                tracing::warn!(endpoint = %name, error = %e, "backup: endpoint unreachable");
            }
        }
    }
    Err(anyhow!("backup: no enabled endpoint resolved"))
}

pub(crate) fn config_op(kind: GuestKind, method: &str) -> &'static str {
    match (kind, method) {
        (GuestKind::Qemu, "get") => "proxmox.get_vm_config_nodes_node_qemu_vmid_config",
        (GuestKind::Lxc, "get") => "proxmox.get_vm_config_nodes_node_lxc_vmid_config",
        (GuestKind::Qemu, _) => "proxmox.put_update_vm_nodes_node_qemu_vmid_config",
        (GuestKind::Lxc, _) => "proxmox.put_update_vm_nodes_node_lxc_vmid_config",
    }
}

/// The config PUT body for a restore: the captured config re-parsed through the
/// typed guest config and re-rendered, refusing any key that fails validation.
/// The restore PUT for guest `vmid`: the captured config through
/// [`crate::pve_config::put_plan`] with no privileged opt-ins, since the backup
/// backend carries no operator arguments.
fn restore_plan(
    kind: GuestKind,
    vmid: u64,
    obj: &serde_json::Map<String, Value>,
) -> Result<crate::pve_config::PutPlan> {
    let cfg = crate::pve_config::GuestConfig::from_map_ctx(kind, &format!("restore/{vmid}"), obj);
    crate::pve_config::put_plan(&cfg, vmid, &[])
        .map_err(|e| anyhow!("restore: refusing config.json: {e}"))
}

pub(crate) async fn raw_get_data(
    http: &reqwest::Client,
    base_url: &str,
    path: &str,
) -> Result<Value> {
    let url = format!("{}/{}", base_url.trim_end_matches('/'), path);
    let resp = http
        .get(&url)
        .send()
        .await
        .map_err(|e| anyhow!("GET {path}: {e}"))?;
    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| anyhow!("GET {path}: read body: {e}"))?;
    if !status.is_success() {
        return Err(anyhow!("GET {path}: HTTP {}: {body}", status.as_u16()));
    }
    let mut v: Value =
        serde_json::from_str(&body).map_err(|e| anyhow!("GET {path}: parse: {e}"))?;
    match v.as_object_mut().and_then(|m| m.remove("data")) {
        Some(data) => Ok(data),
        None => Err(anyhow!("GET {path}: response missing 'data' envelope")),
    }
}

fn sum_path(dir: &str, file: &str) -> std::path::PathBuf {
    Path::new(dir).join(format!("{file}.sha256"))
}

/// Write `value` as `file` plus a `file.sha256` sidecar; returns the hex sum.
fn write_json(dir: &str, file: &str, value: &Value) -> Result<String> {
    let path = Path::new(dir).join(file);
    let bytes = serde_json::to_vec_pretty(value).context("backup: serialize json")?;
    let sum = plugin_toolkit::hash::sha256_hex(&bytes);
    std::fs::write(&path, &bytes).with_context(|| format!("backup: write {}", path.display()))?;
    let sidecar = sum_path(dir, file);
    std::fs::write(&sidecar, &sum)
        .with_context(|| format!("backup: write {}", sidecar.display()))?;
    Ok(sum)
}

/// Read `file`, refusing it unless it matches its `file.sha256` sidecar.
fn read_json(dir: &str, file: &str) -> Result<Value> {
    let path = Path::new(dir).join(file);
    let bytes =
        std::fs::read(&path).with_context(|| format!("restore: read {}", path.display()))?;
    let sidecar = sum_path(dir, file);
    let want = std::fs::read_to_string(&sidecar).with_context(|| {
        format!(
            "restore: read {} (no checksum, refusing)",
            sidecar.display()
        )
    })?;
    let got = plugin_toolkit::hash::sha256_hex(&bytes);
    if got != want.trim() {
        bail!(
            "restore: {} sha256 {got} does not match its recorded checksum",
            path.display()
        );
    }
    serde_json::from_slice(&bytes).with_context(|| format!("restore: parse {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: &str = "0123456789abcdef0123456789abcdef01234567";

    fn plan(v: Value) -> Result<crate::pve_config::PutPlan> {
        restore_plan(GuestKind::Lxc, 110, v.as_object().unwrap())
    }

    #[test]
    fn restore_sends_typed_keys_and_reports_what_it_left_out() {
        let p = plan(json!({
            "digest": D, "lock": "backup", "cores": 2,
            "net0": "name=eth0,bridge=vmbr0,ip=dhcp",
            "rootfs": "local-lvm:vm-110-disk-0,size=8G",
            "unused0": "local-lvm:vm-110-disk-9",
            "lxc": [["lxc.cgroup2.devices.allow", "c 226:* rwm"]],
        }))
        .unwrap();
        assert_eq!(
            Value::Object(p.body),
            json!({"cores": 2, "net0": "name=eth0,bridge=vmbr0,ip=dhcp",
                   "rootfs": "local-lvm:vm-110-disk-0,size=8G"})
        );
        let omitted: Vec<&str> = p.omitted.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(omitted, ["digest", "lock", "lxc", "unused0"]);
    }

    #[test]
    fn restore_refuses_control_params_smuggled_as_extra() {
        for (k, v) in [
            ("delete", json!("unused0")),
            ("force", json!(1)),
            ("revert", json!("rootfs")),
            ("skiplock", json!(1)),
            ("background_delay", json!(5)),
            ("future-key", json!("x")),
        ] {
            let e = plan(json!({ "cores": 2, k: v })).unwrap_err().to_string();
            assert!(e.contains(k), "{k}: {e}");
        }
        let e = plan(json!({"cores": 2, "Bad Key": 1}))
            .unwrap_err()
            .to_string();
        assert!(e.contains("could not be kept"), "{e}");
    }

    #[test]
    fn restore_refuses_privileged_keys_and_foreign_volumes() {
        for (k, v) in [
            ("hookscript", json!("local:snippets/x.sh")),
            ("dev0", json!("/dev/dri/renderD128")),
            ("mp0", json!("/srv/data,mp=/data")),
            ("features", json!("keyctl=1")),
            ("features", json!("mknod=1")),
            ("features", json!("mount=nfs")),
            ("rootfs", json!("local-lvm:vm-999-disk-0,size=8G")),
            ("mp1", json!("local-lvm:base-999-disk-0,mp=/x")),
        ] {
            assert!(plan(json!({ k: v })).is_err(), "{k}={v}");
        }
        let qemu = |v: Value| restore_plan(GuestKind::Qemu, 110, v.as_object().unwrap());
        for (k, v) in [
            ("args", json!("-device foo")),
            ("hostpci0", json!("0000:01:00.0")),
            ("usb0", json!("host=1234:5678")),
            ("serial0", json!("socket")),
            ("parallel0", json!("/dev/parport0")),
            ("cicustom", json!("user=local:snippets/u.yaml")),
            ("scsi0", json!("local-lvm:vm-200-disk-0,size=8G")),
            ("scsi1", json!("/dev/disk/by-id/ata-x")),
            ("efidisk0", json!("local-lvm:vm-200-disk-1,efitype=4m")),
        ] {
            assert!(qemu(json!({ k: v })).is_err(), "{k}={v}");
        }
        assert!(
            qemu(json!({"ide2": "local:iso/debian.iso,media=cdrom",
                            "scsi0": "local-lvm:vm-110-disk-0,size=8G"}))
            .is_ok()
        );
    }

    #[test]
    fn restore_never_writes_back_a_masked_cipassword() {
        let p = restore_plan(
            GuestKind::Qemu,
            110,
            json!({"cipassword": "**********", "ciuser": "admin"})
                .as_object()
                .unwrap(),
        )
        .unwrap();
        assert!(!p.body.contains_key("cipassword"));
        assert_eq!(p.reset_required, ["cipassword"]);
    }

    #[test]
    fn restore_refuses_a_config_without_or_against_its_checksum() {
        let dir = std::env::temp_dir().join(format!("pve-sum-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap();
        let sum = write_json(d, "config.json", &json!({"cores": 2})).unwrap();
        assert_eq!(read_json(d, "config.json").unwrap(), json!({"cores": 2}));
        assert_eq!(sum.len(), 64);
        std::fs::write(
            dir.join("config.json"),
            br#"{"cores": 2, "delete": "unused0"}"#,
        )
        .unwrap();
        assert!(
            read_json(d, "config.json")
                .unwrap_err()
                .to_string()
                .contains("does not match")
        );
        std::fs::remove_file(dir.join("config.json.sha256")).unwrap();
        assert!(read_json(d, "config.json").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cluster_options_accept_object_and_string_forms_and_refuse_injection() {
        let ok = json!({
            "keyboard": "en-us",
            "migration": {"type": "secure", "network": "10.0.0.0/24"},
            "next-id": "lower=100,upper=999",
            "digest": D,
        });
        let body = crate::pve_config::cluster_put_body(ok.as_object().unwrap()).unwrap();
        assert_eq!(body["migration"], "network=10.0.0.0/24,type=secure");
        assert_eq!(body["next-id"], "lower=100,upper=999");
        assert!(!body.contains_key("digest"));
        for bad in [
            json!({"delete": "migration"}),
            json!({"keyboard": "en-us\nx"}),
            json!({"migration": {"type": "secure,network=evil"}}),
            json!({"migration": "type=secure,network=evil,type=insecure"}),
            json!({"migration": "type=secure;rm"}),
            json!({"migration": {"type": "a;rm"}}),
            json!({"migration": "evil=1"}),
            json!({"next-id": "lower=1\n"}),
            json!({"bad key": 1}),
            json!({"unknown-option": "x"}),
            json!({"list": [1]}),
        ] {
            assert!(
                crate::pve_config::cluster_put_body(bad.as_object().unwrap()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn lxc_bind_prefix_is_not_taken_by_the_lxc_kind() {
        assert!(matches!(
            match_prefix("proxmox.__backup_lxcbind.instances"),
            Some((Kind::LxcBind, "instances"))
        ));
        assert!(matches!(
            match_prefix("proxmox.__backup_lxc.backup"),
            Some((Kind::Lxc, "backup"))
        ));
        let names: Vec<String> = backend_defs().into_iter().map(|d| d.name).collect();
        assert!(names.contains(&"lxc-bind".to_string()), "{names:?}");
    }
}
