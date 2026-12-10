//! What the operator runs when Proxmox refuses orca. A missing privilege is a
//! grant to both `orca@pve` and its privilege-separated token (a token only
//! gets what its user also has); a root-only setting is a `pct`/`qm` command
//! the operator runs. orca never runs root commands itself: every command here
//! is returned to the operator, run with sudo on a cluster node.
//!
//! The JSON matches orca's `ManualSteps` (with `missingAccess` and
//! `completion`) and the `upstream_remediation` hook reply orca core reads.

use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::Value;

pub const PVEUM: &str = "sudo /usr/sbin/pveum";
pub const PCT: &str = "sudo /usr/sbin/pct";
pub const QM: &str = "sudo /usr/sbin/qm";
pub const VZDUMP: &str = "sudo /usr/bin/vzdump";
const SUPERUSER: &str = "root@pam";
const RUN_AS: &str = "a sudoer on that node";
const LXC_FEATURES_FOR_ANYONE: &[&str] = &["nesting"];

pub fn node_host(endpoint: &str) -> String {
    format!("any node of the Proxmox cluster behind endpoint '{endpoint}'")
}

/// The user a token belongs to: `orca@pve!orca` → `orca@pve`.
pub fn token_user(token_id: &str) -> &str {
    token_id.split_once('!').map_or(token_id, |(user, _)| user)
}

/// The narrowest built-in PVE role that carries `privilege`.
pub fn builtin_role(privilege: &str) -> &'static str {
    match privilege {
        "SDN.Use" => "PVESDNUser",
        "SDN.Audit" | "SDN.Allocate" => "PVESDNAdmin",
        "Mapping.Use" => "PVEMappingUser",
        "Mapping.Audit" | "Mapping.Modify" => "PVEMappingAdmin",
        "Datastore.AllocateSpace" | "Datastore.Audit" => "PVEDatastoreUser",
        "Sys.Audit" | "Pool.Audit" | "VM.Audit" => "PVEAuditor",
        "Sys.Console" | "Sys.Syslog" | "Sys.Modify" | "Sys.PowerMgmt" => "PVESysAdmin",
        "Pool.Allocate" => "PVEPoolAdmin",
        p if p.starts_with("Datastore.") => "PVEDatastoreAdmin",
        p if p.starts_with("VM.") => "PVEVMAdmin",
        _ => "PVEAdmin",
    }
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

fn valid_vmid(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn valid_key(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn valid_path(s: &str) -> bool {
    s.starts_with('/')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'.' | b'-'))
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@' | b'!'))
}

/// The two ACL grants that give `role` at `path` to the token's user and to
/// the token itself, or `None` when a value fails validation.
pub fn grant_commands(path: &str, role: &str, token_id: &str) -> Option<[String; 2]> {
    if !valid_path(path) || !valid_name(role) || !valid_name(token_id) {
        return None;
    }
    let (path, role) = (shell_quote(path), shell_quote(role));
    Some([
        format!(
            "{PVEUM} acl modify {path} --users {} --roles {role}",
            shell_quote(token_user(token_id))
        ),
        format!(
            "{PVEUM} acl modify {path} --tokens {} --roles {role}",
            shell_quote(token_id)
        ),
    ])
}

fn step(title: &str, detail: String, command: Option<String>, endpoint: &str) -> Value {
    let mut v = json!({
        "title": title,
        "detail": detail,
        "host": node_host(endpoint),
        "runAs": RUN_AS,
    });
    if let Some(command) = command {
        v["command"] = json!(command);
    }
    v
}

const UNCHECKED: &str = " The values Proxmox returned did not pass validation, so orca gives no command; check them by hand.";

/// Steps granting `privilege` at `path` through `role`.
pub fn grant_steps(
    endpoint: &str,
    token_id: &str,
    privilege: &str,
    path: &str,
    role: &str,
) -> Value {
    let valid = privilege.split(' ').all(valid_name);
    let commands = grant_commands(path, role, token_id).filter(|_| valid);
    let note = if commands.is_some() { "" } else { UNCHECKED };
    let [user_cmd, token_cmd] = commands.map_or([None, None], |[u, t]| [Some(u), Some(t)]);
    let user = token_user(token_id);
    json!({
        "reason": format!("{token_id} lacks {privilege} on {path}"),
        "missingAccess": {
            "type": "permission",
            "principal": token_id,
            "privilege": privilege,
            "path": path,
            "role": role,
        },
        "steps": [
            step(
                "Grant the role to the user",
                format!("A privilege-separated token only gets what {user} also has.{note}"),
                user_cmd,
                endpoint,
            ),
            step(
                "Grant the role to the token",
                format!("Gives {token_id} {privilege} on {path} through {role}.{note}"),
                token_cmd,
                endpoint,
            ),
        ],
        "unblocks": format!("calls that need {privilege} on {path}"),
    })
}

/// A root-only call made without a `root@pam` session: what was refused and
/// the orca manual steps the operator runs instead.
#[derive(Debug)]
pub struct RootUnavailable {
    pub what: String,
    pub steps: Value,
}

impl RootUnavailable {
    pub fn new(what: impl Into<String>, mut steps: Value) -> Self {
        steps["type"] = json!("manual");
        Self {
            what: what.into(),
            steps,
        }
    }
}

impl std::fmt::Display for RootUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: needs {SUPERUSER} and no root password is stored; run the steps: {}",
            self.what, self.steps
        )
    }
}

impl std::error::Error for RootUnavailable {}

/// The `pct set` / `qm set` command, or `None` when the vmid, a key or a
/// sensitive value rules it out.
fn set_command(lxc: bool, vmid: &str, settings: &[(String, String)]) -> Option<String> {
    if !valid_vmid(vmid)
        || settings.is_empty()
        || settings
            .iter()
            .any(|(k, _)| !valid_key(k) || plugin_toolkit::scrub::is_sensitive_key(k))
    {
        return None;
    }
    let tool = if lxc { PCT } else { QM };
    let args: String = settings
        .iter()
        .map(|(k, v)| format!(" --{k} {}", shell_quote(v)))
        .collect();
    Some(format!("{tool} set {vmid}{args}"))
}

/// Steps applying root-only `settings` to guest `vmid` with `pct set` / `qm set`.
pub fn root_only_steps(
    endpoint: &str,
    lxc: bool,
    vmid: &str,
    settings: &[(String, String)],
) -> Value {
    let names: Vec<&str> = settings.iter().map(|(k, _)| k.as_str()).collect();
    let command = set_command(lxc, vmid, settings);
    let note = if command.is_some() { "" } else { UNCHECKED };
    json!({
        "reason": format!("only {SUPERUSER} can set {}", names.join(", ")),
        "missingAccess": {
            "type": "rootOnly",
            "setting": names.join(", "),
            "superuser": SUPERUSER,
        },
        "steps": [step(
            "Apply the root-only settings",
            format!("orca does not run root commands; set {} on guest {vmid}.{note}", names.join(", ")),
            command,
            endpoint,
        )],
        "unblocks": format!("guest {vmid} with {}", names.join(", ")),
    })
}

fn valid_archive(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b':' | b'_' | b'.' | b'-'))
}

/// Steps restoring CT `vmid` from `archive` with `mounts` (`rootfs`/`mpN`): as
/// unprivileged with `convert`'s features, or as it was for `None`. Without an
/// `archive`, the first step is the stop-mode backup to `backup_storage` whose
/// archive the restore then takes.
pub fn restore_steps(
    endpoint: &str,
    vmid: &str,
    backup_storage: &str,
    archive: Option<&str>,
    mounts: &[(String, String)],
    convert: Option<&str>,
) -> Value {
    let checked = valid_vmid(vmid)
        && valid_name(backup_storage)
        && !mounts.is_empty()
        && mounts.iter().all(|(k, _)| valid_key(k))
        && archive.is_none_or(valid_archive)
        && convert.unwrap_or_default().split(',').all(|f| {
            f.is_empty()
                || f.split_once('=')
                    .is_some_and(|(k, v)| valid_key(k) && valid_name(&v.replace(';', "")))
        });
    let note = if checked { "" } else { UNCHECKED };
    let mut steps = Vec::new();
    if archive.is_none() {
        steps.push(step(
            "Back up the CT",
            format!("A stop-mode backup of guest {vmid} to {backup_storage}.{note}"),
            checked.then(|| {
                format!(
                    "{VZDUMP} {vmid} --mode stop --storage {}",
                    shell_quote(backup_storage)
                )
            }),
            endpoint,
        ));
    }
    let restore = archive.filter(|_| checked).map(|a| {
        let flags = match convert {
            None => String::new(),
            Some("") => " --unprivileged 1".to_string(),
            Some(f) => format!(" --unprivileged 1 --features {}", shell_quote(f)),
        };
        let mounts: String = mounts
            .iter()
            .map(|(k, v)| format!(" --{k} {}", shell_quote(v)))
            .collect();
        format!(
            "{PCT} restore {vmid} {} --force 1{mounts}{flags}",
            shell_quote(a)
        )
    });
    let target = archive.map_or("the archive the backup wrote".to_string(), str::to_string);
    let how = if convert.is_some() {
        "as unprivileged"
    } else {
        "as it was"
    };
    steps.push(step(
        "Restore the CT",
        format!("Restores guest {vmid} from {target} {how}, then start it.{note}"),
        restore,
        endpoint,
    ));
    json!({
        "reason": format!("only {SUPERUSER} can restore guest {vmid} {how}"),
        "missingAccess": {
            "type": "rootOnly",
            "setting": "restore",
            "superuser": SUPERUSER,
        },
        "steps": steps,
        "unblocks": format!("guest {vmid} restored {how}"),
    })
}

/// LXC features split into what any user with `VM.Config.Options` may set and
/// the rest, which only root may set. `None` for an empty part.
pub fn split_lxc_features(features: &str) -> (Option<String>, Option<String>) {
    let (anyone, root): (Vec<&str>, Vec<&str>) = features
        .split(',')
        .filter(|f| !f.is_empty())
        .partition(|f| {
            let name = f.split_once('=').map_or(*f, |(k, _)| k);
            LXC_FEATURES_FOR_ANYONE.contains(&name)
        });
    let join = |v: Vec<&str>| (!v.is_empty()).then(|| v.join(","));
    (join(anyone), join(root))
}

enum Refusal {
    Permission { path: String, privilege: String },
    RootOnly { setting: String },
}

fn parse_refusal(body: &str) -> Option<Refusal> {
    if let Some(rest) = body.split("only root can set '").nth(1)
        && let Some((setting, _)) = rest.split_once('\'')
    {
        return Some(Refusal::RootOnly {
            setting: setting.to_string(),
        });
    }
    if body.contains("changing feature flags") && body.contains("only allowed for root@pam") {
        return Some(Refusal::RootOnly {
            setting: "features".to_string(),
        });
    }
    if let Some(rest) = body.split("Permission check failed (").nth(1)
        && let Some((inner, _)) = rest.split_once(')')
        && let Some((path, privilege)) = inner.split_once(", ")
        && path.starts_with('/')
    {
        return Some(Refusal::Permission {
            path: path.to_string(),
            privilege: privilege.trim().to_string(),
        });
    }
    if body.contains("is only allowed for root@pam") {
        return Some(Refusal::RootOnly {
            setting: "a root-only setting".to_string(),
        });
    }
    None
}

const FEATURE_NAMES: &[&str] = &[
    "keyctl",
    "fuse",
    "mknod",
    "mount",
    "nesting",
    "force_rw_sys",
];

fn arg_at<'a>(args: &'a Value, key: &str) -> Option<&'a Value> {
    args.get("body")
        .and_then(|b| b.get(key))
        .or_else(|| args.get(key))
}

fn arg_path(args: &Value, key: &str) -> String {
    if args.get("body").and_then(|b| b.get(key)).is_some() {
        format!("body.{key}")
    } else {
        key.to_string()
    }
}

fn scalar(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Map a Proxmox refusal of `tool` to the hook reply's `action`, or `None`
/// when the refusal is not about access.
pub fn map_upstream(
    endpoint: &str,
    token_id: &str,
    tool: &str,
    status: u16,
    body: &str,
    args: &Value,
) -> Option<Value> {
    if status != 403 && status != 500 && status != 400 {
        return None;
    }
    match parse_refusal(body)? {
        Refusal::Permission { path, privilege } => {
            let role = builtin_role(&privilege);
            Some(json!({
                "code": "proxmox.permission_missing",
                "detail": format!("{tool}: {token_id} lacks {privilege} on {path}"),
                "steps": grant_steps(endpoint, token_id, &privilege, &path, role),
            }))
        }
        Refusal::RootOnly { setting } => {
            let lxc = tool.contains("_lxc");
            let key = if FEATURE_NAMES.contains(&setting.as_str()) {
                "features".to_string()
            } else {
                setting.clone()
            };
            let vmid = arg_at(args, "vmid").map_or_else(|| "<vmid>".to_string(), scalar);
            let value = arg_at(args, &key).map(scalar);
            let settings = vec![(
                key.clone(),
                value.clone().unwrap_or_else(|| format!("<{key}>")),
            )];
            let mut action = json!({
                "code": "proxmox.root_only_setting",
                "detail": format!("{tool}: only {SUPERUSER} can set {setting}"),
                "steps": root_only_steps(endpoint, lxc, &vmid, &settings),
                "retry": false,
            });
            let create = tool.starts_with("proxmox.post_create_vm_");
            if create
                && strippable(&key)
                && let Some(value) = &value
            {
                let path = arg_path(args, &key);
                match split_lxc_features(value) {
                    (Some(anyone), Some(_)) if key == "features" => {
                        action["replaceArgs"] = json!({ path: anyone });
                    }
                    _ => action["stripArgs"] = json!([path]),
                }
            }
            Some(action)
        }
    }
}

/// Root-only create settings that may be left out of a create and applied
/// afterwards. Anything else (unprivileged, firewall, protection, hookscript)
/// changes what the guest is, so its create is refused instead.
fn strippable(key: &str) -> bool {
    let indexed = |prefix: &str| {
        key.strip_prefix(prefix)
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    key == "features" || indexed("dev") || indexed("mp")
}

// ── Tool: proxmox.upstream_remediation ──────────────────────────────────────

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct UpstreamRemediationArgs {
    /// The api-surface tool Proxmox refused.
    #[arg(long)]
    pub tool: String,
    #[arg(long)]
    pub status: u16,
    /// Proxmox's error body.
    #[arg(long)]
    pub body: String,
    /// The refused call's arguments (JSON).
    #[arg(long, value_parser = crate::remediation::parse_json)]
    pub args: Value,
}

pub fn parse_json(s: &str) -> std::result::Result<Value, String> {
    plugin_toolkit::serde_json::from_str(s).map_err(|e| e.to_string())
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct UpstreamRemediationReply {
    /// The steps that unblock the call, or null when the refusal is not about access.
    pub action: Option<plugin_toolkit::contract::JsonAny>,
}

/// Read-only: turn a Proxmox refusal of an api-surface call into the grant or
/// root-only command the operator runs. orca core calls this when a
/// `proxmox.*` api-surface op fails upstream.
#[orca_tool(domain = "proxmox", verb = "upstream_remediation")]
async fn proxmox_upstream_remediation(
    args: UpstreamRemediationArgs,
    _ctx: &ToolCtx,
) -> Result<UpstreamRemediationReply> {
    let endpoint = args
        .args
        .get("endpoint")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let token_id = crate::tools::endpoint_db::get(&endpoint)
        .ok()
        .flatten()
        .map(|e| e.token_id)
        .unwrap_or_else(|| format!("{}!{}", crate::access::ORCA_USER, crate::access::ORCA_TOKEN));
    Ok(UpstreamRemediationReply {
        action: map_upstream(
            &endpoint,
            &token_id,
            &args.tool,
            args.status,
            &args.body,
            &args.args,
        )
        .map(Into::into),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "orca@pve!orca";

    #[test]
    fn restore_backs_up_first_without_an_archive() {
        let mounts = [
            ("rootfs".to_string(), "lvm:8".to_string()),
            ("mp0".to_string(), "tank:100,mp=/data".to_string()),
        ];
        let v = restore_steps("pve1", "115", "local", None, &mounts, Some("nesting=1"));
        assert_eq!(
            v["steps"][0]["command"],
            "sudo /usr/bin/vzdump 115 --mode stop --storage 'local'"
        );
        assert!(v["steps"][1].get("command").is_none());
        let archive = Some("local:backup/vzdump-lxc-115.tar.zst");
        let v = restore_steps("pve1", "115", "local", archive, &mounts, Some("nesting=1"));
        assert_eq!(v["steps"].as_array().unwrap().len(), 1);
        assert_eq!(
            v["steps"][0]["command"],
            "sudo /usr/sbin/pct restore 115 'local:backup/vzdump-lxc-115.tar.zst' --force 1 --rootfs 'lvm:8' --mp0 'tank:100,mp=/data' --unprivileged 1 --features 'nesting=1'"
        );
        assert_eq!(
            restore_steps("pve1", "115", "local", archive, &mounts, None)["steps"][0]["command"],
            "sudo /usr/sbin/pct restore 115 'local:backup/vzdump-lxc-115.tar.zst' --force 1 --rootfs 'lvm:8' --mp0 'tank:100,mp=/data'"
        );
        let v = restore_steps("pve1", "115", "local", Some("a;rm"), &mounts, Some(""));
        assert!(v["steps"][0].get("command").is_none());
    }
    const CREATE: &str = "proxmox.post_create_vm_nodes_node_lxc";

    #[test]
    fn sdn_permission_maps_to_user_and_token_grants() {
        let body = r#"{"data":null,"message":"Permission check failed (/sdn/zones/localnetwork/vmbr0, SDN.Use)\n"}"#;
        let a = map_upstream("thor", TOKEN, CREATE, 403, body, &json!({})).unwrap();
        assert_eq!(a["code"], "proxmox.permission_missing");
        assert!(a.get("retry").is_none());
        let steps = &a["steps"];
        assert_eq!(steps["missingAccess"]["privilege"], "SDN.Use");
        assert_eq!(
            steps["missingAccess"]["path"],
            "/sdn/zones/localnetwork/vmbr0"
        );
        assert_eq!(steps["missingAccess"]["role"], "PVESDNUser");
        assert_eq!(
            steps["steps"][0]["command"],
            "sudo /usr/sbin/pveum acl modify '/sdn/zones/localnetwork/vmbr0' --users 'orca@pve' --roles 'PVESDNUser'"
        );
        assert_eq!(
            steps["steps"][1]["command"],
            "sudo /usr/sbin/pveum acl modify '/sdn/zones/localnetwork/vmbr0' --tokens 'orca@pve!orca' --roles 'PVESDNUser'"
        );
        assert_eq!(
            steps["steps"][1]["host"],
            "any node of the Proxmox cluster behind endpoint 'thor'"
        );
    }

    #[test]
    fn keyctl_on_create_strips_features_and_returns_pct_set() {
        let args = json!({ "endpoint": "thor", "node": "thor", "body": { "vmid": 140, "features": "keyctl=1" } });
        for body in [
            "only root can set 'keyctl'",
            "Permission check failed (changing feature flags (except nesting) is only allowed for root@pam)",
        ] {
            let a = map_upstream("thor", TOKEN, CREATE, 403, body, &args).unwrap();
            assert_eq!(a["code"], "proxmox.root_only_setting", "{body}");
            assert_eq!(a["retry"], false);
            assert_eq!(a["stripArgs"], json!(["body.features"]));
            assert_eq!(
                a["steps"]["steps"][0]["command"],
                "sudo /usr/sbin/pct set 140 --features 'keyctl=1'"
            );
            assert_eq!(a["steps"]["missingAccess"]["type"], "rootOnly");
        }
    }

    #[test]
    fn keyctl_with_nesting_keeps_nesting_in_the_create() {
        let args = json!({ "endpoint": "thor", "node": "thor", "body": { "vmid": 140, "features": "nesting=1,keyctl=1" } });
        let a = map_upstream(
            "thor",
            TOKEN,
            CREATE,
            403,
            "only root can set 'keyctl'",
            &args,
        )
        .unwrap();
        assert!(a.get("stripArgs").is_none());
        assert_eq!(a["replaceArgs"], json!({ "body.features": "nesting=1" }));
    }

    #[test]
    fn create_is_refused_not_stripped_when_the_key_is_not_strippable() {
        for key in ["unprivileged", "firewall", "protection", "hookscript"] {
            let args = json!({ "body": { "vmid": 140, key: "1" } });
            let body = format!("only root can set '{key}'");
            let a = map_upstream("thor", TOKEN, CREATE, 403, &body, &args).unwrap();
            assert!(a.get("stripArgs").is_none(), "{key}");
        }
        let args = json!({ "body": { "vmid": 140, "dev0": "/dev/dri/renderD128" } });
        let a = map_upstream(
            "thor",
            TOKEN,
            CREATE,
            403,
            "only root can set 'dev0'",
            &args,
        )
        .unwrap();
        assert_eq!(a["stripArgs"], json!(["body.dev0"]));
    }

    #[test]
    fn no_command_when_a_value_fails_validation() {
        let inject = json!({ "body": { "vmid": "140; rm -rf /", "features": "keyctl=1" } });
        let a = map_upstream(
            "thor",
            TOKEN,
            CREATE,
            403,
            "only root can set 'keyctl'",
            &inject,
        )
        .unwrap();
        assert!(a["steps"]["steps"][0].get("command").is_none());
        let a = map_upstream(
            "thor",
            TOKEN,
            CREATE,
            403,
            "only root can set 'dev0 $(id)'",
            &json!({ "body": { "vmid": 140 } }),
        )
        .unwrap();
        assert!(a["steps"]["steps"][0].get("command").is_none());
        let a = map_upstream(
            "thor",
            TOKEN,
            CREATE,
            403,
            "configuring device passthrough is only allowed for root@pam",
            &json!({ "vmid": 140 }),
        )
        .unwrap();
        assert!(a["steps"]["steps"][0].get("command").is_none());
        for body in ["root@pam only", "user root@pam has no feature 'x'"] {
            assert!(map_upstream("thor", TOKEN, CREATE, 403, body, &json!({})).is_none());
        }
        let body = "Permission check failed (/sdn/`id`;x, SDN.Use)";
        let a = map_upstream("thor", TOKEN, CREATE, 403, body, &json!({})).unwrap();
        assert!(a["steps"]["steps"][0].get("command").is_none());
        assert!(a["steps"]["steps"][1].get("command").is_none());
        let body = "Permission check failed (/vms/1, VM.Allocate' ; id ; ')";
        let a = map_upstream("thor", TOKEN, CREATE, 403, body, &json!({})).unwrap();
        assert!(a["steps"]["steps"][0].get("command").is_none());
    }

    #[test]
    fn sensitive_keys_never_reach_a_command() {
        let a = map_upstream(
            "thor",
            TOKEN,
            "proxmox.put_x_lxc",
            403,
            "only root can set 'password'",
            &json!({ "vmid": 1, "password": "hunter2" }),
        )
        .unwrap();
        assert!(a["steps"]["steps"][0].get("command").is_none());
        assert!(!a.to_string().contains("hunter2"));
    }

    #[test]
    fn values_are_single_quoted() {
        let cmd = set_command(true, "140", &[("mp0".into(), "/a',mp=/b".into())]).unwrap();
        assert_eq!(cmd, r"sudo /usr/sbin/pct set 140 --mp0 '/a'\'',mp=/b'");
    }

    #[test]
    fn device_passthrough_on_config_update_is_not_stripped() {
        let args = json!({ "endpoint": "thor", "node": "thor", "vmid": 140, "body": { "dev0": "/dev/dri/renderD128" } });
        let a = map_upstream(
            "thor",
            TOKEN,
            "proxmox.put_update_vm_nodes_node_lxc_vmid_config",
            403,
            "only root can set 'dev0' config",
            &args,
        )
        .unwrap();
        assert!(a.get("stripArgs").is_none());
        assert_eq!(
            a["steps"]["steps"][0]["command"],
            "sudo /usr/sbin/pct set 140 --dev0 '/dev/dri/renderD128'"
        );
    }

    #[test]
    fn unrelated_errors_map_to_nothing() {
        assert!(
            map_upstream(
                "thor",
                TOKEN,
                CREATE,
                500,
                "storage 'x' does not exist",
                &json!({})
            )
            .is_none()
        );
        assert!(
            map_upstream(
                "thor",
                TOKEN,
                CREATE,
                404,
                "Permission check failed (/, X)",
                &json!({})
            )
            .is_none()
        );
    }

    #[test]
    fn features_split_keeps_nesting_for_anyone() {
        assert_eq!(
            split_lxc_features("nesting=1,keyctl=1"),
            (Some("nesting=1".into()), Some("keyctl=1".into()))
        );
        assert_eq!(
            split_lxc_features("nesting=1"),
            (Some("nesting=1".into()), None)
        );
    }

    #[test]
    fn token_user_and_quoting() {
        assert_eq!(token_user(TOKEN), "orca@pve");
        assert_eq!(shell_quote("a'b"), r"'a'\''b'");
    }
}
