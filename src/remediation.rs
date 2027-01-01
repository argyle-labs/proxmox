use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::Value;

pub const PCT: &str = "sudo /usr/sbin/pct";
pub const QM: &str = "sudo /usr/sbin/qm";
const SUPERUSER: &str = "root@pam";
const RUN_AS: &str = "a sudoer on that node";
const LXC_FEATURES_FOR_ANYONE: &[&str] = &["nesting"];

pub fn node_host(endpoint: &str) -> String {
    format!("any node of the Proxmox cluster behind endpoint '{endpoint}'")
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

#[orca::object(args, no_default, verbatim)]
pub struct UpstreamRemediationArgs {
    #[arg(long)]
    pub tool: String,
    #[arg(long)]
    pub status: u16,
    #[arg(long)]
    pub body: String,
    #[arg(long, value_parser = crate::remediation::parse_json)]
    pub args: Value,
}

pub fn parse_json(s: &str) -> std::result::Result<Value, String> {
    plugin_toolkit::serde_json::from_str(s).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_single_quoted() {
        let cmd = set_command(true, "140", &[("mp0".into(), "/a',mp=/b".into())]).unwrap();
        assert_eq!(cmd, r"sudo /usr/sbin/pct set 140 --mp0 '/a'\'',mp=/b'");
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
}
