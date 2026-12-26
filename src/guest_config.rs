use std::path::{Component, Path};

use plugin_toolkit::contract::CallerIdentity;
use plugin_toolkit::prelude::*;
use plugin_toolkit::serde_json::Value;

use crate::guest_label::guests;
use crate::guest_mounts::MountView;
use crate::pve_config::{
    DriveSource, LxcConfig, LxcConfigModel, MountSource, PveStr, QemuConfig, QemuConfigModel,
};

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct GuestConfigArgs {
    #[arg(long)]
    pub endpoint: String,
    #[arg(long)]
    pub vmid: u64,
}

/// A guest's config as its typed model, shaped to be a provider's typed
/// `<kind>.detail` payload.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct GuestDetail {
    pub endpoint: String,
    pub node: String,
    pub vmid: u64,
    /// Whether host paths and free-form fields are shown in full: admins only.
    pub full: bool,
    pub config: TypedConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isolation: Option<LxcIsolation>,
    /// Every mount, typed as `proxmox.guest.mounts` reports it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<MountView>,
    /// For non-admins, each host passthrough or host-specific key the config
    /// sets, as its key and class only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passthrough: Vec<PassthroughView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PassthroughView {
    pub key: String,
    pub class: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum TypedConfig {
    Lxc(Box<LxcConfigModel>),
    Qemu(Box<QemuConfigModel>),
}

/// One `lxc.idmap` line: `count` ids from `container_start` map to
/// `host_start` on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct IdmapEntry {
    /// `u` or `g`.
    pub kind: String,
    pub container_start: u32,
    pub host_start: u32,
    pub count: u32,
}

/// An `lxc.cgroup*.devices.allow|deny` rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceRule {
    pub action: String,
    pub rule: String,
}

/// A `devN` passthrough.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct DevicePassthrough {
    pub key: String,
    /// The host device path; admins only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

/// What separates an LXC from its host. Non-admins get no idmap ranges,
/// device rules or AppArmor/seccomp profile names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct LxcIsolation {
    pub privileged: bool,
    pub idmap: Vec<IdmapEntry>,
    pub device_rules: Vec<DeviceRule>,
    pub devices: Vec<DevicePassthrough>,
    pub apparmor_profile: Option<String>,
    pub seccomp_profile: Option<String>,
    pub cap_drop: Vec<String>,
    pub cap_keep: Vec<String>,
    pub mount_auto: Vec<String>,
    pub keyctl: bool,
    pub nesting: bool,
    pub fuse: bool,
    /// Filesystems `features: mount=` allows.
    pub mount: Vec<String>,
}

const SENSITIVE_HOST_PATHS: &[&str] = &[
    "/run",
    "/var/run",
    "/",
    "/etc",
    "/root",
    "/proc",
    "/sys",
    "/boot",
    "/dev",
    "/var/lib/docker",
    "/var/lib/containers",
    "/var/lib/lxc",
    "/home",
    "/usr",
];

fn normalize_path(path: &str) -> Option<String> {
    let mut rooted = false;
    let mut parts: Vec<&str> = Vec::new();
    for component in Path::new(path).components() {
        match component {
            Component::RootDir => rooted = true,
            Component::Normal(part) => parts.push(part.to_str()?),
            Component::ParentDir => {
                parts.pop()?;
            }
            Component::CurDir | Component::Prefix(_) => {}
        }
    }
    let joined = parts.join("/");
    Some(if rooted { format!("/{joined}") } else { joined })
}

pub(crate) fn host_path_class(path: &str) -> &'static str {
    let sensitive = normalize_path(path).is_none_or(|p| {
        SENSITIVE_HOST_PATHS
            .iter()
            .any(|s| p == *s || (*s != "/" && p.starts_with(&format!("{s}/"))))
    });
    if sensitive { "sensitive" } else { "ordinary" }
}

fn raw_values<'a>(raw: &'a [(&'a str, &'a str)], key: &'a str) -> impl Iterator<Item = &'a str> {
    raw.iter()
        .filter(move |(k, _)| *k == key)
        .map(|(_, v)| v.trim())
}

fn idmap_entry(line: &str) -> Option<IdmapEntry> {
    let f: Vec<&str> = line.split_whitespace().collect();
    let [kind @ ("u" | "g"), ct, host, count] = f.as_slice() else {
        return None;
    };
    Some(IdmapEntry {
        kind: kind.to_string(),
        container_start: ct.parse().ok()?,
        host_start: host.parse().ok()?,
        count: count.parse().ok()?,
    })
}

fn device(key: String, spec: &str, full: bool) -> DevicePassthrough {
    let mut parts = spec.split(',');
    let path = parts
        .next()
        .map(|p| p.strip_prefix("path=").unwrap_or(p).to_string());
    let opt = |name: &str| {
        spec.split(',')
            .filter_map(|kv| kv.split_once('='))
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.to_string())
    };
    DevicePassthrough {
        key,
        class: (!full)
            .then(|| path.as_deref().map(host_path_class).map(str::to_string))
            .flatten(),
        path: path.filter(|_| full),
        uid: opt("uid").and_then(|v| v.parse().ok()),
        gid: opt("gid").and_then(|v| v.parse().ok()),
        mode: opt("mode"),
    }
}

pub fn lxc_isolation(cfg: &LxcConfig, full: bool) -> LxcIsolation {
    let raw: Vec<(&str, &str)> = cfg
        .lxc
        .iter()
        .flat_map(|r| r.0.iter())
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let last = |key: &str| raw_values(&raw, key).last().map(str::to_string);
    let words = |key: &str| {
        raw_values(&raw, key)
            .flat_map(str::split_whitespace)
            .map(str::to_string)
            .collect()
    };
    let features = cfg.features.clone().unwrap_or_default();
    LxcIsolation {
        privileged: cfg.unprivileged != Some(true),
        idmap: raw_values(&raw, "lxc.idmap")
            .filter(|_| full)
            .filter_map(idmap_entry)
            .collect(),
        device_rules: raw
            .iter()
            .filter(|_| full)
            .filter_map(|(k, v)| {
                let action = match *k {
                    "lxc.cgroup.devices.allow" | "lxc.cgroup2.devices.allow" => "allow",
                    "lxc.cgroup.devices.deny" | "lxc.cgroup2.devices.deny" => "deny",
                    _ => return None,
                };
                Some(DeviceRule {
                    action: action.into(),
                    rule: v.trim().into(),
                })
            })
            .collect(),
        devices: cfg
            .dev
            .iter()
            .map(|(i, d)| device(format!("dev{i}"), &d.render(), full))
            .collect(),
        apparmor_profile: last("lxc.apparmor.profile").filter(|_| full),
        seccomp_profile: last("lxc.seccomp.profile").filter(|_| full),
        cap_drop: words("lxc.cap.drop"),
        cap_keep: words("lxc.cap.keep"),
        mount_auto: words("lxc.mount.auto"),
        keyctl: features.keyctl == Some(true),
        nesting: features.nesting == Some(true),
        fuse: features.fuse == Some(true),
        mount: features.mount.map(|m| m.0).unwrap_or_default(),
    }
}

/// LXC keys a non-admin may see; anything else, `extra` included, is dropped.
const LXC_VISIBLE: &[&str] = &[
    "arch",
    "cmode",
    "console",
    "cores",
    "cpulimit",
    "cpuunits",
    "debug",
    "digest",
    "features",
    "hostname",
    "lock",
    "memory",
    "onboot",
    "ostype",
    "protection",
    "rootfs",
    "startup",
    "swap",
    "tags",
    "template",
    "timezone",
    "tty",
    "unprivileged",
    "mp",
    "net",
    "unused",
];

/// QEMU keys a non-admin may see; anything else, `extra` included, is dropped.
const QEMU_VISIBLE: &[&str] = &[
    "acpi",
    "agent",
    "allow-ksm",
    "arch",
    "autostart",
    "balloon",
    "bios",
    "boot",
    "bootdisk",
    "citype",
    "ciupgrade",
    "cores",
    "cpu",
    "cpulimit",
    "cpuunits",
    "digest",
    "freeze",
    "hotplug",
    "hugepages",
    "keephugepages",
    "keyboard",
    "kvm",
    "localtime",
    "lock",
    "machine",
    "memory",
    "name",
    "numa",
    "onboot",
    "ostype",
    "protection",
    "reboot",
    "scsihw",
    "shares",
    "smp",
    "sockets",
    "startup",
    "tablet",
    "tags",
    "tdf",
    "template",
    "vcpus",
    "vga",
    "watchdog",
    "ide",
    "sata",
    "scsi",
    "virtio",
    "net",
    "unused",
];

/// QEMU keys a non-admin sees as key and class only, with that class.
const QEMU_PASSTHROUGH: &[(&str, &str)] = &[
    ("hostpci", "pci-device"),
    ("usb", "usb-device"),
    ("serial", "host-port"),
    ("parallel", "host-port"),
    ("virtiofs", "host-directory"),
    ("cdrom", "drive"),
    ("efidisk", "drive"),
    ("tpmstate", "drive"),
    ("ivshmem", "shared-memory"),
    ("audio", "audio-device"),
    ("affinity", "cpu-affinity"),
    ("meta", "metadata"),
    ("amd-sev", "confidential-compute"),
    ("intel-tdx", "confidential-compute"),
];

fn keep_only<T: Serialize + serde::de::DeserializeOwned>(model: &T, visible: &[&str]) -> T {
    let mut v = serde_json::to_value(model).expect("a config model serializes");
    if let Value::Object(map) = &mut v {
        map.retain(|k, _| visible.contains(&k.as_str()));
    }
    serde_json::from_value(v).expect("a filtered config model deserializes")
}

fn passthrough_class(base: &str, value: &Value) -> String {
    let class = QEMU_PASSTHROUGH
        .iter()
        .find(|(k, _)| *k == base)
        .map_or("set", |(_, c)| *c);
    if class != "drive" {
        return class.to_string();
    }
    let first = value
        .as_str()
        .and_then(|s| s.split(',').next())
        .unwrap_or_default();
    let first = first.strip_prefix("file=").unwrap_or(first);
    match first {
        "none" | "" => "none".into(),
        "cdrom" => "host-drive".into(),
        p if p.starts_with('/') => host_path_class(p).into(),
        _ => "volume".into(),
    }
}

fn qemu_passthrough(model: &QemuConfigModel) -> Vec<PassthroughView> {
    let Ok(Value::Object(map)) = serde_json::to_value(model) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (key, value) in &map {
        let base = key.trim_end_matches(|c: char| c.is_ascii_digit());
        if !QEMU_PASSTHROUGH.iter().any(|(k, _)| *k == base) {
            continue;
        }
        match value {
            Value::Object(indexed) => out.extend(indexed.iter().map(|(i, v)| PassthroughView {
                key: format!("{base}{i}"),
                class: passthrough_class(base, v),
            })),
            v => out.push(PassthroughView {
                key: key.clone(),
                class: passthrough_class(base, v),
            }),
        }
    }
    out
}

/// What a non-admin may see of an LXC: the visible keys, volume-backed
/// mounts only, no MACs.
fn redact_lxc(m: &LxcConfigModel) -> LxcConfigModel {
    let mut m = keep_only(m, LXC_VISIBLE);
    m.mp.retain(|_, mp| matches!(mp.volume, MountSource::Volume(_)));
    if m.rootfs
        .as_ref()
        .is_some_and(|r| matches!(r.volume, MountSource::Path(_)))
    {
        m.rootfs = None;
    }
    for net in m.net.values_mut() {
        net.hwaddr = None;
    }
    m
}

/// What a non-admin may see of a VM: the visible keys, volume-backed drives
/// only, no MACs.
fn redact_qemu(m: &QemuConfigModel) -> QemuConfigModel {
    let mut m = keep_only(m, QEMU_VISIBLE);
    for net in m.net.values_mut() {
        net.macaddr = None;
    }
    let passthrough = |d: &crate::pve_config::Drive| {
        matches!(d.file, DriveSource::Path(_) | DriveSource::HostCdrom)
    };
    for drives in [&mut m.ide, &mut m.sata, &mut m.scsi, &mut m.virtio] {
        drives.retain(|_, d| !passthrough(d));
    }
    m
}

pub(crate) fn lxc_detail(
    cfg: &LxcConfig,
    full: bool,
) -> (TypedConfig, LxcIsolation, Vec<MountView>) {
    let model = cfg.model();
    let (_, mounts) = crate::guest_mounts::view(cfg, None);
    let (model, mounts) = if full {
        (model, mounts)
    } else {
        (redact_lxc(&model), crate::guest_mounts::redacted(mounts))
    };
    (
        TypedConfig::Lxc(Box::new(model)),
        lxc_isolation(cfg, full),
        mounts,
    )
}

pub(crate) fn qemu_detail(cfg: &QemuConfig, full: bool) -> (TypedConfig, Vec<PassthroughView>) {
    let model = cfg.model();
    if full {
        return (TypedConfig::Qemu(Box::new(model)), Vec::new());
    }
    let passthrough = qemu_passthrough(&model);
    (
        TypedConfig::Qemu(Box::new(redact_qemu(&model))),
        passthrough,
    )
}

/// The typed detail of guest `vmid`; `full` shows host paths and free-form
/// fields.
pub fn guest_detail(endpoint: &str, vmid: u64, full: bool) -> Result<GuestDetail> {
    let (node, kind, ..) = guests(endpoint, None)?
        .into_iter()
        .find(|(_, _, id, _)| *id == vmid)
        .ok_or_else(|| anyhow!("guest {vmid} not found on {endpoint}"))?;
    let typed = crate::pve_config::GuestConfig::fetch(kind, endpoint, &node, vmid)
        .map_err(|e| e.context(format!("{} {vmid} config", kind.as_str())))?;
    let (config, isolation, mounts, passthrough) = match &typed {
        crate::pve_config::GuestConfig::Lxc(c) => {
            let (config, iso, mounts) = lxc_detail(c, full);
            (config, Some(iso), mounts, Vec::new())
        }
        crate::pve_config::GuestConfig::Qemu(c) => {
            let (config, passthrough) = qemu_detail(c, full);
            (config, None, Vec::new(), passthrough)
        }
    };
    Ok(GuestDetail {
        endpoint: endpoint.to_string(),
        node,
        vmid,
        full,
        config,
        isolation,
        mounts,
        passthrough,
    })
}

/// The PVE config as PVE returns it, `cipassword` masked. Admin only.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RawGuestConfig {
    pub endpoint: String,
    pub node: String,
    pub kind: String,
    pub vmid: u64,
    pub config: Value,
}

const REDACTED: &str = "<redacted>";

pub fn guest_config_raw(
    endpoint: &str,
    vmid: u64,
    caller: Option<&CallerIdentity>,
) -> Result<RawGuestConfig> {
    plugin_toolkit::authz::require_caller_admin("proxmox.guest.config_raw", caller)?;
    let (node, kind, ..) = guests(endpoint, None)?
        .into_iter()
        .find(|(_, _, id, _)| *id == vmid)
        .ok_or_else(|| anyhow!("guest {vmid} not found on {endpoint}"))?;
    let typed = crate::pve_config::GuestConfig::fetch(kind, endpoint, &node, vmid)
        .map_err(|e| e.context(format!("{} {vmid} config", kind.as_str())))?;
    let mut wire = typed.to_map();
    if wire.contains_key("cipassword") {
        wire.insert("cipassword".into(), json!(REDACTED));
    }
    Ok(RawGuestConfig {
        endpoint: endpoint.to_string(),
        node,
        kind: kind.as_str().to_string(),
        vmid,
        config: Value::Object(wire),
    })
}

fn shows_host_detail(ctx: &ToolCtx) -> bool {
    ctx.relay_caller().is_some_and(|c| c.satisfies("admin"))
}

#[orca_tool(
    id = "01a26423-00ff-75ef-b27f-f0c7b7bb80b9",
    description = "A VM or LXC's config as its typed model, by vmid; the node is resolved from cluster resources. Admins see host paths, device paths, raw `lxc.*` lines, descriptions, hook scripts, QEMU `args`/`cicustom`/`smbios1` and MACs; everyone else sees each host path's class only. Credentials are always redacted. An LXC also gets its isolation (idmap, device rules and passthrough, AppArmor, seccomp, caps, features) and every mount.",
    domain = "proxmox",
    verb = "guest.config",
    execute_gated = false,
    role = "read",
    tool_callable = true,
    reaches = [
        "proxmox.get_resources_cluster_resources",
        "proxmox.get_vm_config_nodes_node_qemu_vmid_config",
        "proxmox.get_vm_config_nodes_node_lxc_vmid_config"
    ]
)]
pub(crate) async fn proxmox_guest_config(
    args: GuestConfigArgs,
    ctx: &ToolCtx,
) -> Result<GuestDetail> {
    guest_detail(&args.endpoint, args.vmid, shows_host_detail(ctx))
}

#[orca_tool(
    id = "01a26423-00ff-7c85-ab67-59907e454ef7",
    description = "Read a VM or LXC's PVE config as PVE returns it, for debugging. Admin only, and not callable through `tool.call`.",
    domain = "proxmox",
    verb = "guest.config_raw",
    execute_gated = false,
    role = "admin",
    reaches = [
        "proxmox.get_resources_cluster_resources",
        "proxmox.get_vm_config_nodes_node_qemu_vmid_config",
        "proxmox.get_vm_config_nodes_node_lxc_vmid_config"
    ]
)]
pub(crate) async fn proxmox_guest_config_raw(
    args: GuestConfigArgs,
    ctx: &ToolCtx,
) -> Result<RawGuestConfig> {
    guest_config_raw(&args.endpoint, args.vmid, ctx.relay_caller().as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::record_api_calls;

    fn routes(method: &str, path: &str) -> String {
        match (method, path) {
            (_, "/cluster/resources") => r#"[
                {"type":"lxc","node":"thor","vmid":112,"name":"sonarr"},
                {"type":"qemu","node":"odin","vmid":200,"name":"win"}
            ]"#
            .into(),
            ("GET", "/nodes/thor/lxc/112/config") => r#"{
                "hostname":"sonarr","unprivileged":1,"features":"nesting=1,mount=nfs;cifs","cores":2,
                "memory":2048,"ostype":"debian","onboot":1,
                "description":"root pw is hunter2",
                "hookscript":"local:snippets/hook.sh",
                "lxc":[["lxc.cgroup2.devices.allow","a"],["lxc.mount.entry","/dev/dri dev/dri none bind,optional 0 0"],["lxc.environment","TOKEN=hunter2"],["lxc.apparmor.profile","unconfined"],["lxc.mount.entry","/secret mnt none bind"],["lxc.idmap","u 0 100000 99"],["lxc.idmap","u 99 99 1"],["lxc.cap.drop","sys_module mknod"]],
                "net0":"name=eth0,bridge=vmbr0,hwaddr=BC:24:11:AA:BB:CC,ip=10.0.0.5/24,gw=10.0.0.1,firewall=1,type=veth",
                "rootfs":"local-lvm:vm-112-disk-0,size=8G",
                "mp0":"/mnt/media,mp=/media",
                "mp1":"local-lvm:vm-112-disk-1,mp=/cache,size=4G,backup=0",
                "dev0":"/dev/dri/renderD128,gid=104"
            }"#
            .into(),
            ("GET", "/nodes/odin/qemu/200/config") => r#"{
                "name":"win","cores":4,"sockets":1,
                "cipassword":"hunter2","sshkeys":"ssh-ed25519%20AAAA",
                "cicustom":"user=local:snippets/u.yml",
                "args":"-cpu host,kvm=off","smbios1":"uuid=1234,serial=abc",
                "net0":"virtio=BC:24:11:DD:EE:FF,bridge=vmbr1,firewall=1",
                "scsi0":"local-lvm:vm-200-disk-0,size=64G",
                "scsi1":"/dev/disk/by-id/ata-x,size=1T",
                "ide2":"none,media=cdrom",
                "hostpci0":"0000:01:00.0,pcie=1","usb0":"host=1234:abcd",
                "serial0":"/dev/ttyS9","parallel0":"/dev/parport7",
                "virtiofs0":"dirid=sharedir","cdrom":"/dev/sr7",
                "efidisk0":"/dev/efidev,size=4M","tpmstate0":"/dev/tpmdev,size=4M",
                "ivshmem":"size=32,name=shmname","audio0":"device=ich9-intel-hda,driver=spice",
                "affinity":"0-5","meta":"creation-qemu=9.0.0,ctime=1700000000",
                "amd-sev":"type=std,policy=0x1","intel-tdx":"type=tdx,quote-generation-socket=qgsock",
                "freeform":"EXTRAVAL"
            }"#
            .into(),
            _ => "null".into(),
        }
    }

    const SECRETS: &[&str] = &[
        "hunter2",
        "hook.sh",
        "/secret",
        "AAAA",
        "snippets/u.yml",
        "kvm=off",
        "serial=abc",
        "BC:24:11",
        "/mnt/media",
        "/dev/dri",
        "/dev/disk",
        "TOKEN",
        "0000:01:00.0",
        "1234:abcd",
        "ttyS9",
        "parport7",
        "sharedir",
        "/dev/sr7",
        "efidev",
        "tpmdev",
        "shmname",
        "ich9",
        "0-5",
        "creation-qemu",
        "policy=0x1",
        "qgsock",
        "EXTRAVAL",
    ];

    fn detail(vmid: u64, full: bool) -> Value {
        let (out, calls) = record_api_calls(routes, || guest_detail("pve", vmid, full));
        assert!(calls.iter().all(|c| c.0 == "GET"));
        serde_json::to_value(out.unwrap()).unwrap()
    }

    #[test]
    fn an_lxc_comes_back_fully_typed() {
        let v = detail(112, true);
        assert_eq!(v["node"], "thor");
        let c = &v["config"]["lxc"];
        assert_eq!(c["hostname"], "sonarr");
        assert_eq!(c["rootfs"]["volume"]["volume"]["storage"], "local-lvm");
        assert_eq!(c["rootfs"]["size"], "8G");
        let net = &c["net"]["0"];
        assert_eq!(
            (&net["bridge"], &net["gw"], &net["firewall"]),
            (&json!("vmbr0"), &json!("10.0.0.1"), &json!(true))
        );
        assert_eq!(net["ip"], "10.0.0.5/24");
        assert_eq!(c["mp"]["1"]["backup"], false);
        let iso = &v["isolation"];
        assert_eq!(iso["privileged"], false);
        assert_eq!(
            iso["idmap"][1],
            json!({"kind": "u", "containerStart": 99, "hostStart": 99, "count": 1})
        );
        assert_eq!(
            iso["deviceRules"][0],
            json!({"action": "allow", "rule": "a"})
        );
        assert_eq!(iso["devices"][0]["gid"], 104);
        assert_eq!(iso["devices"][0]["path"], "/dev/dri/renderD128");
        assert_eq!(iso["capDrop"], json!(["sys_module", "mknod"]));
        assert_eq!(iso["mount"], json!(["nfs", "cifs"]));
        assert_eq!(iso["apparmorProfile"], "unconfined");
        let mp0 = v["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["key"] == "mp0")
            .unwrap();
        assert_eq!(mp0["source"], "/mnt/media");
    }

    #[test]
    fn a_vm_comes_back_fully_typed_with_secrets_redacted() {
        let v = detail(200, true);
        let c = &v["config"]["qemu"];
        assert_eq!(c["name"], "win");
        assert_eq!(c["scsi"]["0"]["file"]["volume"]["volname"], "vm-200-disk-0");
        assert_eq!(c["net"]["0"]["bridge"], "vmbr1");
        assert_eq!(c["cipassword"], "<redacted>");
        assert_eq!(c["sshkeys"], "<redacted>");
        assert!(v.get("isolation").is_none() && v.get("mounts").is_none());
        assert!(!v.to_string().contains("hunter2"));
    }

    #[test]
    fn non_admins_never_see_host_paths_or_free_form_fields() {
        for vmid in [112, 200] {
            let v = detail(vmid, false);
            assert_eq!(v["full"], false);
            let text = v.to_string();
            for secret in SECRETS {
                assert!(!text.contains(secret), "{vmid}: {secret} in {text}");
            }
        }
        let v = detail(112, false);
        assert_eq!(v["config"]["lxc"]["rootfs"]["size"], "8G");
        assert_eq!(v["isolation"]["devices"][0]["class"], "sensitive");
        let mp0 = v["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["key"] == "mp0")
            .unwrap();
        assert_eq!(mp0["class"], "ordinary");
        assert!(mp0.get("source").is_none());
        let v = detail(200, false);
        assert!(v["config"]["qemu"]["scsi"].get("1").is_none());
        assert!(v["config"]["qemu"]["scsi"].get("0").is_some());
        let keys: Vec<&str> = v["passthrough"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["key"].as_str().unwrap())
            .collect();
        for k in [
            "hostpci0",
            "usb0",
            "serial0",
            "parallel0",
            "virtiofs0",
            "cdrom",
            "efidisk0",
            "tpmstate0",
            "ivshmem",
            "audio0",
            "affinity",
            "meta",
            "amd-sev",
            "intel-tdx",
        ] {
            assert!(keys.contains(&k), "{k} missing from {keys:?}");
        }
        let iso = &detail(112, false)["isolation"];
        assert!(iso["idmap"].as_array().unwrap().is_empty());
        assert!(iso["deviceRules"].as_array().unwrap().is_empty());
        assert!(iso.get("apparmorProfile").is_none() || iso["apparmorProfile"].is_null());
    }

    #[test]
    fn an_lxc_without_the_unprivileged_key_is_privileged() {
        let cfg = crate::pve_config::lxc_from_conf("t", "hostname: x\n");
        assert!(lxc_isolation(&cfg, false).privileged);
        let cfg = crate::pve_config::lxc_from_conf("t", "unprivileged: 1\n");
        assert!(!lxc_isolation(&cfg, false).privileged);
    }

    #[test]
    fn host_paths_are_classified() {
        assert_eq!(host_path_class("/etc/ssh"), "sensitive");
        assert_eq!(host_path_class("/var/lib/docker/"), "sensitive");
        assert_eq!(host_path_class("/mnt/media"), "ordinary");
    }

    #[test]
    fn traversal_shapes_cannot_hide_a_sensitive_path() {
        for path in [
            "/mnt/../etc/shadow",
            "//etc/x",
            "/etc/./pve",
            "/mnt/../../etc",
            "../etc",
            "/var/lib/lxc/101",
            "/home/user",
            "/usr/bin",
        ] {
            assert_eq!(host_path_class(path), "sensitive", "{path}");
        }
        assert_eq!(host_path_class("/mnt/./media//x/../y"), "ordinary");
    }

    #[test]
    fn unknown_vmid_is_an_error() {
        let (out, _) = record_api_calls(routes, || guest_detail("pve", 999, false));
        assert!(out.unwrap_err().to_string().contains("guest 999 not found"));
    }

    fn caller(role: &str) -> CallerIdentity {
        CallerIdentity {
            user_id: "u".into(),
            username: "op".into(),
            role: role.into(),
            can_mutate: role == "admin",
        }
    }

    #[test]
    fn only_a_verified_admin_sees_host_detail() {
        let ctx = || {
            ToolCtx::new(std::sync::Arc::new(
                plugin_toolkit::contract::config::Config::sandboxed(),
            ))
        };
        let mut relayed = ctx().with_auth(caller("admin"));
        relayed.register_service(plugin_toolkit::contract::mesh_relay::RelayingPeer(
            "peer".into(),
        ));
        assert!(shows_host_detail(&ctx().with_auth(caller("admin"))));
        assert!(!shows_host_detail(&relayed));
        assert!(!shows_host_detail(&ctx().with_auth(caller("read"))));
        assert!(!shows_host_detail(&ctx()));
    }

    #[test]
    fn config_raw_refuses_a_non_admin_and_a_missing_caller() {
        for who in [None, Some(caller("read"))] {
            let (out, calls) =
                record_api_calls(routes, || guest_config_raw("pve", 200, who.as_ref()));
            let err = out.unwrap_err().to_string();
            assert!(err.contains("permission denied (ref "), "{err}");
            assert!(calls.is_empty());
        }
    }

    #[test]
    fn config_raw_returns_the_wire_config_for_an_admin() {
        let admin = caller("admin");
        let (out, _) = record_api_calls(routes, || guest_config_raw("pve", 200, Some(&admin)));
        let out = out.unwrap();
        assert_eq!(out.config["cipassword"], REDACTED);
        assert!(!out.config.to_string().contains("hunter2"));
        assert_eq!(
            out.config["net0"],
            "virtio=BC:24:11:DD:EE:FF,bridge=vmbr1,firewall=1"
        );
    }

    #[test]
    fn a_config_api_error_is_a_clean_error() {
        let out = plugin_toolkit::capsink::with_cap_sink(
            Box::new(|_: &str, raw: &str| {
                let (method, path, _) = crate::test_support::api_call_route(raw);
                if path.ends_with("/config") {
                    Err("upstream HTTP 500".to_string())
                } else {
                    Ok(routes(&method, &path))
                }
            }),
            || guest_detail("pve", 112, false),
        );
        let err = format!("{:#}", out.unwrap_err());
        assert!(err.contains("lxc 112 config"), "{err}");
        assert!(err.contains("upstream HTTP 500"), "{err}");
    }

    #[test]
    fn only_the_typed_tool_is_tool_callable() {
        use plugin_toolkit::abi::{ToolDef, ToolFlag, ToolRole};
        let manifest: Vec<ToolDef> = plugin_toolkit::serde_json::from_str(
            &plugin_toolkit::tool_registry::registered_manifest_json(),
        )
        .unwrap();
        let find = |name: &str| {
            manifest
                .iter()
                .find(|t| t.name == name)
                .unwrap_or_else(|| panic!("{name} not registered"))
        };
        assert!(find("proxmox.guest.config").has(ToolFlag::ToolCallable));
        assert_eq!(find("proxmox.guest.config").role, ToolRole::Read);
        assert!(!find("proxmox.guest.config_raw").has(ToolFlag::ToolCallable));
        assert_eq!(find("proxmox.guest.config_raw").role, ToolRole::Admin);
        for verb in [
            "proxmox.guest.mounts",
            "proxmox.guest.unprivileged",
            "proxmox.guest.mount.to_volume",
        ] {
            assert_eq!(find(verb).role, ToolRole::Admin, "{verb}");
        }
        let allowlist = ["proxmox.guest.config", "proxmox.guest.label.audit"];
        for t in &manifest {
            if !allowlist.contains(&t.name.as_str()) {
                assert!(
                    !t.has(ToolFlag::ToolCallable),
                    "{} must not be tool_callable",
                    t.name
                );
            }
        }
    }
}
