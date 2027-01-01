pub struct ProcInfo {
    pub comm: String,
    pub cgroup: String,
    pub cmdline_empty: bool,
}

const ALLOWED_PREFIXES: &[&str] = &[
    "pve",
    "pmxcfs",
    "pvefw",
    "spiceproxy",
    "qmeventd",
    "pvescheduler",
    "qemu",
    "kvm",
    "corosync",
    "pmxcfs",
    "cfs",
    "lxc",
    "lxcfs",
    "zed",
    "zfs",
    "spl",
    "z_",
    "arc_",
    "txg",
    "ceph",
    "systemd",
    "init",
    "user@",
    "user-",
    "session-",
    "(sd-",
    "dbus",
    "polkit",
    "logind",
    "sshd",
    "ssh-agent",
    "cron",
    "crond",
    "rsyslog",
    "syslog",
    "chrony",
    "ntpd",
    "ntp",
    "smartd",
    "irqbalance",
    "rpcbind",
    "rpc.",
    "rpc_",
    "watchdog",
    "ksm",
    "apparmor",
    "auditd",
    "getty",
    "agetty",
    "login",
    "master",
    "qmgr",
    "pickup",
    "tlsmgr",
    "postfix",
    "dhclient",
    "ifup",
    "ifupdown",
    "networkd",
    "resolved",
    "unattended",
    "packagekit",
    "uuidd",
    "gpg-agent",
    "bash",
    "-bash",
    "sh",
    "zsh",
    "dash",
    "sudo",
    "su",
    "tmux",
    "screen",
    "nano",
    "vim",
    "less",
    "sleep",
    "top",
    "htop",
    "watch",
    "tail",
    "journalctl",
    "scp",
    "rsync",
    "orca",
];

fn systemd_unit(cgroup: &str) -> Option<String> {
    cgroup
        .split('/')
        .rev()
        .find_map(|seg| seg.strip_suffix(".service"))
        .filter(|u| !u.is_empty())
        .map(|u| u.to_string())
}

fn in_container_guest(cgroup: &str) -> bool {
    cgroup.contains("/lxc/") || cgroup.contains("/lxc.payload")
}

fn is_allowed(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    if n.is_empty() {
        return true; // nothing to flag
    }
    ALLOWED_PREFIXES.iter().any(|p| n.starts_with(p))
}

pub fn classify(p: &ProcInfo) -> Option<String> {
    if p.cmdline_empty {
        return None; // kernel thread
    }
    if in_container_guest(&p.cgroup) {
        return None; // runs inside an LXC guest, not on the host
    }
    let unit = systemd_unit(&p.cgroup);
    if is_allowed(&p.comm) || unit.as_deref().map(is_allowed).unwrap_or(false) {
        return None;
    }
    Some(unit.unwrap_or_else(|| p.comm.trim().to_string()))
}

pub fn scan_host_workloads() -> Vec<String> {
    if !std::path::Path::new("/etc/pve").exists() {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut labels = std::collections::BTreeSet::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        else {
            continue; // not a pid dir
        };
        let base = format!("/proc/{pid}");
        let cmdline_empty = std::fs::read(format!("{base}/cmdline"))
            .map(|b| b.iter().all(|&c| c == 0))
            .unwrap_or(true);
        let comm = std::fs::read_to_string(format!("{base}/comm"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let cgroup = std::fs::read_to_string(format!("{base}/cgroup")).unwrap_or_default();
        if let Some(label) = classify(&ProcInfo {
            comm,
            cgroup,
            cmdline_empty,
        }) {
            labels.insert(label);
        }
    }
    labels.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(comm: &str, cgroup: &str, cmdline_empty: bool) -> ProcInfo {
        ProcInfo {
            comm: comm.into(),
            cgroup: cgroup.into(),
            cmdline_empty,
        }
    }

    #[test]
    fn flags_rogue_service_by_unit_name() {
        assert_eq!(
            classify(&info("minio", "0::/system.slice/minio.service", false)).as_deref(),
            Some("minio")
        );
        assert_eq!(
            classify(&info(
                "act_runner",
                "0::/system.slice/gitea-runner.service",
                false
            ))
            .as_deref(),
            Some("gitea-runner")
        );
    }

    #[test]
    fn flags_rogue_process_with_no_systemd_unit_by_comm() {
        assert_eq!(
            classify(&info(
                "act_runner",
                "0::/user.slice/user-0.slice/session-3.scope",
                false
            ))
            .as_deref(),
            Some("act_runner")
        );
    }

    #[test]
    fn allows_hypervisor_and_base_stack() {
        for (comm, cg) in [
            ("pvedaemon", "0::/system.slice/pvedaemon.service"),
            ("pveproxy", "0::/system.slice/pveproxy.service"),
            ("qemu-system-x86", "0::/qemu.slice/100.scope"), // truncated comm
            ("corosync", "0::/system.slice/corosync.service"),
            (
                "systemd-journal",
                "0::/system.slice/systemd-journald.service",
            ), // truncated
            ("sshd", "0::/system.slice/ssh.service"),
            ("zed", "0::/system.slice/zfs-zed.service"),
            ("pmxcfs", "0::/system.slice/pve-cluster.service"),
            ("orca", "0::/system.slice/orca.service"),
        ] {
            assert_eq!(
                classify(&info(comm, cg, false)),
                None,
                "should allow {comm}"
            );
        }
    }

    #[test]
    fn ignores_kernel_threads() {
        assert_eq!(classify(&info("kworker/0:1", "0::/", true)), None);
        assert_eq!(classify(&info("z_wr_iss", "0::/", true)), None);
    }

    #[test]
    fn ignores_processes_inside_lxc_guests() {
        assert_eq!(
            classify(&info(
                "minio",
                "0::/lxc/116/ns/system.slice/minio.service",
                false
            )),
            None
        );
        assert_eq!(
            classify(&info(
                "node",
                "0::/lxc.payload.108/system.slice/app.service",
                false
            )),
            None
        );
    }

    #[test]
    fn interactive_admin_shells_are_not_flagged() {
        assert_eq!(
            classify(&info(
                "bash",
                "0::/user.slice/user-0.slice/session-1.scope",
                false
            )),
            None
        );
    }

    #[test]
    fn systemd_unit_parses_service_leaf() {
        assert_eq!(
            systemd_unit("0::/system.slice/minio.service").as_deref(),
            Some("minio")
        );
        assert_eq!(
            systemd_unit("0::/system.slice/system-getty.slice/getty@tty1.service").as_deref(),
            Some("getty@tty1")
        );
        assert_eq!(systemd_unit("0::/qemu.slice/100.scope"), None);
        assert_eq!(systemd_unit("0::/"), None);
    }
}
