use plugin_toolkit::prelude::*;

use crate::GuestKind;

pub const ORCA_TAG: &str = "orca-managed";
pub const BLOCK_BEGIN: &str = "<!-- orca-managed -->";
pub const BLOCK_END: &str = "<!-- /orca-managed -->";

pub const ROLES: &[(&str, &[&str])] = &[
    (
        "media",
        &[
            "plex",
            "jellyfin",
            "emby",
            "sonarr",
            "radarr",
            "lidarr",
            "readarr",
            "prowlarr",
            "bazarr",
            "mylar",
            "komga",
            "kavita",
            "audiobookshelf",
            "calibre",
            "lazylibrarian",
            "qbittorrent",
            "sabnzbd",
            "nzbget",
            "immich",
            "navidrome",
            "tautulli",
            "overseerr",
            "jellyseerr",
            "libation",
            "media",
        ],
    ),
    (
        "backup",
        &[
            "pbs",
            "backup",
            "restic",
            "borg",
            "duplicati",
            "kopia",
            "urbackup",
        ],
    ),
    (
        "ci",
        &[
            "runner",
            "ci",
            "jenkins",
            "drone",
            "woodpecker",
            "buildkite",
        ],
    ),
    (
        "ai",
        &[
            "ollama",
            "llm",
            "lmstudio",
            "openwebui",
            "comfyui",
            "whisper",
            "localai",
            "vllm",
        ],
    ),
    (
        "network",
        &[
            "adguard",
            "pihole",
            "unbound",
            "dns",
            "tailscale",
            "headscale",
            "wireguard",
            "nginx",
            "traefik",
            "caddy",
            "haproxy",
            "opnsense",
            "pfsense",
            "proxy",
            "gateway",
        ],
    ),
    (
        "storage",
        &[
            "nas",
            "nfs",
            "samba",
            "smb",
            "truenas",
            "garage",
            "minio",
            "ceph",
            "zfs",
            "storage",
            "seaweedfs",
        ],
    ),
    (
        "home",
        &[
            "homeassistant",
            "hass",
            "zwave",
            "zigbee",
            "zigbee2mqtt",
            "z2m",
            "mosquitto",
            "mqtt",
            "nodered",
            "esphome",
        ],
    ),
    (
        "infra",
        &[
            "gitea",
            "forgejo",
            "vault",
            "hydra",
            "authentik",
            "keycloak",
            "postgres",
            "mariadb",
            "mysql",
            "redis",
            "docker",
            "portainer",
            "zot",
            "registry",
            "orca",
            "grafana",
            "prometheus",
            "loki",
            "uptime",
        ],
    ),
];

#[orca::object(eq, verbatim)]
pub struct GuestLabels {
    pub tags: Vec<String>,
    pub description: String,
}

pub fn kind_tag(kind: GuestKind) -> &'static str {
    match kind {
        GuestKind::Qemu => "vm",
        GuestKind::Lxc => "lxc",
    }
}

pub fn normalize_tag(raw: &str) -> Option<String> {
    let mapped: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let tag = mapped
        .trim_start_matches(['-', '+', '.'])
        .trim_end_matches('-');
    (!tag.is_empty()).then(|| tag.to_string())
}

pub fn merge_tags(existing: &[String], wanted: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in existing.iter().chain(wanted) {
        if !out.iter().any(|o| o.eq_ignore_ascii_case(t)) {
            out.push(t.clone());
        }
    }
    out
}

fn name_tokens(name: &str) -> Vec<String> {
    name.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

fn keyword_matches(token: &str, keyword: &str) -> bool {
    token == keyword || (keyword.len() >= 4 && token.starts_with(keyword))
}

pub fn known_role(tag: &str) -> Option<&'static str> {
    ROLES
        .iter()
        .find(|(role, _)| role.eq_ignore_ascii_case(tag))
        .map(|(role, _)| *role)
}

pub fn derive_role(name: &str, tags: &[String]) -> Option<(&'static str, Option<&'static str>)> {
    let tokens = name_tokens(name);
    let by_name = ROLES.iter().find_map(|(role, keywords)| {
        keywords
            .iter()
            .find(|k| tokens.iter().any(|t| keyword_matches(t, k)))
            .map(|k| (*role, *k))
    });
    match (tags.iter().find_map(|t| known_role(t)), by_name) {
        (Some(role), keyword) => Some((role, keyword.map(|(_, k)| k))),
        (None, Some((role, k))) => Some((role, Some(k))),
        (None, None) => None,
    }
}

pub fn scheme_tags(
    kind: GuestKind,
    role: Option<&str>,
    stack: Option<&str>,
    extra: &[String],
) -> Vec<String> {
    let mut raw = vec![kind_tag(kind).to_string()];
    raw.extend(role.map(str::to_string));
    raw.push(ORCA_TAG.to_string());
    raw.extend(stack.map(|s| format!("stack-{s}")));
    raw.extend(extra.iter().cloned());
    let normalized: Vec<String> = raw.iter().filter_map(|t| normalize_tag(t)).collect();
    merge_tags(&[], &normalized)
}

pub fn service_text(
    service: Option<&str>,
    derived: Option<(&str, Option<&str>)>,
    kind: GuestKind,
) -> String {
    match (service.map(str::trim).filter(|s| !s.is_empty()), derived) {
        (Some(s), _) => s.to_string(),
        (None, Some((role, Some(keyword)))) => format!("{keyword} ({role})"),
        (None, Some((role, None))) => format!("{role} service"),
        (None, None) => format!("{} guest; service not yet described", kind_tag(kind)),
    }
}

pub fn orca_block(name: &str, service: &str, unit_id: &str) -> String {
    format!(
        "{BLOCK_BEGIN}\n**{name}**: {service}\n\nManaged by orca. Unit id: `{unit_id}`\n{BLOCK_END}"
    )
}

#[allow(clippy::too_many_arguments)]
pub fn labels_for(
    kind: GuestKind,
    name: &str,
    unit_id: &str,
    role: Option<&str>,
    service: Option<&str>,
    stack: Option<&str>,
    extra: &[String],
    existing: &[String],
) -> GuestLabels {
    let hint = merge_tags(existing, extra);
    let derived = match role {
        Some(r) => Some((r, None)),
        None => derive_role(name, &hint),
    };
    GuestLabels {
        tags: scheme_tags(kind, derived.map(|(r, _)| r), stack, extra),
        description: orca_block(name, &service_text(service, derived, kind), unit_id),
    }
}

pub fn unit_id(cluster: Option<&str>, endpoint: &str, kind: GuestKind, vmid: u64) -> String {
    crate::unit_provider::canonical_id(cluster, endpoint, kind_tag(kind), vmid)
}

#[orca::object(args, no_default, verbatim)]
pub struct GuestLabelAuditArgs {
    #[orca(description = "Registered endpoint. Omit to audit every enabled endpoint.")]
    #[arg(long)]
    #[orca(default)]
    pub endpoint: Option<String>,
    #[orca(description = "Limit to one node.")]
    #[arg(long)]
    #[orca(default)]
    pub node: Option<String>,
    #[orca(description = "Include guests with no issues.")]
    #[arg(long)]
    #[orca(default)]
    pub all: bool,
}

#[orca::object(args, no_default, verbatim)]
pub struct GuestLabelApplyArgs {
    #[arg(long)]
    pub endpoint: String,
    #[orca(description = "Guest ids (VM or LXC) to label.")]
    #[arg(long)]
    #[orca(default)]
    pub vmid: Vec<u64>,
    #[orca(description = "Label every guest on the endpoint (or `node`).")]
    #[arg(long)]
    #[orca(default)]
    pub all: bool,
    #[orca(description = "Limit `all` to one node.")]
    #[arg(long)]
    #[orca(default)]
    pub node: Option<String>,
    #[orca(description = "Role tag; derived from the guest name or tags when omitted.")]
    #[arg(long)]
    #[orca(default)]
    pub role: Option<String>,
    #[orca(description = "What the service is, for the description.")]
    #[arg(long)]
    #[orca(default)]
    pub service: Option<String>,
    #[orca(description = "Orca stack, tagged `stack-<stack>`.")]
    #[arg(long)]
    #[orca(default)]
    pub stack: Option<String>,
    #[orca(description = "Extra tags (orca unit tags and the like).")]
    #[arg(long)]
    #[orca(default)]
    pub tags: Vec<String>,
    #[orca(description = "New clean name; only with a single `vmid`.")]
    #[arg(long)]
    #[orca(default)]
    pub name: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_derives_from_name_tokens_or_existing_tags() {
        assert_eq!(
            derive_role("sonarr-4k", &[]),
            Some(("media", Some("sonarr")))
        );
        assert_eq!(
            derive_role("gitea-runner-1", &[]),
            Some(("ci", Some("runner")))
        );
        assert_eq!(
            derive_role("adguard", &[]),
            Some(("network", Some("adguard")))
        );
        assert_eq!(
            derive_role("freyr", &["media".into()]),
            Some(("media", None))
        );
        assert_eq!(
            derive_role("sonarr", &["infra".into()]),
            Some(("infra", Some("sonarr")))
        );
        assert_eq!(derive_role("freyr", &[]), None);
        assert_eq!(derive_role("pci-host", &[]), None);
    }

    #[test]
    fn scheme_orders_kind_role_orca_stack_extra() {
        assert_eq!(
            scheme_tags(
                GuestKind::Qemu,
                Some("ai"),
                Some("LLM Stack"),
                &["unit-x".into()]
            ),
            ["vm", "ai", "orca-managed", "stack-llm-stack", "unit-x"]
        );
        assert_eq!(
            scheme_tags(GuestKind::Lxc, None, None, &[]),
            ["lxc", "orca-managed"]
        );
    }

    #[test]
    fn normalized_tags_match_the_pve_charset() {
        for raw in [
            "Media Box",
            "+x",
            ".y",
            "ü-tag",
            "a;b,c",
            "--",
            "Stack_1.2+3",
        ] {
            if let Some(t) = normalize_tag(raw) {
                let mut b = t.bytes();
                let first = b.next().unwrap();
                assert!(
                    first.is_ascii_lowercase() || first.is_ascii_digit() || first == b'_',
                    "{t}"
                );
                assert!(
                    t.bytes().all(|c| c.is_ascii_lowercase()
                        || c.is_ascii_digit()
                        || matches!(c, b'_' | b'+' | b'.' | b'-')),
                    "{t}"
                );
            }
        }
    }
}
