<p align="center">
  <img src="assets/icon-256.png" width="120" alt="proxmox" />
</p>

# proxmox

[Proxmox VE](https://www.proxmox.com/) is a virtualization platform for KVM VMs and LXC containers. This first-party [orca](https://github.com/argyle-labs/orca) plugin **connects orca to existing Proxmox nodes over their REST API** (`https://<node>:8006`) — it deploys nothing itself.

It works two ways, both documented:

- **With orca** — register nodes, then drive guests + inspect the cluster through orca's generic surfaces plus a few proxmox-specific tools.
- **Without orca (standalone)** — stand up Proxmox itself (bare-metal or nested VM) and generate an API token by hand. See the guides below.

---

## Run it without orca

- **Install Proxmox VE** — bare-metal *or* nested in a VM: [docs/setup.md](docs/setup.md).
- **Generate an API token** for the plugin to authenticate with: [docs/tokens.md](docs/tokens.md).

Proxmox listens on `:8006` (self-signed cert by default). Nothing else is deployed — the plugin is a client of that endpoint.

---

## With orca

### 1. Register nodes — the endpoint registry

`proxmox.*` is the registry of Proxmox **endpoints**. The token secret is stored via orca's **secrets domain** (`#[secret]`), never plaintext in the row.

| command | what it does |
| --- | --- |
| `proxmox.create` | register an endpoint (one or more `--address kind=url`, `token_id`, `token_secret`, `insecure`, `enabled`) |
| `proxmox.list` | list registered endpoints (secret excluded) |
| `proxmox.detail` | show one endpoint (secret excluded) |
| `proxmox.update` | edit an endpoint's address / token / flags |
| `proxmox.delete` | unregister an endpoint |

Each endpoint carries an ordered **address fallback list** rather than a single URL. Register one or more paths — `--address fqdn=https://pve.example.com --address lan=http://<ip>:8006 --address tailscale=https://<ts-name>:8006` — and orca tries each enabled entry in order, caching the last-known-good path and falling through on a connect error. The free-form `kind` label doubles as the locality class the fewest-hop router uses to prefer the cheapest reachable path.

### 2. Manage guests — the generic unit surface

Every VM and LXC across every enabled endpoint is a **unit** (`kind = vm` or `lxc`). Drive them through orca's five-verb `unit` surface — no proxmox-specific verbs:

| verb | action(s) | what it does |
| --- | --- | --- |
| `list` | — | enumerate guests across the cluster (`/cluster/resources`) |
| `detail` | — | inspect one guest (typed, proxmox-rich payload); held to the resource floor |
| `update` | `start` | start the guest |
| `update` | `stop` | hard-stop the guest |
| `update` | `shutdown` | ACPI shutdown |
| `update` | `reboot` | reboot the guest |
| `update` | `backup` | vzdump the guest to backup storage, waited on; returns a `BackupRef` |
| `update` | `restore` | restore the guest in place from a `BackupRef` |
| `update` | `update` | LXC only: returns the backup-then-update plan with `"dryRun": true` in the payload; applying is unsupported (needs in-guest orca member) (see [docs/guest-standard.md](docs/guest-standard.md)) |
| `create` | `provision` | provision a new VM/LXC (needs a typed payload; LXC needs `ostemplate`) |
| `delete` | — | destroy the guest |

### 3. Inspect the cluster + manage access — proxmox tools

| command | what it does |
| --- | --- |
| `proxmox.nodes` | list cluster member nodes for an endpoint |
| `proxmox.node_detail` | list the VMs + LXCs on one node |
| `proxmox.cluster_status` | cluster name, quorum, and node membership for an endpoint |
| `proxmox.cluster_list` | cluster status across all enabled endpoints |
| `proxmox.action` | lifecycle action (`start`/`stop`/`shutdown`/`reboot`) on a VM or LXC *(role: admin)* |
| `proxmox.host_logs` | fetch a node's systemd journal over HTTPS (mirrors `journalctl`) |
| `proxmox.access_bootstrap` | mint/rotate a least-privilege `orca@pve!orca` token via the PVE `/access` API + store it in the secrets domain (see [docs/tokens.md](docs/tokens.md)) |
| `proxmox.access_coverage` | compare the privileges the plugin's operations use (`ORCA_OPS_PRIVS`) with what the endpoint's token holds; each gap comes back as an orca action item with the `sudo /usr/sbin/pveum` grants for both `orca@pve` and its token |
| `proxmox.upstream_remediation` | read-only hook orca core calls when Proxmox refuses an api-surface call: a missing privilege becomes the grant commands, a root-only setting the `pct set` / `qm set` command (see below) |
| `proxmox.thin.audit` | per guest disk on LVM-thin storage: discard active / staged for next start / missing (with the exact value the fix writes), and thin allocation vs in-guest usage for running LXC root filesystems |
| `proxmox.thin.enable_discard` | set `mountoptions=discard` (LXC) / `discard=on` (VM disk) on a guest's thin disks *(role: admin; previews under `dryRun: true`; staged until the guest's next start)* |
| `proxmox.backup_job.list` | scheduled vzdump jobs (`/cluster/backup`): schedule, storage, guest selection, mode, compress, notes template, retention |
| `proxmox.backup_job.upsert` | create or update a vzdump job; `prune_backups` defaults to `keep-last=10` *(role: admin; returns the diff against the current job under `dryRun: true`)* |
| `proxmox.backup_job.delete` | delete a vzdump job *(role: admin; previews under `dryRun: true`)* |
| `proxmox.guest.pxarexclude` | replace an LXC's `/.pxarexclude`. Unsupported: needs in-guest orca member *(role: admin)* |
| `proxmox.guest.standard.audit` | an LXC's guest standard: OS, root console autologin, the orca `update` gate, the app's own updater, and a leftover forced-command backup key. Unsupported: needs in-guest orca member ([docs/guest-standard.md](docs/guest-standard.md)) |
| `proxmox.guest.standard.apply` | install root console autologin and the `update` gate in an LXC. Unsupported: needs in-guest orca member *(role: admin)* |
| `proxmox.guest.update` | back an LXC up through the PVE API, then run its updater through core's `guest.exec` on the CT's node *(role: admin; previews under `dryRun: true`)* |
| `proxmox.guest.label.audit` | every VM and LXC missing tags or a description, or with a default or unclear name, with its current tags, name, description, orca unit id and suggested tags |
| `proxmox.guest.label.apply` | set the default tags (`lxc`/`vm`, role, `orca-managed`, `stack-<stack>`, extras) and an orca-managed description block on one or many guests, keeping existing tags and operator text *(role: admin)* |
| `proxmox.guest.config` | one VM or LXC's PVE config by `endpoint` and `vmid` (node resolved from cluster resources), allowlisted for every caller: only `cores`, `memory`, `sockets`, `ostype`, `onboot`, `unprivileged`, `features`, `hostname`/`name`, each `net*` as `{model, bridge}` (no MAC) and each disk as `{size}`; `cipassword`, `sshkeys`, `cicustom`, `description`, `args`, `hookscript`, `smbios1` and `lxc.*` are never in it. An LXC also gets `lxcIsolation`: `unprivileged`, `privileged`, `capDrop`, `capKeep`, `seccompProfile`, `mountAuto`, `idmapCount`, `fuse`, `mount`, `apparmorProfile`, `nesting`, `keyctl`, its device allow/deny rules in order, and raw `lxc.mount.entry` and mount-point entries (host path reduced to a basename plus `sensitive`/`ordinary`, and per mount point `readOnly`) *(role: read; tool_callable)* |
| `proxmox.guest.config_raw` | the same config unfiltered. Not callable through `tool.call` *(role: admin)* |
| `proxmox.guest.migration.plan` | what moves from `sourceVmid` to its replacement `targetVmid`: hostname, each `netN` MAC and IP, merged tags, the orca system id, the config keys and mounts that carry over, the vzdump jobs and firewall rules/ipsets that follow, and every conflict. Gateway guests (OPNsense, pfSense, or tagged `gateway`) are refused. Reads only *(role: admin)* |
| `proxmox.guest.file_pull` | copy a file out of a guest. Unsupported for LXC (needs in-guest orca member); refused for VMs *(role: admin)* |
| `proxmox.lxc_data.plan` | per LXC on this node: its mounts, the app's data paths (per-app table), where each lives (rootfs / volume / bind) and how it is backed up (vzdump / `lxc-bind` host capture / uncovered) |

> `proxmox.action` overlaps with the unit `update` verb — both power-manage a guest. Use the unit surface for orca-managed fleet lifecycle; `proxmox.action` is the direct tool form.

Under the hood the plugin also contributes three **domain backends** over the plugin-toolkit capability seams — `cluster_roster` (fleet grouping), `topology` (parent-host nesting), and `unit` (the surface above) — registered automatically when orca spawns the plugin subprocess.

## Credentials

The plugin authenticates with a PVE API token. [docs/tokens.md](docs/tokens.md) covers both paths: generate one **by hand** (network-first / remote), or have the plugin **self-provision** a least-privilege token via `proxmox.access_bootstrap`. The secret is held in orca's secrets domain and never written in plaintext.

### Generated API verbs and permissions

Every PVE API operation is also surfaced as a generated `proxmox.<method>_<op>` verb. Writes are *role: admin* and core planned: they apply by default and `dryRun: true` returns the plan. GETs are not core planned, except the action-like GETs in [specs/gated_gets.txt](specs/gated_gets.txt) (node-side fetches and scans, consoles and tunnels, guest and backup file contents, credential and cluster-join reads), which are core planned like writes. Only the GET paths in [specs/read_allowlist.txt](specs/read_allowlist.txt) (inventory and status listings) are *role: read*; every other GET — guest configs, snapshot and storage content listings, file reads, logs, consoles, `/access`, scans, notification and ACME settings — is *role: admin*.

PVE permissions are not applied per orca caller: every verb runs as the endpoint's single token, so the orca role is the only per-caller check. Follow-up:

- [ ] Run the read-role surface under a separate `PVEAuditor` token so a read-role caller is also limited on the PVE side.

## Backups

The `pve-node-state` kind has one slot per node (node-scoped API reads; root-only host files have no PVE API and are listed in `api/SKIPPED`) and one `cluster:<name>` slot for cluster-scoped reads, keyed on the cluster name from `/cluster/status` (`endpoint/<endpoint>` on a standalone node, which needs `/cluster/status` to list exactly the one node `/nodes` lists). Slot ids recorded under the older `cluster:<endpoint>` form are orphaned by this key change. The cluster slot captures `access/users` once, which includes user PII (emails, names, comments) but no secrets: tokens are not listed. ACLs are not capturable with the runtime token and are listed in `api/SKIPPED`. When `/cluster/status` confirms a standalone node, `GET /nodes` stands in for `/cluster/config/nodes` and the absent totem is recorded in `api/SKIPPED`; on a cluster, a failed membership read fails the slot. Until orca core reads the `partial` field, a partial result's `note` starts with `PARTIAL: <n> warnings`.

## Layout

- `src/lib.rs` — config, error types, PVE fetch helpers.
- `src/tools.rs` — endpoint registry (`endpoint_resource!`) + node/cluster inspection + `proxmox.action` + `host_logs`.
- **Root password optional.** orca operates without `root@pam`. With the orca secret `proxmox.<endpoint>.root_password` stored, every root-only call signs in as `root@pam`: guest bind mounts (`mpN` with a host path), root-only create settings, replacing a bind mount point with a volume, and the restore of a privileged→unprivileged LXC conversion. Without it, each returns action-required steps instead (`sudo /usr/sbin/pct set …`, or `vzdump` + `pct restore --rootfs … --mpN … --unprivileged 1`, each volume on its own storage), kept as orca action items; the conversion refuses before stopping or backing up anything. After running a bind-mount step on the node, apply the mount again.
- `src/remediation.rs` — maps Proxmox refusals to orca action items. orca never runs a root command: `Permission check failed (<path>, <priv>)` becomes `sudo /usr/sbin/pveum acl modify <path> --users orca@pve` and `--tokens 'orca@pve!orca'` with the narrowest built-in role; a root-only setting (`keyctl` and other LXC features except nesting, `devN` passthrough, bind mounts, hookscripts) becomes `sudo /usr/sbin/pct set <vmid> --<key> <value>` on a cluster node. A create carrying root-only settings creates the guest without them and returns the command as `actionRequired`.
- `src/access.rs` — `proxmox.access_bootstrap`: least-privilege identity via the `/access` REST API.
- `src/thin_discard.rs` — `proxmox.thin.{audit,enable_discard}`: LVM-thin discard drift + allocation divergence.
- `src/unit_provider.rs` — the five-verb `vm` + `lxc` surface.
- `src/guest_standard.rs` — `proxmox.guest.standard.{audit,apply}` + `proxmox.guest.update`: console autologin and the backup-gated `update`.
- `src/guest_config.rs` — a guest's PVE config: `proxmox.guest.config` (allowlisted) and `proxmox.guest.config_raw` (admin, unfiltered).
- `src/guest_migration.rs` — `proxmox.guest.migration.plan`: the read-only plan for handing a guest's identity and config to a replacement.
- `src/lxc_guest.rs` — in-container I/O trait; `SeamIo` calls core's `guest.exec` / `guest.write_file` (`tool.call`), routed to the orca member on the CT's PVE node.
- `src/registration.rs`, `src/cluster_roster_impl.rs`, `src/topology.rs` — the three domain-backend registrations + impls.
- `specs/`, `spec-tools/`, `examples/pve_to_openapi.rs` — convert Proxmox's `apidoc.js` into the vendored OpenAPI spec (`build.rs` codegens the typed client).
- `docs/` — [setup.md](docs/setup.md) (install Proxmox), [tokens.md](docs/tokens.md) (API tokens), [guest-standard.md](docs/guest-standard.md) (console autologin + `update` gate).
- `assets/` — plugin icon.
