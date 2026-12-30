<p align="center">
  <img src="assets/icon-256.png" width="120" alt="proxmox" />
</p>

# proxmox

[Proxmox VE](https://www.proxmox.com/) is a virtualization platform for KVM VMs and LXC containers. This first-party [orca](https://github.com/argyle-labs/orca) plugin **connects orca to existing Proxmox nodes over their REST API** (`https://<node>:8006`) — it deploys nothing itself.

It works two ways, both documented:

- **With orca** — register nodes as endpoints in your config repo, then drive guests and inspect the cluster through orca's seams. The plugin registers no tools or operations of its own.
- **Without orca (standalone)** — stand up Proxmox itself (bare-metal or nested VM) and generate an API token by hand. See the guides below.

---

## Run it without orca

- **Install Proxmox VE** — bare-metal *or* nested in a VM: [docs/setup.md](docs/setup.md).
- **Generate an API token** for the plugin to authenticate with: [docs/tokens.md](docs/tokens.md).

Proxmox listens on `:8006` (self-signed cert by default). Nothing else is deployed — the plugin is a client of that endpoint.

---

## With orca

### 1. Endpoints

An endpoint is one Proxmox node or cluster: `name`, `token_id`, the token secret (held in orca's secrets domain as `proxmox.<endpoint>.token_secret`, never in the row), `insecure`, optional `bind_roots` (host data roots guest bind-mount sources must sit under), `enabled`, and an ordered list of routes. Endpoints are typed config: declare them in your config repo and orca reconciles them into the plugin's endpoint table. orca tries each route in order, caching the last-known-good path.

### 2. Seams

The plugin serves only orca's seams. Each is registered as a backend when orca spawns the plugin subprocess.

| seam | what proxmox provides |
| --- | --- |
| `unit` | every VM and LXC on every enabled endpoint, as `kind = vm` / `lxc` |
| `cluster_roster` | each endpoint's cluster: name, quorum, member nodes |
| `topology` | a claim per guest (MACs and live IPs) so orca nests guests under their host |
| `host_facts` | this host's corosync cluster name, for its `system` snapshot |
| `diagnostics` | findings with repairs: QEMU guest-agent readiness, guest mounts, host workloads, LXC `/dev/shm` traps |
| `guest_exec` | run a command or write a file in a QEMU guest through the guest agent |
| `guest_mount` | place storage mounts into an LXC as `mpN` binds; with `proxmox.<endpoint>.root_password` stored, root-only binds sign in as `root@pam`, otherwise they return the `pct set` step |
| `backup` | config-backup kinds `pve-config`, `vm`, `lxc`, `lxc-bind`, `pve-node-state` |
| `deploy_target` | one target per configured `(endpoint, lxc / vm)` row |

The `unit` verbs:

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

## Credentials

The plugin authenticates with a PVE API token; [docs/tokens.md](docs/tokens.md) covers creating a least-privilege one. The secret is held in orca's secrets domain and never written in plaintext.

### The PVE client

`build.rs` turns the vendored spec into the api-surface table orca core's executor runs every `api::call` against. The spec is pruned to the paths in [specs/client_paths.txt](specs/client_paths.txt) — the ones the seams call — and every operation is marked `x-orca-no-tool`, so the table is a private client: it adds nothing to orca's API.

Every call runs as the endpoint's single token, so PVE permissions are not applied per orca caller; the seam's own role check is the only per-caller check.

## Backups

The `pve-node-state` kind has one slot per node (node-scoped API reads; root-only host files have no PVE API and are listed in `api/SKIPPED`) and one `cluster:<name>` slot for cluster-scoped reads, keyed on the cluster name from `/cluster/status` (`endpoint/<endpoint>` on a standalone node, which needs `/cluster/status` to list exactly the one node `/nodes` lists). Slot ids recorded under the older `cluster:<endpoint>` form are orphaned by this key change. The cluster slot captures `access/users` once, which includes user PII (emails, names, comments) but no secrets: tokens are not listed. ACLs are not capturable with the runtime token and are listed in `api/SKIPPED`. When `/cluster/status` confirms a standalone node, `GET /nodes` stands in for `/cluster/config/nodes` and the absent totem is recorded in `api/SKIPPED`; on a cluster, a failed membership read fails the slot. Until orca core reads the `partial` field, a partial result's `note` starts with `PARTIAL: <n> warnings`.

## Layout

- `src/main.rs` — the seam registrations.
- `src/lib.rs` — config, error types, PVE fetch helpers.
- `src/tools.rs` — the endpoint table (`endpoint_resource!`, no tools) and endpoint fan-out.
- `src/unit_provider.rs` — the `unit` seam for `vm` + `lxc`.
- `src/cluster_roster_impl.rs`, `src/cluster.rs`, `src/topology.rs` — `cluster_roster`, `host_facts` and `topology`.
- `src/diagnostics.rs`, `src/guest_exec.rs`, `src/guest_mount.rs` — the `diagnostics`, `guest_exec` and `guest_mount` seams.
- `src/backup.rs`, `src/node_state.rs`, `src/bind_mounts.rs` — the config-backup kinds.
- `src/deploy.rs` — the `deploy_target` seam.
- `src/remediation.rs` — maps Proxmox refusals to orca action items. orca never runs a root command: a root-only setting (`keyctl` and other LXC features except nesting, `devN` passthrough, bind mounts, hookscripts) becomes `sudo /usr/sbin/pct set <vmid> --<key> <value>` on a cluster node. A create carrying root-only settings creates the guest without them and returns the command as `actionRequired`.
- `src/guest_standard.rs`, `src/lxc_guest.rs` — the guest standard behind the `unit` `update` plan.
- `specs/`, `spec-tools/`, `examples/pve_to_openapi.rs` — convert Proxmox's `apidoc.js` into the vendored, pruned OpenAPI spec.
- `docs/` — [setup.md](docs/setup.md) (install Proxmox), [tokens.md](docs/tokens.md) (API tokens), [guest-standard.md](docs/guest-standard.md) (console autologin + `update` gate).
- `assets/` — plugin icon.
