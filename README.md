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

### 1. Instances

Each Proxmox endpoint is a core **instance** of plugin `proxmox`. Its config is typed (`ProxmoxInstance`):

| field | meaning |
| --- | --- |
| `base_url` | `https://<node>:8006` (the `/api2/json` root is appended) |
| `token_id` | the PVE API token id, e.g. `orca@pve!orca` |
| `insecure` | accept a self-signed certificate |
| `bind_roots` | host roots guest bind-mount sources must sit under |
| `deploy_targets` | `{kind, node, storage, cores, memory_mb}` placements offered as deploy targets |

The token secret is the instance secret `token_secret`, a secret reference; it is never stored inline.

### 2. Seams

Installing the plugin adds no API operations. It implements core seams:

| seam | what it provides |
| --- | --- |
| `unit` | every VM and LXC as a `vm` / `lxc` unit: list, detail, start/stop/shutdown/reboot, backup, restore, provision, delete |
| `topology` | guest-to-node parent claims with each guest's routes |
| `host_facts` | this host's corosync cluster |
| `diagnostics` | qemu agent, shm traps, overallocation, memory, guest mounts, backup coverage, bind mounts, thin pools, stale snapshots |
| `guest_exec` | exec and file writes inside a VM through the qemu guest agent |
| `guest_mount` | apply and remove guest mounts |
| `backup` | `pve-config`, `vm`, `lxc`, `lxc-bind` and `pve-node-state` backup kinds |
| `deploy_target` | one target per configured `deploy_targets` entry |

## Credentials

The plugin authenticates with a PVE API token. [docs/tokens.md](docs/tokens.md) covers generating one. The secret is an instance secret reference.

## Backups

The `pve-node-state` kind has one slot per node (node-scoped API reads; root-only host files have no PVE API and are listed in `api/SKIPPED`) and one `cluster:<name>` slot for cluster-scoped reads, keyed on the cluster name from `/cluster/status` (`endpoint/<endpoint>` on a standalone node, which needs `/cluster/status` to list exactly the one node `/nodes` lists). Slot ids recorded under the older `cluster:<endpoint>` form are orphaned by this key change. The cluster slot captures `access/users` once, which includes user PII (emails, names, comments) but no secrets: tokens are not listed. ACLs are not capturable with the runtime token and are listed in `api/SKIPPED`. When `/cluster/status` confirms a standalone node, `GET /nodes` stands in for `/cluster/config/nodes` and the absent totem is recorded in `api/SKIPPED`; on a cluster, a failed membership read fails the slot. Until orca core reads the `partial` field, a partial result's `note` starts with `PARTIAL: <n> warnings`.

## Layout

- `src/endpoints.rs` — the instance config type and instance fan-out.
- `src/pve.rs` — PVE REST calls, routed by the operation table `build.rs` generates from `specs/proxmox.openapi.json`.
- `src/unit_provider.rs`, `src/topology.rs`, `src/cluster_roster_impl.rs`, `src/diagnostics.rs`, `src/guest_exec.rs`, `src/guest_mount.rs`, `src/backup.rs`, `src/deploy.rs` — the seam implementations.
- `specs/`, `spec-tools/`, `examples/pve_to_openapi.rs` — convert Proxmox's `apidoc.js` into the vendored OpenAPI spec.
- `docs/` — [setup.md](docs/setup.md), [tokens.md](docs/tokens.md), [guest-standard.md](docs/guest-standard.md).
- `assets/` — plugin icon.
