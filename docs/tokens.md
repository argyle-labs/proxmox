# Proxmox API tokens

This plugin talks to Proxmox VE over its REST API (`https://<node>:8006/api2/json`).
Every call authenticates with an **API token** — an `USER@REALM!TOKENID` id paired
with a secret UUID. Tokens are preferred over a password login: they can be scoped,
revoked independently, and never expire a session.

You generate the token by hand on the node (console or root SSH) and give orca the
id + secret. The secret is held in orca's encrypted store (SQLCipher-backed) and marked
`#[secret]` on the endpoint — it is never written to disk in plaintext and never logged.

---

## 1. Manual token (remote / network-first)

Run on the node (console or SSH). The simplest form gives the token the full
privileges of the user it belongs to:

```sh
# root@pam token named "orca", inheriting root's privileges (privsep 0)
pveum user token add root@pam orca --privsep 0 --output-format json
```

Output — **the `value` is shown exactly once**:

```json
{
  "full-tokenid": "root@pam!orca",
  "info": { "privsep": "0" },
  "value": "db67dc0e-eaae-4503-9604-f2f2fdb0004a"
}
```

Give orca:

| field          | value                                            |
| -------------- | ------------------------------------------------ |
| `name`         | a label for this endpoint (e.g. `pve-node1`) |
| `routes`       | one or more `kind` → url (e.g. `lan` → `https://<node>:8006`), tried in order |
| `token_id`     | the `full-tokenid`, e.g. `root@pam!orca`         |
| `token_secret` | the `value` UUID (secret — stored in the secrets domain) |
| `insecure`     | `true` for the default self-signed certificate   |
| `enabled`      | `true` to use the endpoint; `false` to soft-disable without deleting |

Verify the token directly:

```sh
curl -sk https://<node>:8006/api2/json/version \
  -H "Authorization: PVEAPIToken=root@pam!orca=<value>"
# {"data":{"version":"9.1.9",...}}
```

### Least-privilege variant (recommended for standing use)

`--privsep 0` is convenient for a quick validation but grants root. For a token orca
keeps, create a dedicated user + role with only the privileges the plugin needs and
leave privilege separation on (`--privsep 1`, the default):

```sh
# OrcaOps: every privilege the plugin's runtime operations check (guest
# lifecycle, config, guest agent, NICs on SDN bridges, backup jobs, host logs)
# but NO User.Modify / Permissions.Modify / Realm.* — a leaked runtime token
# cannot create users or escalate.
sudo /usr/sbin/pveum role add OrcaOps -privs "VM.Audit VM.PowerMgmt VM.Console \
  VM.Config.Disk VM.Config.CPU VM.Config.Memory VM.Config.Network \
  VM.Config.Options VM.Config.Cloudinit VM.Config.CDROM VM.Config.HWType \
  VM.Allocate VM.Clone VM.Backup VM.GuestAgent.Audit VM.GuestAgent.Unrestricted \
  Datastore.Audit Datastore.AllocateSpace Datastore.AllocateTemplate \
  Sys.Audit Sys.Console Sys.Syslog Sys.Modify Pool.Audit SDN.Audit SDN.Use Mapping.Audit"

# a token-only user in the PVE realm
sudo /usr/sbin/pveum user add orca@pve

# grant the role at the root path (or scope to a pool/node for tighter blast radius)
sudo /usr/sbin/pveum acl modify / --users orca@pve --roles OrcaOps

# the token, privilege-separated: its ACL is intersected with the user's
sudo /usr/sbin/pveum user token add orca@pve orca --privsep 1 --comment 'orca runtime' --output-format json

# privsep tokens start with NO privileges of their own — grant the role to the token id too
sudo /usr/sbin/pveum acl modify / --tokens 'orca@pve!orca' --roles OrcaOps
```

A privilege-separated token only gets privileges its user also has, so every
grant goes to both `orca@pve` and `orca@pve!orca`. `pveum` is not on a non-root
user's `PATH`: run it as `sudo /usr/sbin/pveum`.

On a **cluster**, users / roles / ACLs / tokens live in the shared config
(`/etc/pve`), so run this once on any member node and it applies fleet-wide.
`role add` / `acl modify` are idempotent; re-running only rotates the token.

### Store the secret in 1Password

The one-time `value` is the durable credential — put it in 1Password (or your
secrets manager) as the source of truth, then hand it to orca. The token secret
never needs to be typed again; rotation re-mints it.

```sh
# personal 1Password, "orca" vault (any vault name works — orca is the convention)
op item create --vault orca --category "API Credential" \
  --title "orca@pve — <cluster> PVE runtime token" \
  "credential=<value>" "token id[text]=orca@pve!orca" "cluster[text]=<name>"
```

### Register the cluster in orca

A PVE cluster answers the same API on every member node, so declare it in your
config repo as **one endpoint with one route per node** — orca tries them in order
and falls through on a dead node. The token secret is a secret reference, never a
plaintext value. Verify with `unit.list --kind lxc`, which enumerates the cluster's
guests.

### Managing tokens

```sh
pveum user token list root@pam --output-format json   # list
pveum user token remove root@pam orca                  # revoke
```

---

## Notes

- Proxmox ships a self-signed cert on `:8006`. Set `insecure = true`, or install the
  node's CA and leave it `false`.
- Token ids are permanent once issued; to "rotate" you add a new token and remove the
  old one (there is no in-place secret reset).
- A PVE cluster exposes the same API on every member node's `:8006`; declare one
  route per node you can reach and orca falls through them in order, so the
  endpoint stays live even when one node is down.
