# Guest standard: root console autologin and a backup-gated `update`

Every LXC is held to two things beyond its resource floor:

- **Root console autologin.** The PVE console logs straight in as root.
- **A one-word `update`.** It runs the container's updater only after orca has
  backed the container up.

`unit.detail` does not probe guests, so every guest is held to the resource
floor only.

## Security notes

- With autologin, PVE's `VM.Console` privilege on a container **equals root in
  that container**. Grant console access accordingly.
- The `update` gate is a **safety interlock**, not a security control. It stops
  an operator from updating without a fresh restore point. Root in the
  container can always run the updater directly.

## The unit `update` action

`unit.update action=update` on an LXC returns a plan under `"dryRun": true` in
the payload and touches nothing, not even a read in the container. Applying it
is unsupported: running commands in an LXC needs an in-guest orca member,
because the PVE REST API cannot exec in or write files into a container.

The plan lists:

1. A vzdump backup of the CT, waited on, to the payload's `storage` or the
   node's first backup storage. A failed backup aborts the update.
2. The backup reference written to `/run/orca-update-backup.json`, which opens
   the in-guest gate for an hour.
3. The updater, resolved from a probe at apply time: `/usr/bin/update` when
   present, otherwise `apt-get` on Debian/Ubuntu (run as the oneshot unit
   `orca-guest-update.service`, so the exec timeout cannot kill dpkg
   mid-upgrade) or `apk` on Alpine. An explicit updater that does not fit the
   OS is refused, for example `apt` on Alpine, or `community` without
   `/usr/bin/update`.
