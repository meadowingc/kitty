# Updating Kitty Sites on the VPS

`scripts/deploy_vps.py` updates the existing `kitty-sites.service` installation.
It does not install a new service, convert the old Kitty database, or edit
Caddy, Backuper or systemd configuration. For a new host, see
[Running the sites edition](running-sites.md).

## Update

Commit and push the changes first. From a Linux checkout with Go 1.25+, GCC,
Python 3.11+ and Chromium available for the browser tests, run:

```sh
python3 scripts/deploy_vps.py
```

The default host is `meadow-ubuntu-8gb-hel1-1`. Pass `--rehearse` to stage
and test without stopping or switching the service, or `--yes` to skip the
confirmation prompt. The updater refuses tracked changes and builds only a
`git archive` of HEAD. Untracked files, local databases and secrets stay local.
It runs the default and release Go tests and the Python deployment tests.

The installer checks the running process, listeners, service unit, backup
sources and public HTTP/Gemini endpoints. It stages a checksummed release,
including the domain timer's `kitty_domains.py`, and runs `kitty check` and
the server as `kitty-sites` on a disposable SQLite copy with private history,
temporary loopback ports and external networking denied. If the rehearsal
changes data or schema, review the migration separately.

For a real update, the installer locks out concurrent backups, stops only
`kitty-sites.service`, confirms shutdown, snapshots SQLite and copies and
verifies Git history. It atomically switches `current`, starts the service,
then checks the new revision, pages, passkey asset and Gemini certificate
locally and publicly. An already active, healthy release is a no-op.

## Layout

| Purpose | Path |
| --- | --- |
| Active release and immutable packages | `/opt/kitty-sites/current` → `/opt/kitty-sites/releases/` |
| SQLite database | `/mnt/volume-hel1-1/kitty-sites/kitty-sites.db` |
| Git history and deploy credentials | `/mnt/volume-hel1-1/kitty-sites/history/` |
| Environment and Gemini identity | `/etc/kitty-sites/kitty.env`, `/etc/kitty-sites/cert/` |
| Installed unit | `/etc/systemd/system/kitty-sites.service` |
| Private receipts and snapshots | `/root/kitty-deploy-backups/` |
| Last verified deployment | `/opt/kitty-sites/deployed.json` |

This host uses `127.0.0.1:6836` for HTTP and `127.0.0.1:19668` for Gemini,
not the example development ports. Keep both listeners on loopback.

## Failure and recovery

The installer runs in a transient `kitty-deploy-<id>` systemd unit. An SSH
disconnect does not mean it failed. Check the unit and the printed receipt's
`deployment.json`, `install.private.log` and `preflight.private.log` before
retrying. Keep receipts private; they can contain live data and deploy keys.

`/opt/kitty-sites/deployment-pending.json` blocks further updates while a
cutover is unresolved. A failed local start can roll back to the previous
binary only if SQLite, Git history, configuration and certificates are
unchanged. Never restore an old snapshot over accepted writes. Changed or
uncertain state requires manual recovery. If public checks fail after local
activation, the new release stays active with the pending marker in place.
Inspect the service, live state and routing before clearing it.
