# Running the sites edition

Use this guide for a fresh installation. The [VPS update runbook](systemd.md)
describes the existing Sites installation, not a conversion procedure. There is
no migration of `admin_users`, posts, passkeys or `/u/` URLs.

## Try it locally

Use Go 1.25 with CGO, SQLite build dependencies and `git`. From the repo root:

```sh
export KITTY_DB_PATH="$PWD/kitty-sites.db"
export KITTY_HISTORY_DIR="$PWD/kitty-history"
export KITTY_HTTP_ADDR=127.0.0.1:6835 KITTY_GEMINI_ADDR=127.0.0.1:19666
export KITTY_APP_URL=http://localhost:6835 KITTY_SITE_SUFFIX=localhost
export CSRF_AUTH_KEY="$(openssl rand -base64 32)"
go run .
```

If a local `.env` enables production guards, use a separate checkout
without it. Sign up at `http://localhost:6835/signup`. The handle `alice`
publishes at `http://alice.localhost:6835/`. Use a browser with wildcard
localhost support, or `curl --resolve alice.localhost:6835:127.0.0.1
http://alice.localhost:6835/`. The first publication creates the homepage.
Gemini uses `/<handle>/` on the configured Gemini listener.

For [offline writing](writing.md#writing-offline), use HTTPS or localhost
and a browser with service workers, Cache Storage, IndexedDB and Web Locks.
Serve `/dashboard-worker.js` and `/assets/` on the application origin.
Release builds use `/assets/<commit>/…` for immutable files. Forward the
full path and respect the origin's cache headers. Don't proxy-cache the
worker, dashboard or library. Sign-ins are independent per
device; suspension revokes all sessions but cannot erase offline copies.

Registration is open by default. For a new private instance, bootstrap
with a random `KITTY_INVITE` shared code and register the operator. Look
up the numeric ID in the sites DB (`SELECT id,username FROM users;`).
Set `KITTY_ADMIN_IDS` to the comma-separated IDs of trusted accounts,
set `KITTY_INVITE_ONLY=true` and **remove** `KITTY_INVITE` in the same
restart. A configured shared code stays valid until removed. Never assign
an admin ID to a future signup.

**Account menu → Instance admin** creates links or codes (one use, seven
days by default; 1–100 uses, 0 days for no expiry). Copy the link or code
at creation; only its digest is stored. The code is in the URL fragment,
not the request path. Successful signups consume a use. Revoke a code to
stop further signups without affecting accounts already created. Suspension
invalidates sign-in, hides the site and pauses scheduled publication and
mirroring. Reactivation resumes pending work, including overdue schedules.
Storage figures cover source, optimized media and generated files, not Git.

To enable images set `KITTY_UPLOADS=1` and provide
ImageMagick 7 (`magick`) with HEIC and WebP delegates on the service PATH.
Check `magick -list format` and `go test ./site -run TestPhoneAndScreenshot -v`;
skipped codecs aren't verified. See `.env.example` for limits in bytes,
pixels and quality. Keep camera originals elsewhere.

## Take the site with you

Settings offers two ZIPs. Serve `html/` at a web root and `gemini/` at a
capsule root from the published download. Keep `/` as the mount point.
The **source** ZIP, like Git, includes private drafts and trash. Unzip it
into an empty directory. The same commands work on a Git checkout:

```sh
go build -o kitty .
./kitty build ./source ./new-output https://blog.example.org
KITTY_REQUIRE_DATABASE=true ./kitty restore ./source alice
```

`build` needs a new destination and does not open SQLite. `restore` is an
operator action against `KITTY_DB_PATH`. Stop the server first. Create
the destination account before stopping; it must have no entries, media
or remote. This replaces its presentation, not its identity or domains.
Verify drafts, scheduled copies and published files before starting again.
Cross-site backlinks depend on other hosted sites and aren't reconstructed
by a standalone build.

## History and one-way mirrors

Use private, writable storage for `KITTY_HISTORY_DIR`. Only one Kitty
process should run workers for a database. The database holds the pending
queue. Local commits use an isolated bare Git repository per site. Draft
saves are grouped; explicit actions end a group. Check Settings for the
local commit, the last remote confirmation and errors. History can restore
a file as a working draft, not publish it.

To enable push, install `ssh` and `ssh-keygen` and set `KITTY_GIT_HOSTS`
to `github.com,codeberg.org`. In **Settings → Files & backups → Remote Git
backup**, enter the SSH URL of an empty private repository
(`git@host:owner/repository.git`). Choose **Show site deploy key**,
copy the public key to the repository's deploy keys with write access,
confirm the disclosure and test the connection. Kitty runs a dry-run push
before saving; **Last pushed** confirms the actual worker push.
Disconnecting does not revoke the provider's key; remove it there too.

Kitty creates one site-specific `deploy_key` and a `known_hosts` file with
verified GitHub and Codeberg keys inside `KITTY_HISTORY_DIR/<id>.git/`.
Existing key files are never overwritten. For other allowed hosts or key
rotation, the operator must install independently verified host keys there.
Keep both files private; neither is in the site commits or downloads.
Kitty pushes `main`, never pulls or
force-pushes. If histories diverge, preserve both and use another empty
remote. Previously pushed data is not erased by disconnect or account
deletion. Operators must handle retention of repository directories and
backups independently.

## Domains

Set `KITTY_APP_URL` to the exact HTTPS application origin and
`KITTY_SITE_SUFFIX` to the suffix without `*.` or a port. Route the
application hostname and wildcard site DNS to your TLS proxy. Preserve
the request Host. Provision a wildcard certificate via DNS validation
or equivalent; the application does not need DNS credentials.

On a shared wildcard such as `*.meadow.cafe`, set `KITTY_SITE_SUFFIX=meadow.cafe`
and `KITTY_SITE_PREFIX=kty-` for `kty-andrea.meadow.cafe`. This leaves 59
characters for the handle. The prefix defaults to empty. Set both before
the first signup; existing publications contain absolute URLs. Within the
existing wildcard Caddy block, before its fallback proxy, add:

```caddyfile
@kittySites expression `{http.request.host}.matches('(?i)^kty-[a-z0-9-]+[.]meadow[.]cafe$')`
handle @kittySites {
	respond /internal/* 404
	reverse_proxy 127.0.0.1:6835
}
```

Wrap the existing fallback in `handle { ... }` and also block `/internal/*`
in the separate dashboard block. Leave unrelated hosts and TLS policies intact.

For arbitrary domains, set `KITTY_DOMAIN_IPS` to a comma-separated list of
the Kitty origin's public IP addresses. All A and AAAA answers must be
either in this list or in [Cloudflare's proxy ranges](https://www.cloudflare.com/ips/),
not a mixture. Leave unset to disable new bindings. Use the
[dedicated proxy example](../deploy/Caddyfile.sites.example) or an equivalent
Caddy on-demand TLS policy with
`ask http://127.0.0.1:6835/internal/allow-domain`. This endpoint is for the
local proxy **only**: never forward `/internal/*` from public listeners.
Configure a dedicated listener or isolate routing from other applications
before enabling on-demand TLS on a shared proxy. Do not replace the host's
global Caddy configuration with a catch-all. Keep the existing Gemini
certificate and TLS routing independent.

For the shared VPS, use [the shared proxy fragment](../deploy/Caddyfile.shared.example)
instead of a catch-all. Merge its `on_demand_tls` option into the existing
global block and add the snippet and import at top level. Keep `/internal/*`
blocked in every public Kitty block. The packaged `kitty-domains.service`
and `kitty-domains.timer` run `kitty_domains.py` as the Caddy user.
Install the two units, create `/var/lib/kitty-domains` owned by `caddy:caddy`
with mode `0750`, validate and reload Caddy, then enable the timer. Align
`KITTY_PROXY_PORT` and both proxy targets with Kitty's HTTP listener
(6836 on this VPS). Reserve the proxy's own suffixes with
`KITTY_RESERVED_SUFFIXES` (comma-separated, default unit: `meadow.cafe`).
Point custom hosts at the origin IPs, not at the `kty-` records. Cloudflare's
**Proxied** and **DNS only** modes both work. For proxied domains use
**Full (strict)** and let `/.well-known/acme-challenge/` and
`/.well-known/kitty/` reach the origin without caching, redirects or challenges.
Keep Caddy's default ACME challenges enabled. Cloudflare terminates public
TLS, so TLS-ALPN-01 cannot reach Caddy; HTTP-01 needs port 80 through the
proxy for issuance and renewal.

The timer checks the loopback-only `/internal/domains` every 20 seconds.
Only DNS-approved, unexpired, active sites get exact HTTPS blocks; Caddy
also asks Kitty before issuing a certificate. Failed validation restores
the prior include. The writer can retry HTTPS activation after the next
refresh. Check `journalctl -u kitty-domains` if DNS passes but TLS fails.

Authors enter the domain, point DNS to the service, publish the requested
`_kitty` TXT value and check DNS in Settings. Only approved names qualify
for on-demand TLS. The activation button connects to the local proxy on
`127.0.0.1:443` using the custom hostname, verifies the certificate chain
and matches Kitty's response. For proxied domains Kitty also fetches a
single-use URL over HTTPS through a checked Cloudflare address. It verifies
the public certificate and a fresh response from the same Kitty process.
No Cloudflare credentials are needed. If certificate issuance takes longer
than the check, retry. Until activation the short address stays canonical.
Keep the TXT record. Kitty rechecks ownership and live routing after 12 hours;
after 48 hours without successful verification it releases the binding and
rebuilds at the short address. Unverified reservations expire after seven days. Remove the
binding before relinquishing a domain.

## Separate package and offline operator backups

Opening a sites v1 or v2 database (including `kitty check`) upgrades it to
v3. This adds any missing invitation, redemption and suspension tables and
moves existing logins to expiring, per-device sessions stored as token
digests. Stop the old process and copy its
state **before** running the new binary. Restore that copy to a separate
location for an old-binary rollback; do not downgrade a live database.

From a clean checkout on the target architecture, run
`python3 scripts/sites.py package /path/to/new-release` (Python 3.9+).
The destination must not exist. The binary, templates, assets, example
proxy configuration, dedicated service unit and runbook are packaged
together. Install Git and OpenSSH client separately. With uploads enabled,
install ImageMagick 7 with JPEG, PNG, WebP and libheif support including an
HEVC decoder and encoder. `kitty check` runs real conversions before startup.
Use a separate `kitty-sites` service account. Keep releases read-only under
`/opt/kitty-sites/current`, configuration at `/etc/kitty-sites/kitty.env`
and create the state root and `history/` as private service-owned directories.
Adapt the unit's mount assertion and paths together for another machine.
Example managed environment (also set a unique `CSRF_AUTH_KEY`, an invitation
if needed, and the actual URLs and TLS files):

```ini
KITTY_DB_PATH=/mnt/volume-hel1-1/kitty-sites/kitty-sites.db
KITTY_HISTORY_DIR=/mnt/volume-hel1-1/kitty-sites/history
KITTY_REQUIRE_DATABASE=true
KITTY_REQUIRE_TLS=true
KITTY_HTTP_ADDR=127.0.0.1:6835
KITTY_GEMINI_ADDR=127.0.0.1:19666
KITTY_GEMINI_CERT=/etc/kitty-sites/cert/gemini_cert.pem
KITTY_GEMINI_KEY=/etc/kitty-sites/cert/gemini_key.pem
```

SQLite contains all source revisions, optimized media, rendered files
and queued checkpoints. Only Git history and its deploy credentials live
outside the DB in the state directory. With the service **stopped**, use:

```sh
python3 scripts/sites.py copy-state /mnt/volume-hel1-1/kitty-sites /backup/new-copy
python3 scripts/sites.py copy-state /backup/new-copy /path/to/new-restore
```

The second command rehearses recovery to another empty location. Each copy
uses SQLite's backup API, checks DB integrity and verifies Git objects and
last commits. Never use a partial destination after an error. Keep copies
encrypted and private; also back up the environment and certificate files
separately. Use real files rather than symlinks for deploy credentials.
Before serving restored data, check ownership and run `kitty check` from the
release directory with the restored paths, outbound Git disabled and
listeners isolated. Recheck domains and scheduled entries before resuming
service. Do not run two copies against the same state.

## Fresh cutover checklist (separate operator decision)

1. Keep the old service, configuration, certificate identity, database and
   history intact. Make a consistent SQLite backup and prove it restores.
   Never run the old upgrader to force a schema switch.
2. Stage a release build, assets and templates separately. Allocate a new
   state root on the managed volume with a dedicated history directory.
   Initialize a new DB explicitly using `kitty init` with
   `KITTY_REQUIRE_DATABASE=false` in the staging environment. Enable
   `KITTY_REQUIRE_DATABASE=true` and `KITTY_REQUIRE_TLS=true` for serving.
   Match systemd's writable paths, preflight checks and service user to
   these **new** paths. Keep listeners on loopback.
3. On separate ports rehearse health, enrollment, sign-in/passkeys, two
   sites, phone uploads, previews, schedule/restart, backups, public HTML,
   RSS, Gemini and restore from both backup destinations. Back up SQLite
   with its backup API, the history directory, service environment and
   certificates. Check disk space for build and checkpoint staging. Don't
   publish private backup contents.
4. Verify actual DNS/TLS and proxy routing, including unrelated services.
   Switch only after approval. If a switch fails, route back to the old
   installation without overwriting either database. Preserve any accepted
   writes and reconcile before retrying.
