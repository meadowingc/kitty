# Running the sites edition

Use this guide for the **new** application. [The older systemd runbook](systemd.md)
describes the existing installation, not a conversion procedure. There is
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

Set `KITTY_INVITE` to require a shared invitation at registration. Without
it registration is open. To enable images set `KITTY_UPLOADS=1` and provide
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

To enable push, set `KITTY_GIT_HOSTS` to a comma-separated list such as
`github.com,codeberg.org`. For the repository ID shown in Settings, the
operator provisions `deploy_key` and a verified `known_hosts` file inside
`KITTY_HISTORY_DIR/<id>.git/`, readable only by the service user. Use a
dedicated write-enabled deploy key for that remote only, not a personal
identity. These are local administrative files, not committed content.
The author enters `git@host:owner/repository.git`, confirms the disclosure
and saves. Use a new empty remote. Kitty pushes `main`, never pulls or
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
the proxy's public IP addresses. Every A and AAAA answer must be in this
list. Leave unset to disable new bindings. Use the
[dedicated proxy example](../deploy/Caddyfile.sites.example) or an equivalent
Caddy on-demand TLS policy with
`ask http://127.0.0.1:6835/internal/allow-domain`. This endpoint is for the
local proxy **only**: never forward `/internal/*` from public listeners.
Configure a dedicated listener or isolate routing from other applications
before enabling on-demand TLS on a shared proxy. Do not replace the host's
global Caddy configuration with a catch-all. Keep the existing Gemini
certificate and TLS routing independent.

Authors enter the domain, point DNS to the service, publish the requested
`_kitty` TXT value and check DNS in Settings. Only approved names qualify
for on-demand TLS. The activation button connects to the local proxy on
`127.0.0.1:443` using the custom hostname, verifies the certificate chain
and matches Kitty's response. If certificate issuance takes longer than
the check, retry. Until activation the short address stays canonical.
Keep the TXT record. Kitty rechecks ownership after 12 hours; after 48 hours
without successful verification it releases the binding and rebuilds at the
short address. Unverified reservations expire after seven days. Remove the
binding before relinquishing a domain.

## Separate package and offline operator backups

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
