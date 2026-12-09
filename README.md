# passlatch

**passlatch** is a zero-knowledge password manager: a Go server and a
Svelte web app, shipped as one small container for Podman or Docker. The
server stores encrypted vault data, handles sign-in and sharing, and
serves the web app embedded in its binary.

All encryption happens in the browser (`web/`). The server holds
ciphertext it cannot read.

## What the server can and cannot see

| The server **never** receives or stores | The server **does** see |
|---|---|
| your master password, not even at sign-up (OPAQUE) | your email address |
| your Secret Key | account role and status, timestamps |
| your vault key or any item key in usable form | item IDs, versions, sizes, created/updated/deleted times |
| item names, usernames, passwords, URLs, notes, folders, tags | who owns an item and who it is shared with, with which permission |
| | the domain names of your sites, **only** if you turn on website icons |
| anything that would let it decrypt a vault | IP addresses and user agents of sessions, the audit log |

Keys are stored only in wrapped (encrypted) form: the vault key wrapped by a
key the client derives from the master password and Secret Key (and, for
passkey unlock and sign-in, by keys from the passkey's PRF output), item keys
wrapped by the vault key or by a recipient's public key. There is no
plaintext column for convenience: no title, no URL, no folder name.

**An admin can never read, decrypt or recover anyone's vault.** The admin
area manages accounts (invite, disable, delete, reset passkeys). It has no
endpoint that returns another user's items, and neither the admin nor the
server holds a key that could decrypt them. If a user forgets their master
password or Secret Key, their vault is gone. That is the point.

## Quick start

Images are built locally from this repository (`deploy/Containerfile`).
Everything below works the same with `docker` instead of `podman`.

### SQLite (simplest)

```sh
podman build --format docker -f deploy/Containerfile -t localhost/passlatch:latest .
podman run -d --name passlatch \
  --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  -p 127.0.0.1:8080:8080 \
  -v passlatch-data:/data:Z \
  -e PASSLATCH_PUBLIC_URL=https://vault.example.com \
  localhost/passlatch:latest
podman logs passlatch | grep setup_token
```

Or with Compose (from `deploy/`):

```sh
cd deploy
docker compose --profile sqlite up -d      # or: podman compose --profile sqlite up -d
```

### PostgreSQL

```sh
cd deploy
./gen-secrets.sh                            # random passwords in deploy/secrets/
docker compose --profile postgres up -d     # or: podman compose --profile postgres up -d
docker compose logs passlatch-postgres | grep setup_token
```

The Postgres profile creates an ordinary role `passlatch` (not a
superuser) that owns the database. That matters: Postgres row-level
security, which backs up the API's access checks, does not apply to
superusers. If you bring your own database, connect as a non-superuser
role without `BYPASSRLS`.

`make compose-sqlite` and `make compose-postgres` build the image and do the
same.

### Podman specifics

- Works rootless. Named volumes get the right SELinux label; bind mounts
  need `:Z` (as in the examples).
- Use `--format docker` when building, so the image keeps its
  `HEALTHCHECK` (the OCI format has no health checks).
- **Quadlet / systemd:** copy `deploy/passlatch.container` to
  `~/.config/containers/systemd/` (rootless) or `/etc/containers/systemd/`,
  edit `PASSLATCH_PUBLIC_URL`, then
  `systemctl --user daemon-reload && systemctl --user start passlatch`.
  Run `loginctl enable-linger` so it keeps running when you log out.

### Multi-arch (Raspberry Pi, NAS)

The image builds for `linux/amd64` and `linux/arm64` (the Go build
cross-compiles, no emulation needed):

```sh
make image-multiarch          # podman manifest for both platforms
docker buildx build --platform linux/amd64,linux/arm64 -f deploy/Containerfile .
```

## First run: the setup token

On first start with an empty database the server is in **setup state**:

1. `GET /api/v1/setup/status` returns `{"needsSetup": true}`; every other API
   route returns `423 Locked`.
2. A one-time **setup token** is printed in the log (`setup_token=...`) and
   written to `/data/setup-token` (mode `0600`). Only someone with access to
   the logs or the volume can claim the server.
3. The front end's setup wizard asks for the token, the mode (single or
   multi user), the public URL and the sign-up policy, and registers the
   first account with OPAQUE in the same flow (`POST /api/v1/setup/start`,
   then `POST /api/v1/setup`).
4. On success the token is destroyed, the setup endpoints return 404 forever,
   and the mode is locked in.

For headless installs:

```sh
podman exec passlatch /passlatch setup-token            # print the current token
podman exec passlatch /passlatch setup-token --rotate   # replace it
```

Or pre-set a token with a secret: `PASSLATCH_SETUP_TOKEN_FILE=/run/secrets/setup_token`.

## Signing in with a passkey

Sign in with **either** the master password **or** a passkey. A passkey is
never a second step after the master password. Add one under *Settings →
Security* (it asks for your master password); from then on **Sign in with a
passkey** signs in and unlocks the vault with Touch ID or the device PIN
alone, on any device that has the passkey.

- Only passkeys with the WebAuthn PRF extension are accepted (iCloud
  Keychain, Google Password Manager, recent security keys; not Chrome's own
  profile store). Its PRF output never leaves the device and wraps the vault
  key and Secret Key the server keeps for it, so a stolen database or backup
  still reveals nothing.
- A synced passkey is as safe as the account it syncs with plus your device
  passcode. Keep the master password and Emergency Kit for when you don't
  have it.
- An authenticator app, if you add one, is still asked for after the master
  password.
- Passkeys belong to the server's address: use a stable HTTPS name, not an
  IP address. The browser extension cannot use them.

## Single and multi user

The same binary does both; the mode is chosen at setup. A single-user
server can later become a multi-user one (not the other way round):

```sh
podman exec passlatch /passlatch upgrade-to-multi --yes
podman restart passlatch
```

Your account stays as it is and becomes the admin, sign-up starts as
invite-only, and no keys or items change. Remove `PASSLATCH_MODE=single`
first if you set it. Back up the data volume before, as for any upgrade.

| | single | multi |
|---|---|---|
| Accounts | exactly one, created by setup | first account (from setup) is the admin |
| Sign-up | closed | admin chooses: `invite` (default), `open` or `closed` |
| Sharing items | no (endpoints return 404) | yes: Owner / Can edit / Can read |
| Admin area | no (404) | list, disable, delete accounts; invites; sign-up policy; audit log; passkey reset |
| Deleting the account | refused; remove the data volume instead | allowed (not for the last admin) |

**Items shared with you** are signed by the person who shared them, so
nobody else, not even the server, can put an item in your vault in their
name. A shared item shows who shared it and waits until you accept it (or
remove it); until then the browser extension neither lists nor fills it.
An item whose signature does not check out cannot be accepted. Items
shared before shares were signed say so; ask the owner to share them
again.

`GET /api/v1/server-info` (no auth) tells the front end the mode, sign-up
policy, server version, minimum supported client version and enabled
features.

## Browser extension

A Chrome and Firefox extension puts your vault in the toolbar: search, copy
usernames, passwords and one-time codes, open sites, and fill login forms.
Items for the site in the current tab are listed first, with a **Fill**
button; Enter fills the first one. `Ctrl+Shift+L` (`⌘⇧L` on a Mac) opens the
popup, so `Ctrl+Shift+L`, `Enter` signs you in.

Filling happens only when you ask, and only on the site the item is saved
for (or its subdomains): a look-alike site is never offered the item. It
fills visible fields only, never hidden ones, never a password saved for
https into an http page, and only in the page itself, not in embedded
frames. On a two-step sign-in it fills the email first and the password on
the next step; on a code step it fills the item's one-time code. It works with single- and multi-user
servers alike and needs nothing switched on at the server.

```sh
cd web && npm ci && npm run build:extension
```

This writes `web/dist-extension/chrome/` and `web/dist-extension/firefox/`,
plus a zip of each.

- **Chrome:** open `chrome://extensions`, turn on Developer mode, choose
  *Load unpacked* and pick the `chrome` folder.
- **Firefox:** for a try-out, `about:debugging` → *This Firefox* → *Load
  Temporary Add-on* and pick `firefox/manifest.json`; it is removed when
  Firefox restarts. To keep it, sign the zip as an unlisted add-on with your
  own account on addons.mozilla.org (free, automatic review) and install
  the signed `.xpi`.

Then open the extension, choose *Set up*, enter your server's address (for
example `https://vault.example.com`; without a scheme it assumes
`https://`) and allow the extension to talk to it. Over plain `http://` to
another computer anyone on the network could read the extension's session
token, so the extension warns about such an address.
Sign in with your email and master password; a browser used for the first
time also needs the Secret Key, which it then keeps encrypted. If you use
an authenticator app, it asks for a code. Passkeys cannot be used in the
extension (they belong to your server's own page); they never block the
master password there either.

The vault locks after 15 minutes without using the extension (configurable,
1 minute to 4 hours) and whenever the computer's screen locks. A copied
password is cleared after 30 seconds, even when the popup has closed.

**PIN unlock.** Right after you sign in (or unlock with the master
password and have no PIN), the extension offers to set a PIN; you can also
set or change it under *Settings → PIN unlock*. From then on the PIN
unlocks it, and the master password is needed again only after the browser
closes, after 5 wrong PINs, or when the server ends the session: extension
sessions last up to 30 days (`PASSLATCH_EXTENSION_SESSION_MAX_LIFETIME`),
while web sessions keep their 12 hours. The PIN has at least 6 characters.
The keys the PIN unlocks are kept in the browser's memory only, never on
disk, so a copy of the browser profile cannot be used to guess the PIN.
While a PIN is on, the extension keeps its server session alive while
locked. Signing out turns it off.

**In login fields.** Under *Settings → On web pages* you can turn on two
things, each off by default:

- *A passlatch button in login fields.* Click a username or password field
  and a small padlock appears at its right edge; it opens a menu of the
  logins saved for this site (`↓` moves into the menu, `Esc` closes it).
  Picking one fills the form, with the same rules as Fill. When the vault
  is locked, the menu unlocks in place with your PIN or master password.
- *Offer to save logins.* After you sign in or sign up on a site, a bar at
  the top right offers to save the login, or to update the password of the
  one you have for that username. It says nothing when the vault already
  has that exact login. *Never for this site* stops it for that site (undo
  it in the same settings section).

Both need the browser's permission to run a script on every site, which
it asks for when you turn one on. Turning both off stops the script; the
permission itself stays until you remove it in the browser's extension
settings, because taking back "all sites" would also take the permission
for your server.

## Configuration

Environment variables, optionally also an `config.yaml` in the data
directory (same names, lower case, without the prefix, e.g.
`db_driver: postgres`). **Environment variables win.** Everything is
validated at start-up; the server refuses to start and names each bad
setting.

Every secret accepts a `_FILE` variant (for Docker/Podman secrets):
`PASSLATCH_DATABASE_URL_FILE`, `PASSLATCH_OPAQUE_SERVER_KEY_FILE`,
`PASSLATCH_COOKIE_KEY_FILE`, `PASSLATCH_SETUP_TOKEN_FILE`.

| Variable | Default | Notes |
|---|---|---|
| `PASSLATCH_MODE` | (wizard) | `single` or `multi`. If set, the wizard cannot choose another; if it disagrees with the stored mode the server refuses to start. |
| `PASSLATCH_DB_DRIVER` | `sqlite` | `sqlite` or `postgres`. |
| `PASSLATCH_DATABASE_URL` | | `postgres://user:pass@host:5432/db?sslmode=...`. Required for Postgres. Secret. |
| `PASSLATCH_DATA_DIR` | `./data` (`/data` in the image) | SQLite file, generated keys, setup token, `config.yaml`. |
| `PASSLATCH_LISTEN` | `:8080` | |
| `PASSLATCH_PUBLIC_URL` | (wizard) | The URL people use. Sets the WebAuthn RP ID and origin. `https://`, or `http://localhost`. Overrides the value stored at setup. |
| `PASSLATCH_WEB_DIR` | | Directory with the built front end. Unset: the copy embedded at build time, if any. |
| `PASSLATCH_TLS_CERT` / `PASSLATCH_TLS_KEY` | | Serve HTTPS directly. Normally a reverse proxy terminates TLS. |
| `PASSLATCH_TRUSTED_PROXIES` | | Comma-separated CIDRs/IPs. `X-Forwarded-For` is only read from these. |
| `PASSLATCH_CORS_ORIGINS` | | Comma-separated origins allowed cross-origin. Off by default. |
| `PASSLATCH_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`. |
| `PASSLATCH_LOG_FORMAT` | `json` | `json` for production, `text` for development. |
| `PASSLATCH_OPAQUE_SERVER_KEY` | (generated) | Base64 OPAQUE server key material. Secret. |
| `PASSLATCH_COOKIE_KEY` | (generated) | Base64, 32+ bytes; binds CSRF tokens to sessions. Secret. |
| `PASSLATCH_SETUP_TOKEN` | (generated) | Preset setup token, 16+ characters. Secret. |
| `PASSLATCH_SESSION_IDLE_TIMEOUT` | `30m` | Session ends after this long without requests. |
| `PASSLATCH_SESSION_MAX_LIFETIME` | `12h` | Absolute session lifetime. |
| `PASSLATCH_EXTENSION_SESSION_MAX_LIFETIME` | `720h` | Absolute lifetime of a browser extension's session (its token is kept in the browser's memory, so closing the browser ends it sooner). |
| `PASSLATCH_FRESH_AUTH_WINDOW` | `5m` | How recent a sign-in must be to change the password, delete the account or remove a passkey. |
| `PASSLATCH_MAX_ITEM_SIZE` | `65536` | Maximum ciphertext bytes per item. |
| `PASSLATCH_MAX_ITEMS_PER_USER` | `10000` | |
| `PASSLATCH_MAX_BATCH_ITEMS` | `500` | Items per import request. |
| `PASSLATCH_MAX_BODY_BYTES` | `1048576` | Default request body limit (item and batch routes scale with the item size). |
| `PASSLATCH_DELETED_RETENTION` | `720h` | Soft-deleted items are purged after this. |
| `PASSLATCH_INVITE_TTL` | `168h` | Default invite lifetime. |
| `PASSLATCH_RATE_LIMIT_BURST` | `30` | Requests per client IP and per account on sign-in, sign-up, setup and invite routes... |
| `PASSLATCH_RATE_LIMIT_INTERVAL` | `2s` | ...refilled one per interval. Five failed attempts start lockouts of 1s, 2s, 4s, up to 15 minutes. |
| `PASSLATCH_ICONS` | `true` | Website icon proxy. Users turn icons on per device (off by default); the server then fetches icons for their sites' domains and so learns those names. `false` turns it off for everyone. |

### Server keys

On first start the server generates its OPAQUE key pair and cookie key in
`$PASSLATCH_DATA_DIR/keys/` (mode `0600`). They survive restarts and
container recreation as long as the volume does. **Losing the OPAQUE key
means nobody can sign in** (vaults stay encrypted and intact, but every
OPAQUE record is bound to it), so back up the whole data directory. To keep
keys out of the volume, provide them as secrets with the `_FILE` variables.

The cookie key also encrypts the authenticator-app secrets in the
database. **Changing it signs everyone out and makes those authenticator
apps unusable**: users then sign in with a passkey, or an admin resets
their second factors so they can set the app up again.

## HTTPS with a reverse proxy

Run passlatch on loopback and put a TLS-terminating proxy in front. Set
`PASSLATCH_PUBLIC_URL` to the public URL and `PASSLATCH_TRUSTED_PROXIES` to
the proxy's address so rate limits and the audit log see real client IPs.
This matters even when the proxy runs on the same host: with a published
container port the server sees the container network's gateway (for
example `10.88.0.1` under Podman, `172.17.0.1` under Docker), not
`127.0.0.1`, so trust that address. Without it every client shares one
rate limit, so one person's failed sign-ins can lock everyone out. The
server logs a warning the first time a proxied request arrives from an
address it does not trust.

**Caddy** (`deploy/Caddyfile`), automatic certificates:

```caddyfile
vault.example.com {
	encode zstd gzip
	reverse_proxy 127.0.0.1:8080
}
```

**Traefik**, as container labels:

```yaml
labels:
  - traefik.enable=true
  - traefik.http.routers.passlatch.rule=Host(`vault.example.com`)
  - traefik.http.routers.passlatch.entrypoints=websecure
  - traefik.http.routers.passlatch.tls.certresolver=letsencrypt
  - traefik.http.services.passlatch.loadbalancer.server.port=8080
```

Session cookies use the `__Host-` prefix and are `Secure`, so browsers only
send them over HTTPS (or `http://localhost` during development).

## Backups

Back up the **whole data directory**: it holds the server keys even when
the database is Postgres.

**SQLite.** The database runs in WAL mode, so copy it while the server is
stopped:

```sh
podman stop passlatch
podman run --rm -v passlatch-data:/data:Z -v "$PWD":/backup:Z docker.io/library/alpine \
  tar czf /backup/passlatch-$(date +%F).tar.gz -C /data .
podman start passlatch
```

Restore by extracting into an empty volume before starting the server.

**PostgreSQL.**

```sh
docker compose exec postgres pg_dump -U postgres -Fc passlatch > passlatch-$(date +%F).dump
# restore into an empty database owned by the passlatch role:
docker compose exec -T postgres pg_restore -U postgres -d passlatch --no-owner --role=passlatch < passlatch.dump
```

Plus a copy of the `passlatch-pg-keys` volume (the server keys).

Backups contain only ciphertext, wrapped keys and metadata, but treat them
as sensitive: they reveal who uses the server and how many items each user
has, and they let an attacker try to guess master passwords offline.

## Upgrades

1. Back up (see above).
2. Pull or build the new image and recreate the container
   (`docker compose up -d`, or `systemctl --user restart passlatch` for
   Quadlet).
3. Migrations run automatically at start-up; several replicas starting at
   once are safe on Postgres (a lock lets one migrate). To migrate
   separately: `passlatch migrate`.

`/readyz` returns 503 until the database is reachable and fully migrated.
Downgrades across a migration are not supported; restore the backup instead.

## Commands

```
passlatch serve          run the server (default)
passlatch migrate        apply database migrations and exit
passlatch setup-token    print the setup token (--rotate to replace it)
passlatch upgrade-to-multi --yes
                         turn a single-user server into a multi-user one
passlatch healthcheck    exit 0 if the local server answers /healthz (used by HEALTHCHECK)
passlatch version
```

## Development

```sh
make run             # local server, ./data, text logs
make test            # go test -race ./... (SQLite; also Postgres if PASSLATCH_TEST_DATABASE_URL is set)
make test-postgres   # starts a throwaway Postgres container and runs everything against both
make lint            # golangci-lint (incl. gosec) and govulncheck
make web            # build the front end and copy it in for embedding
make build           # static binary in bin/ with the front end embedded
make image           # container image (builds the front end in a node stage)
```

The same store test suite runs against SQLite and Postgres. The end-to-end
test (`internal/e2e`) drives the full client flow with a Go test client
(setup, OPAQUE sign-up and login, WebAuthn with a virtual authenticator,
items with version conflicts, sync, sharing, revocation and key rotation,
password change, account deletion) and then greps the database and the
logs for a unique plaintext marker and for every password and token used.

The API is described in [`api/openapi.yaml`](api/openapi.yaml); a test
fails if the router and the spec disagree.

### Front end

The web app in `web/` is Svelte 5 with TypeScript and Vite. All crypto
runs in the browser: OPAQUE (`@serenity-kit/opaque`, interoperating with
the server's library), Argon2id and XChaCha20-Poly1305 (libsodium, in a
Web Worker), X25519 + ML-KEM-768 and Ed25519 for sharing (`@noble/*`).

```sh
cd web
npm ci
npm run dev          # Vite on :5173, /api proxied to localhost:8080 (PASSLATCH_DEV_SERVER to change)
npm run dev:mock     # no server needed: an in-memory backend with ~40 demo items,
                     # still through the real crypto (password: correct horse battery staple)
npm run check        # svelte-check, strict TypeScript
npm run lint         # eslint (no eval, no innerHTML, no {@html})
npm test             # Vitest; set PASSLATCH_SERVER_BIN to a server binary
                     # to also run the OPAQUE interop test against it
npm run build        # dist/, hashed assets, relative paths
npm run gen:api      # regenerate src/lib/api/schema.d.ts from api/openapi.yaml
```

End-to-end tests run the real server with the production build:

```sh
npm run build
go build -o /tmp/passlatch ../cmd/passlatch
PASSLATCH_E2E_BIN=/tmp/passlatch npm run test:e2e   # E2E_MODE=single|multi
# PW_CHANNEL=chrome uses an installed Chrome instead of Playwright's Chromium.
# For Postgres also set PASSLATCH_DB_DRIVER=postgres and PASSLATCH_DATABASE_URL.
```

The browser extension has its own end-to-end test in an installed Chrome
(it opens a window):

```sh
PASSLATCH_E2E_BIN=/tmp/passlatch npx playwright test -c playwright.extension.config.ts
```

The web tests cover setup, sign-up, items, sign-in on a new device, locking and
sharing; check every page with axe; fail on any CSP or Trusted Types
violation; and scan request bodies and IndexedDB for plaintext markers.

### Layout

```
cmd/passlatch/       main and CLI subcommands
internal/app/        wiring shared by the command and the tests
internal/config/     configuration loading and validation
internal/httpapi/    handlers and middleware (auth, CSRF, rate limits, headers, logging)
internal/auth/       OPAQUE, sessions, server keys, ceremony state
internal/store/      storage interface; postgres/, sqlite/, shared sqlstore/, migrations/, storetest/
internal/setup/      first-run state and setup token
internal/audit/      audit events
internal/web/        serving the front end (embedded or PASSLATCH_WEB_DIR, SPA fallback)
internal/testclient/ test client and harness
internal/e2e/        end-to-end test (Go client)
api/openapi.yaml
web/                 front end: src/lib/{crypto,api,app,vault,import,ui}, src/pages, e2e/
deploy/              Containerfile, compose.yaml, passlatch.container, Caddyfile
```

### Limits worth knowing

- Rate-limit counters and the short-lived state between the two halves of
  OPAQUE and WebAuthn exchanges live in memory. Several replicas need
  sticky sessions for `/api/v1/auth/*`, `/api/v1/setup*` and
  `/api/v1/webauthn/*`; the limiter is an interface so a shared store can
  be added.
- The only second factor is an authenticator app (TOTP: SHA-1, six
  digits, 30 seconds). There are no recovery codes: an admin can reset a
  user's second factors (the master password is still required). On a
  single-user server nobody can, so keep its setup key safe.
- The strict Content-Security-Policy (`default-src 'self'`, no inline
  scripts, `require-trusted-types-for 'script'`) applies to the front end
  too. It allows `'wasm-unsafe-eval'` for the OPAQUE and libsodium
  WebAssembly, and nothing else beyond `'self'`.

See [SECURITY.md](SECURITY.md) for the threat model.
