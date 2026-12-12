Build the server for **passlatch**, a zero-knowledge password manager, in **Go**. The front end
(Svelte 5) is built separately; this server stores encrypted data, handles sign-in and sharing,
serves the built front end, and runs as a single container in Podman or Docker.

Build the server first and make it complete, tested and runnable on its own. Do not build any UI.

## Ground rules (non-negotiable)

- **Zero-knowledge.** The server never receives, derives, logs or stores a master password, a
  Secret Key, a vault key, an item key or any plaintext vault content. All vault encryption and
  decryption happens on the client. The server stores opaque ciphertext blobs and wrapped keys
  exactly as the client sends them and returns them unchanged.
- **Encrypt metadata too.** Item names, usernames, URLs, notes, folders and tags all live inside
  the client's ciphertext. The server only sees IDs, versions, sizes, timestamps, ownership and
  permissions. Never add a plaintext column for convenience (no "title", no "url", no "folder_name").
- **No custom cryptography.** Use maintained, well-known libraries only. Check that each
  dependency is actively maintained before adding it, and keep the dependency list short.
- **Never log secrets.** Never log request bodies, tokens, cookies, OPAQUE messages or blobs.
  Log IDs and outcomes only.

## Stack

- Latest stable Go. Standard library `net/http` with Go's built-in route patterns. No web framework.
- Structured logging with `log/slog` (JSON in production, text in development).
- Databases, chosen by config:
  - **PostgreSQL** via `pgx`.
  - **SQLite** via a pure-Go driver (`modernc.org/sqlite`) so the binary builds with `CGO_ENABLED=0`.
    Enable WAL mode, `foreign_keys=ON` and a busy timeout.
- One storage interface (`internal/store`) with a Postgres and a SQLite implementation. Write SQL
  by hand or with `sqlc`; no heavy ORM. Both implementations must pass the same test suite.
- Migrations with `goose` (or equivalent), embedded in the binary with `go:embed`, one folder per
  dialect, run automatically at start-up and also available as a subcommand.
- Sign-in: **OPAQUE** (RFC 9807), using a maintained Go implementation such as
  `github.com/bytemare/opaque`. The master password never reaches the server, not even at sign-up.
- Second factor: **WebAuthn / passkeys** via `github.com/go-webauthn/webauthn`. TOTP is an
  optional fallback.
- IDs: UUIDv7 or ULID. Times: UTC, stored as timestamps.

## Configuration

Environment variables, with an optional `config.yaml` in the data directory. Environment wins.
Validate everything at start-up and refuse to start with a clear message if something is wrong.

| Variable | Example | Notes |
|---|---|---|
| `PASSLATCH_MODE` | `single` / `multi` | See "Single and multi user" below. Can also be set by the setup wizard. |
| `PASSLATCH_DB_DRIVER` | `sqlite` / `postgres` | Default `sqlite`. |
| `PASSLATCH_DATABASE_URL` | `postgres://…` | Required for Postgres. Also readable from `PASSLATCH_DATABASE_URL_FILE`. |
| `PASSLATCH_DATA_DIR` | `/data` | SQLite file, generated server keys, `config.yaml`. |
| `PASSLATCH_LISTEN` | `:8080` | |
| `PASSLATCH_PUBLIC_URL` | `https://vault.example.com` | Used for WebAuthn RP ID/origin and cookies. |
| `PASSLATCH_WEB_DIR` | `/app/web` | Built front end. If unset, serve the copy embedded in the binary (if present). |
| `PASSLATCH_TLS_CERT` / `_KEY` | | Optional. Normally a reverse proxy terminates TLS. |
| `PASSLATCH_TRUSTED_PROXIES` | `10.0.0.0/8` | Only then trust `X-Forwarded-*`. |
| `PASSLATCH_LOG_LEVEL` | `info` | |

Every secret setting must also accept a `_FILE` variant so it works with Docker/Podman secrets.

Server-side keys (OPAQUE server key pair, cookie signing key) are generated on first start and
stored in the data directory with `0600` permissions, or loaded from `_FILE` secrets if provided.
They must survive restarts and container recreation.

## Single and multi user

The same binary supports both. The mode is fixed at setup and stored in the database.

- **Single user** (a person self-hosting for themselves): exactly one account, created by the
  setup wizard. Sign-up is closed afterwards. Sharing, invites and the admin area are disabled
  and their endpoints return 404.
- **Multi user** (a family or a team): the first account created by the setup wizard is the
  admin. The admin can choose open sign-up, invite-only (default) or closed. Users can share
  individual items with each other with Owner / Can edit / Can read permissions.
- The admin can list, disable and delete accounts and manage invites. **The admin can never
  read, decrypt or recover anyone's vault.** Say so in the README.
- `GET /api/v1/server-info` (no auth) returns the mode, sign-up policy, server version, the
  minimum supported client version and enabled features, so the front end can adapt.

## Installer / first-run setup

The front end will include a setup wizard, so the server must support a first run with no
manual configuration beyond starting the container:

- On first start with an empty database, the server is in **setup state**:
  `GET /api/v1/setup/status` returns `{ "needsSetup": true }` and every other API route returns
  `423 Locked`.
- Setup is protected by a **one-time setup token** printed to the logs on first start (and
  written to `/data/setup-token` with `0600` permissions), so a stranger who finds the server
  first cannot claim it.
- `POST /api/v1/setup` with the token: choose mode (`single`/`multi`), public URL, sign-up
  policy, then register the first account with OPAQUE in the same flow. On success the token is
  destroyed, the setup endpoints return 404 forever after, and the mode is locked in.
- Also provide CLI subcommands on the same binary for headless installs:
  `passlatch serve`, `passlatch migrate`, `passlatch setup-token` (prints or rotates the token),
  `passlatch healthcheck` (used by the container health check), `passlatch version`.

## Data model

Same logical schema in both dialects (`BYTEA` in Postgres, `BLOB` in SQLite). Suggested start:

```
users           id, email (unique, normalised), role (admin|user), status (active|disabled),
                opaque_record, kdf_params (json: algorithm, memory, iterations, parallelism),
                wrapped_vault_key, public_key, wrapped_private_key, created_at, updated_at
invites         id, email, token_hash, created_by, expires_at, used_at
sessions        id, user_id, token_hash, device_id, created_at, last_seen_at, expires_at, ip, user_agent
devices         id, user_id, name, created_at, last_seen_at
webauthn_creds  id, user_id, credential_id (unique), public_key, sign_count, transports, name, created_at
items           id, owner_id, version (int), ciphertext, nonce, size, created_at, updated_at, deleted_at
item_access     item_id, user_id, wrapped_item_key, permission (owner|edit|read), granted_by, created_at
audit_events    id, user_id, item_id (nullable), action, at, ip   -- append-only
settings        key, value                                         -- mode, sign-up policy, etc.
```

- Every item has a `version`. Updates must send the version they were based on; if it does not
  match, return `409 Conflict` with the current version so the client can merge. Never overwrite
  silently.
- Deleting an item is a soft delete (`deleted_at`) so other devices can sync the deletion. Purge
  after a configurable retention period.
- Enforce maximum blob sizes (e.g. 64 KiB per item, configurable) and per-user item limits.
- Postgres: enable row-level security on `items` and `item_access` as a second line of defence
  behind the API checks. SQLite: enforce the same rules in the store layer.

## API (`/api/v1`, JSON)

Write an OpenAPI 3.1 file (`api/openapi.yaml`) alongside the code and keep it in sync.

- `server-info`, `setup/status`, `setup`
- **Auth (OPAQUE):** `auth/register/start`, `auth/register/finish` (sign-up or accepting an
  invite), `auth/login/start`, `auth/login/finish`. Login finish returns the user's
  `kdf_params` and `wrapped_vault_key` so the client can unlock locally.
- **WebAuthn:** register options/finish, login options/finish (as the second step after OPAQUE,
  and for passkey-only unlock later), list and delete credentials.
- **Sessions and devices:** list, revoke one, revoke all others, sign out.
- **Account:** change master password (client sends a new OPAQUE record and a re-wrapped vault
  key in one transaction), delete account (requires a fresh OPAQUE login).
- **Items:** list with sync (`GET items?since=<cursor>` returns changes and deletions), get,
  create, update (with version), delete, plus a batch endpoint for imports.
- **Sharing (multi user only):** look up a user's public key by email, grant, change permission
  and revoke access with the client-supplied wrapped item key. Revoking must be possible even
  when the item key is not rotated, and the API must let the client rotate an item key
  (re-encrypted blob plus new wrapped keys for remaining users) in one transaction.
- **Admin (multi user only):** users, invites, sign-up policy, audit log.
- `GET /healthz` (process is up) and `GET /readyz` (database reachable, migrations done).

Return consistent error JSON: `{ "error": { "code": "...", "message": "..." } }`.

## Security requirements

- **Sessions:** 256-bit random tokens, stored only as SHA-256 hashes. Sent as `HttpOnly`,
  `Secure`, `SameSite=Strict` cookies with the `__Host-` prefix. Short idle timeout and absolute
  lifetime (configurable). State-changing requests also require a CSRF header
  (`X-Passlatch-CSRF` matching a value bound to the session).
- **Rate limiting** on login, register, setup and invite endpoints, per IP and per account, with
  exponential back-off and temporary lockout. In-memory by default; pluggable so a shared store
  can be added later. Return the same response and similar timing for unknown and known emails.
- **Security headers** on everything the server serves: strict `Content-Security-Policy`
  (`default-src 'self'`, no inline scripts, `frame-ancestors 'none'`, `require-trusted-types-for 'script'`),
  `Strict-Transport-Security`, `X-Content-Type-Options`, `Referrer-Policy: no-referrer`,
  `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`. No CORS
  unless explicitly configured.
- Request body size limits on every route, server timeouts (read, write, idle, header), and
  graceful shutdown on SIGTERM.
- Constant-time comparisons for tokens. No secrets in URLs.
- Audit log events for sign-in, failed sign-in, new device, passkey added or removed, password
  changed, item shared or unshared, admin actions. Users can read their own events.
- Run `govulncheck` and `golangci-lint` (with `gosec`) in CI and fix findings.

## Containers (Podman and Docker)

- A multi-stage `Containerfile` (also usable as `Dockerfile`): build with `CGO_ENABLED=0`, final
  image distroless static or scratch, running as a non-root UID (e.g. 65532), with
  `PASSLATCH_DATA_DIR=/data` as the only writable volume. It must work with a read-only root
  filesystem, all capabilities dropped and `no-new-privileges`.
- `HEALTHCHECK` using `passlatch healthcheck`.
- `compose.yaml` with two profiles: `sqlite` (just passlatch plus a volume) and `postgres`
  (passlatch plus Postgres with a health check and its own volume). It must run unchanged with
  `docker compose` and `podman compose`.
- Podman specifics: works rootless; volume examples with `:Z` for SELinux; include an example
  **Quadlet** unit (`passlatch.container`) for running under systemd.
- Multi-arch builds (`linux/amd64`, `linux/arm64`) so it runs on a Raspberry Pi or a small NAS.
- Document putting it behind Caddy or Traefik for HTTPS, and show a minimal Caddyfile.

## Project layout

```
cmd/passlatch/            main, CLI subcommands
internal/config/          load and validate config
internal/httpapi/         handlers, middleware (auth, CSRF, rate limit, headers, logging)
internal/auth/            OPAQUE, WebAuthn, sessions
internal/store/           interface + postgres/ + sqlite/ + migrations/
internal/setup/           first-run state and token
internal/audit/
internal/web/             serving the front end (embedded or from PASSLATCH_WEB_DIR, SPA fallback)
api/openapi.yaml
deploy/                   Containerfile, compose.yaml, passlatch.container, Caddyfile
```

## Tests and quality

- Unit tests for handlers, middleware and store.
- The **same integration test suite runs against both SQLite and Postgres** (Postgres via a
  container in CI).
- An end-to-end test of the full flow, using a small Go test client that does the client side:
  setup → OPAQUE sign-up → OPAQUE login → WebAuthn (with a virtual authenticator) → create, update
  with version conflict, sync, share and revoke an item → change master password → delete
  account. Assert that no plaintext ever appears in the database or logs (seed items with a
  unique marker string and grep for it).
- `go test -race ./...`, `govulncheck ./...` and `golangci-lint run` must pass.
- A `Makefile` with `run`, `test`, `lint`, `build`, `image`, `compose-sqlite`, `compose-postgres`.

## Deliverables

1. The working server with all of the above.
2. `api/openapi.yaml`.
3. `deploy/` with the Containerfile, compose file, Quadlet unit and Caddyfile.
4. A `README.md`: what the server can and cannot see, quick start for Docker and Podman
   (SQLite and Postgres), all config variables, the setup-token flow, backups (SQLite file copy
   and `pg_dump`), upgrades, and the single vs multi user differences.
5. A short `SECURITY.md` describing the threat model and how to report vulnerabilities.

Work in this order and keep each step green before moving on: config and store (both
databases) with migrations → setup state → OPAQUE auth and sessions → items and sync →
WebAuthn → sharing and admin (multi user) → headers, rate limits and audit → containers →
end-to-end test → docs.
