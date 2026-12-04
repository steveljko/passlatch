-- +goose Up
-- Times are stored as fixed-width UTC text (YYYY-MM-DDTHH:MM:SS.ffffffZ) so
-- they sort correctly. IDs are UUIDv7 text.

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Monotonic change counter for sync cursors. Updating the row serialises
-- writers, so counter order equals commit order.
CREATE TABLE counters (
    name  TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
INSERT INTO counters (name, value) VALUES ('sync', 0);

CREATE TABLE users (
    id                  TEXT PRIMARY KEY,
    email               TEXT NOT NULL UNIQUE,
    role                TEXT NOT NULL CHECK (role IN ('admin', 'user')),
    status              TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    opaque_record       BLOB NOT NULL,
    kdf_params          TEXT NOT NULL,
    wrapped_vault_key   BLOB NOT NULL,
    public_key          BLOB NOT NULL,
    wrapped_private_key BLOB NOT NULL,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);

CREATE TABLE invites (
    id         TEXT PRIMARY KEY,
    email      TEXT NOT NULL,
    token_hash BLOB NOT NULL UNIQUE,
    created_by TEXT REFERENCES users (id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at    TEXT
);

CREATE TABLE devices (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);
CREATE INDEX devices_user_idx ON devices (user_id);

CREATE TABLE sessions (
    id               TEXT PRIMARY KEY,
    user_id          TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash       BLOB NOT NULL UNIQUE,
    device_id        TEXT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    mfa_pending      INTEGER NOT NULL DEFAULT 0,
    authenticated_at TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    last_seen_at     TEXT NOT NULL,
    expires_at       TEXT NOT NULL,
    ip               TEXT NOT NULL,
    user_agent       TEXT NOT NULL
);
CREATE INDEX sessions_user_idx ON sessions (user_id);
CREATE INDEX sessions_expires_idx ON sessions (expires_at);

CREATE TABLE webauthn_creds (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    credential_id   BLOB NOT NULL UNIQUE,
    public_key      BLOB NOT NULL,
    sign_count      INTEGER NOT NULL,
    transports      TEXT NOT NULL,
    record          BLOB NOT NULL,
    prf_wrapped_key BLOB,
    name            TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    last_used_at    TEXT
);
CREATE INDEX webauthn_creds_user_idx ON webauthn_creds (user_id);

CREATE TABLE items (
    id         TEXT PRIMARY KEY,
    owner_id   TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    version    INTEGER NOT NULL,
    ciphertext BLOB NOT NULL,
    nonce      BLOB NOT NULL,
    size       INTEGER NOT NULL,
    seq        INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX items_owner_idx ON items (owner_id);
CREATE INDEX items_seq_idx ON items (seq);
CREATE INDEX items_deleted_idx ON items (deleted_at) WHERE deleted_at IS NOT NULL;

CREATE TABLE item_access (
    item_id          TEXT NOT NULL REFERENCES items (id) ON DELETE CASCADE,
    user_id          TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    owner_id         TEXT NOT NULL,
    wrapped_item_key BLOB NOT NULL,
    permission       TEXT NOT NULL CHECK (permission IN ('owner', 'edit', 'read')),
    granted_by       TEXT,
    seq              INTEGER NOT NULL,
    created_at       TEXT NOT NULL,
    PRIMARY KEY (item_id, user_id)
);
CREATE INDEX item_access_user_idx ON item_access (user_id, seq);

-- Records that a user lost access to an item, so their devices can sync it.
CREATE TABLE item_tombstones (
    user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    item_id TEXT NOT NULL,
    seq     INTEGER NOT NULL,
    PRIMARY KEY (user_id, item_id)
);
CREATE INDEX item_tombstones_seq_idx ON item_tombstones (user_id, seq);

CREATE TABLE audit_events (
    id             TEXT PRIMARY KEY,
    user_id        TEXT,
    target_user_id TEXT,
    item_id        TEXT,
    action         TEXT NOT NULL,
    at             TEXT NOT NULL,
    ip             TEXT NOT NULL
);
CREATE INDEX audit_events_user_idx ON audit_events (user_id, at);
CREATE INDEX audit_events_target_idx ON audit_events (target_user_id, at);
CREATE INDEX audit_events_at_idx ON audit_events (at);

-- +goose StatementBegin
CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;
-- +goose StatementEnd

-- +goose Down
DROP TABLE audit_events;
DROP TABLE item_tombstones;
DROP TABLE item_access;
DROP TABLE items;
DROP TABLE webauthn_creds;
DROP TABLE sessions;
DROP TABLE devices;
DROP TABLE invites;
DROP TABLE users;
DROP TABLE counters;
DROP TABLE settings;
