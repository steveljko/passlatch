-- +goose Up

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Monotonic change counter for sync cursors. Updating the row takes a row
-- lock until commit, so counter order equals commit order.
CREATE TABLE counters (
    name  TEXT PRIMARY KEY,
    value BIGINT NOT NULL
);
INSERT INTO counters (name, value) VALUES ('sync', 0);

CREATE TABLE users (
    id                  UUID PRIMARY KEY,
    email               TEXT NOT NULL UNIQUE,
    role                TEXT NOT NULL CHECK (role IN ('admin', 'user')),
    status              TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    opaque_record       BYTEA NOT NULL,
    kdf_params          JSONB NOT NULL,
    wrapped_vault_key   BYTEA NOT NULL,
    public_key          BYTEA NOT NULL,
    wrapped_private_key BYTEA NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL
);

CREATE TABLE invites (
    id         UUID PRIMARY KEY,
    email      TEXT NOT NULL,
    token_hash BYTEA NOT NULL UNIQUE,
    created_by UUID REFERENCES users (id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ
);

CREATE TABLE devices (
    id           UUID PRIMARY KEY,
    user_id      UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX devices_user_idx ON devices (user_id);

CREATE TABLE sessions (
    id               UUID PRIMARY KEY,
    user_id          UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash       BYTEA NOT NULL UNIQUE,
    device_id        UUID NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    mfa_pending      BOOLEAN NOT NULL DEFAULT FALSE,
    authenticated_at TIMESTAMPTZ NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL,
    last_seen_at     TIMESTAMPTZ NOT NULL,
    expires_at       TIMESTAMPTZ NOT NULL,
    ip               TEXT NOT NULL,
    user_agent       TEXT NOT NULL
);
CREATE INDEX sessions_user_idx ON sessions (user_id);
CREATE INDEX sessions_expires_idx ON sessions (expires_at);

CREATE TABLE webauthn_creds (
    id              UUID PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    credential_id   BYTEA NOT NULL UNIQUE,
    public_key      BYTEA NOT NULL,
    sign_count      BIGINT NOT NULL,
    transports      TEXT NOT NULL,
    record          BYTEA NOT NULL,
    prf_wrapped_key BYTEA,
    name            TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL,
    last_used_at    TIMESTAMPTZ
);
CREATE INDEX webauthn_creds_user_idx ON webauthn_creds (user_id);

CREATE TABLE items (
    id         UUID PRIMARY KEY,
    owner_id   UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    version    BIGINT NOT NULL,
    ciphertext BYTEA NOT NULL,
    nonce      BYTEA NOT NULL,
    size       INTEGER NOT NULL,
    seq        BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    deleted_at TIMESTAMPTZ
);
CREATE INDEX items_owner_idx ON items (owner_id);
CREATE INDEX items_seq_idx ON items (seq);
CREATE INDEX items_deleted_idx ON items (deleted_at) WHERE deleted_at IS NOT NULL;

CREATE TABLE item_access (
    item_id          UUID NOT NULL REFERENCES items (id) ON DELETE CASCADE,
    user_id          UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    owner_id         UUID NOT NULL,
    wrapped_item_key BYTEA NOT NULL,
    permission       TEXT NOT NULL CHECK (permission IN ('owner', 'edit', 'read')),
    granted_by       UUID,
    seq              BIGINT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (item_id, user_id)
);
CREATE INDEX item_access_user_idx ON item_access (user_id, seq);

CREATE TABLE item_tombstones (
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    item_id UUID NOT NULL,
    seq     BIGINT NOT NULL,
    PRIMARY KEY (user_id, item_id)
);
CREATE INDEX item_tombstones_seq_idx ON item_tombstones (user_id, seq);

CREATE TABLE audit_events (
    id             UUID PRIMARY KEY,
    user_id        UUID,
    target_user_id UUID,
    item_id        UUID,
    action         TEXT NOT NULL,
    at             TIMESTAMPTZ NOT NULL,
    ip             TEXT NOT NULL
);
CREATE INDEX audit_events_user_idx ON audit_events (user_id, at);
CREATE INDEX audit_events_target_idx ON audit_events (target_user_id, at);
CREATE INDEX audit_events_at_idx ON audit_events (at);

-- +goose StatementBegin
CREATE FUNCTION audit_events_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER audit_events_no_change
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_append_only();

-- Row-level security: a second line of defence behind the API checks. The
-- store sets passlatch.user_id for every transaction that touches items, or
-- passlatch.bypass_rls for maintenance work (purge, account deletion).
-- FORCE applies the policies to the table owner, which the server runs as.
ALTER TABLE items ENABLE ROW LEVEL SECURITY;
ALTER TABLE items FORCE ROW LEVEL SECURITY;
ALTER TABLE item_access ENABLE ROW LEVEL SECURITY;
ALTER TABLE item_access FORCE ROW LEVEL SECURITY;

-- item_access carries owner_id so its policy does not need to read items,
-- which would make the two policies recurse into each other.
CREATE POLICY item_access_visible ON item_access
    USING (
        current_setting('passlatch.bypass_rls', true) = 'on'
        OR user_id::text = current_setting('passlatch.user_id', true)
        OR owner_id::text = current_setting('passlatch.user_id', true)
    )
    WITH CHECK (
        current_setting('passlatch.bypass_rls', true) = 'on'
        OR owner_id::text = current_setting('passlatch.user_id', true)
    );

CREATE POLICY items_visible ON items
    USING (
        current_setting('passlatch.bypass_rls', true) = 'on'
        OR owner_id::text = current_setting('passlatch.user_id', true)
        OR EXISTS (
            SELECT 1 FROM item_access a
            WHERE a.item_id = items.id
              AND a.user_id::text = current_setting('passlatch.user_id', true)
        )
    )
    WITH CHECK (
        current_setting('passlatch.bypass_rls', true) = 'on'
        OR owner_id::text = current_setting('passlatch.user_id', true)
        OR EXISTS (
            SELECT 1 FROM item_access a
            WHERE a.item_id = items.id
              AND a.user_id::text = current_setting('passlatch.user_id', true)
              AND a.permission IN ('owner', 'edit')
        )
    );

-- +goose Down
DROP TABLE audit_events;
DROP FUNCTION audit_events_append_only();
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
