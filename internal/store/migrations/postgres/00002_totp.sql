-- +goose Up
-- One authenticator app per user. The secret is encrypted with a key held by
-- the server (it must verify codes, so this is not zero-knowledge); last_step
-- is the last accepted 30-second step, so a code is never accepted twice.
CREATE TABLE totp_creds (
    user_id    UUID PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    secret     BYTEA NOT NULL,
    last_step  BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

-- +goose Down
DROP TABLE totp_creds;
