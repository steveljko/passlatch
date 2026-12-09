-- +goose Up
-- A passkey allowed to sign in on its own also keeps the Secret Key, wrapped
-- by the client with a key from the passkey's PRF output (the server cannot
-- unwrap it). NULL: the passkey is a second factor and may unlock the vault.
ALTER TABLE webauthn_creds ADD COLUMN prf_wrapped_secret_key BYTEA;

-- +goose Down
ALTER TABLE webauthn_creds DROP COLUMN prf_wrapped_secret_key;
