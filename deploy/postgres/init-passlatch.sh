#!/bin/sh
# Runs once, when the Postgres volume is first initialised. It creates an
# ordinary (non-superuser) role that owns the passlatch database, so the
# row-level security policies apply to the server's own connection.
# Superusers bypass row-level security.
set -eu
password=$(cat /run/secrets/passlatch_db_password)
case "$password" in
  *[!A-Za-z0-9]*) echo "passlatch_db_password must be alphanumeric" >&2; exit 1 ;;
esac
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<SQL
CREATE ROLE passlatch LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '$password';
CREATE DATABASE passlatch OWNER passlatch;
REVOKE ALL ON DATABASE passlatch FROM PUBLIC;
SQL
