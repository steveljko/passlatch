#!/bin/sh
# Creates random secrets for the postgres compose profile. Existing files
# are kept, so running it again is safe.
set -eu
cd "$(dirname "$0")"
mkdir -p secrets
chmod 700 secrets
rand() { od -An -N24 -tx1 /dev/urandom | tr -d ' \n'; }
[ -s secrets/postgres_password ] || rand > secrets/postgres_password
if [ ! -s secrets/passlatch_db_password ]; then
  rand > secrets/passlatch_db_password
  rm -f secrets/passlatch_db_url
fi
[ -s secrets/passlatch_db_url ] || \
  printf 'postgres://passlatch:%s@postgres:5432/passlatch?sslmode=disable' "$(cat secrets/passlatch_db_password)" > secrets/passlatch_db_url
# Readable by the container users (postgres runs as 70, passlatch as 65532);
# the directory itself stays private to you.
chmod 644 secrets/*
echo "secrets written to $(pwd)/secrets"
