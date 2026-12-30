#!/bin/sh
# First start of the postgres container only (docker-entrypoint-initdb.d).
# `dnb` owns the `dnb` database and runs the migrations: NOT a superuser, with CREATEROLE so the API can create the
# role `dnb_app` (the app's privileges) and its own login role in it; requests always log in as that one, never as
# `dnb`. Production refuses to start if tenant isolation would be bypassed (superuser / BYPASSRLS).
set -eu
psql -v ON_ERROR_STOP=1 -v pw="$DNB_DB_PASSWORD" --username "$POSTGRES_USER" --dbname postgres <<'EOSQL'
CREATE ROLE dnb LOGIN CREATEROLE NOSUPERUSER NOBYPASSRLS PASSWORD :'pw';
CREATE DATABASE dnb OWNER dnb;
EOSQL
