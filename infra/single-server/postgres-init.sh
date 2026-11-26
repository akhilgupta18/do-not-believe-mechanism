#!/bin/sh
# First start of the postgres container only (docker-entrypoint-initdb.d).
# The application connects as `dnb`: owner of the `dnb` database, NOT a superuser, with CREATEROLE so the
# first migration can create the NOLOGIN role `dnb_app` that row-level security runs under. Production
# refuses to start if tenant isolation would be bypassed (superuser / BYPASSRLS).
set -eu
psql -v ON_ERROR_STOP=1 -v pw="$DNB_DB_PASSWORD" --username "$POSTGRES_USER" --dbname postgres <<'EOSQL'
CREATE ROLE dnb LOGIN CREATEROLE NOSUPERUSER NOBYPASSRLS PASSWORD :'pw';
CREATE DATABASE dnb OWNER dnb;
EOSQL
