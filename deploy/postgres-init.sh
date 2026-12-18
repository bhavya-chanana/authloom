#!/bin/sh
# Runs once, on a new data volume: creates the non-superuser role the app connects as, and its database.
# The password goes in as a psql variable, never into the SQL text.
set -eu
psql -v ON_ERROR_STOP=1 --username postgres --dbname postgres -v pw="$APP_DB_PASSWORD" <<'SQL'
CREATE ROLE authloom LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'pw';
CREATE DATABASE authloom OWNER authloom;
SQL
