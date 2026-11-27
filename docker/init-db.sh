#!/bin/sh
set -e

psql -v ON_ERROR_STOP=1 -U postgres -d postgres <<-SQL
CREATE DATABASE orchestrator;
CREATE DATABASE casbin;
SQL

# Apply orchestrator migrations in numeric order
for f in $(ls /docker-entrypoint-initdb.d/scripts/sql/*.up.sql | sort -V); do
  echo "Applying $f"
  psql -v ON_ERROR_STOP=0 -U postgres -d orchestrator -f "$f"
done

# Apply casbin migrations
for f in $(ls /docker-entrypoint-initdb.d/scripts/casbin/*.up.sql | sort -V); do
  echo "Applying $f"
  psql -v ON_ERROR_STOP=0 -U postgres -d casbin -f "$f"
done
