#!/bin/sh
# PhishForge restore DRILL (M13e).
#
# Proves a backup is restorable: it restores a dump into a THROWAWAY database
# on the running stack's postgres and smoke-checks the result. It never
# touches the live phishforge database. The full production-restore procedure
# (stop, recreate, restore, start) is documented in deploy/README.md.
#
# Usage:
#   deploy/restore.sh <dumpfile> [--keep]
#
# Env:
#   POSTGRES_CONTAINER  override the postgres container (default: resolved via
#                       deploy/docker-compose.prod.yml; set e.g.
#                       phishforge-dev-postgres-1 to drill against the dev DB)
#   PGUSER              default phishforge
#
# Checks performed on the restored DB:
#   - schema_migrations exists, is not dirty, and its version is a migration
#     this checkout ships (golang-migrate state — the prod migrate runner owns
#     it). An older dump drills fine pre-upgrade; a version NEWER than this
#     checkout fails.
#   - public table count (printed; sanity-warned when implausibly low)
#   - tenants/users row counts (printed)

set -eu

usage() { echo "usage: $0 <dumpfile> [--keep]" >&2; }

dump="${1:-}"
[ -n "$dump" ] && [ -f "$dump" ] || { usage; exit 2; }
keep=0
case "${2:-}" in
  "") ;;
  --keep) keep=1 ;;
  *) usage; exit 2 ;;
esac
PGUSER="${PGUSER:-phishforge}"
TS=$(date '+%Y%m%d-%H%M%S')
scratch="phishforge_restore_drill_$TS"

here=$(cd "$(dirname "$0")" && pwd)
migs=$(ls "$here"/../migrations/*.up.sql 2>/dev/null \
  | sed 's|.*/\([0-9][0-9][0-9][0-9]\)_.*|\1|; s|^0*||' \
  | sort -n)
[ -n "$migs" ] || { echo "restore: cannot determine migrations head" >&2; exit 1; }
mighead=$(echo "$migs" | tail -1)

if [ -z "${POSTGRES_CONTAINER:-}" ]; then
  # The compose file interpolates PF_DB_PASSWORD mandatorily, so the lookup
  # needs the deployment's env file when one exists (repo root .env) —
  # otherwise file loading fails even with the stack up.
  set -- docker compose -f "$here/docker-compose.prod.yml"
  if [ -f "$here/../.env" ]; then
    set -- "$@" --env-file "$here/../.env"
  fi
  POSTGRES_CONTAINER=$("$@" ps -q postgres 2>/dev/null || true)
  [ -n "$POSTGRES_CONTAINER" ] || {
    echo "restore: cannot resolve the stack's postgres container (is the stack up? set POSTGRES_CONTAINER to override)" >&2
    exit 1
  }
fi

log() { echo "restore: $*"; }
pg() { docker exec -e PGUSER="$PGUSER" "$POSTGRES_CONTAINER" psql -d "$1" -tAc "$2"; }

log "container=$POSTGRES_CONTAINER dump=$dump scratch=$scratch (head=$mighead)"

if [ "$(pg postgres "SELECT count(*) FROM pg_database WHERE datname='$scratch'")" != "0" ]; then
  echo "restore: scratch database $scratch already exists" >&2
  exit 1
fi
docker exec -e PGUSER="$PGUSER" "$POSTGRES_CONTAINER" createdb "$scratch"

cleanup() {
  if [ "$keep" = "1" ]; then
    log "keeping scratch database $scratch for inspection"
  else
    if ! docker exec -e PGUSER="$PGUSER" "$POSTGRES_CONTAINER" dropdb --force "$scratch" >/dev/null 2>&1; then
      log "WARNING: could not drop scratch database $scratch"
    fi
  fi
}
trap cleanup EXIT

# Restore. Custom-format dumps stream over stdin — no docker cp needed.
log "restoring (this can take a while)..."
if ! cat "$dump" | docker exec -i -e PGUSER="$PGUSER" "$POSTGRES_CONTAINER" \
    pg_restore --dbname="$scratch" --no-owner --exit-on-error; then
  echo "restore: pg_restore FAILED — the backup is NOT restorable as-is" >&2
  exit 1
fi

state=$(pg "$scratch" "SELECT version, dirty FROM schema_migrations") || {
  echo "restore: schema_migrations missing — restored DB has no golang-migrate state" >&2
  exit 1
}
version=$(echo "$state" | cut -d'|' -f1)
dirty=$(echo "$state" | cut -d'|' -f2)
# Version semantics: the dump may be OLDER than this checkout (drilling the
# current backup against a newer tree pre-upgrade is legitimate and passes),
# but the version must be a migration this checkout actually ships, and never
# newer than the head.
if [ "$version" -gt "$mighead" ] 2>/dev/null; then
  echo "restore: FAILED — dump migration version $version is NEWER than this checkout's migrations head $mighead (upgrade the checkout before drilling)" >&2
  exit 1
fi
if ! printf '%s\n' "$migs" | grep -qx "$version"; then
  echo "restore: FAILED — migration version $version is not a migration this checkout ships (head $mighead)" >&2
  exit 1
fi
if [ "$dirty" != "f" ]; then
  echo "restore: FAILED — schema_migrations is dirty" >&2
  exit 1
fi

tables=$(pg "$scratch" "SELECT count(*) FROM information_schema.tables WHERE table_schema='public'")
tenants=$(pg "$scratch" "SELECT count(*) FROM tenants")
users=$(pg "$scratch" "SELECT count(*) FROM users")

log "PASS — migration version $version (a migration this checkout ships, head $mighead), not dirty"
log "      public tables: $tables | tenants: $tenants | users: $users"
if [ "$tables" -lt 10 ]; then
  log "WARNING: implausibly low table count — inspect the scratch DB before deleting"
fi
