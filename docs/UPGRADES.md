# Upgrades (M13e)

How to upgrade a running PhishForge deployment without losing data. The
baseline is the M13a production compose stack
(`deploy/docker-compose.prod.yml`); every version below assumes that stack.

## The upgrade procedure

```sh
# 0. From the repo checkout on the deployment host:
git pull

# 1. MANDATORY pre-upgrade backup (one-shot mode of the backup sidecar):
docker compose -f deploy/docker-compose.prod.yml --env-file .env \
  run --rm -e PF_BACKUP_ONCE=1 backup

# 2. Rebuild and restart. The migrate runner applies new migrations BEFORE
#    the new api/worker binaries start:
docker compose -f deploy/docker-compose.prod.yml --env-file .env up -d --build

# 3. Verify:
docker compose -f deploy/docker-compose.prod.yml --env-file .env ps
curl -sk "https://<panel-host>/api/v1/health"   # PF_PANEL_HOST from .env
docker compose -f deploy/docker-compose.prod.yml --env-file .env logs migrate
```

The dump lands in `PF_BACKUP_HOST_DIR` (default `backups/` at the repository
root, git-ignored). Confirm it exists and is non-trivial in size before
continuing — the one-shot backup exits non-zero if it fails; DO NOT upgrade.

## Rollback

Migrations are never edited and are not automatically rolled back. The
supported rollback is data-level: restore the pre-upgrade dump onto a fresh
database, then run the previous version's binaries.

```sh
# Danger: this replaces the live database. Take a fresh backup first if the
# current data is still wanted.
docker compose -f deploy/docker-compose.prod.yml --env-file .env stop api worker
docker compose -f deploy/docker-compose.prod.yml --env-file .env exec postgres \
  dropdb --force -U phishforge phishforge
docker compose -f deploy/docker-compose.prod.yml --env-file .env exec postgres \
  createdb -U phishforge phishforge
cat backups/phishforge-<pre-upgrade>.dump | \
  docker compose -f deploy/docker-compose.prod.yml --env-file .env exec -T postgres \
  pg_restore -U phishforge --dbname=phishforge --no-owner --exit-on-error
git checkout <previous-commit>          # pin the previous version
docker compose -f deploy/docker-compose.prod.yml --env-file .env up -d --build
```

Prove any dump is restorable first with the drill — it uses a throwaway
database and cannot touch production:

```sh
deploy/restore.sh backups/phishforge-<pre-upgrade>.dump
```

## Version history

One section per shipped version: what an operator must DO (env additions,
manual steps), what happens automatically (migrations), and what breaks.

### 0.25.0 (M14c) — 2026-12-03

- Automatic: no new migration (the proxy reload reuses the existing proxy
  infrastructure; nothing in the database changes).
- New optional env: none required.
- API: new operator endpoint `POST /campaigns/{id}/proxy/reload` — an explicit
  hot-swap of a running AiTM proxy to the campaign's current bound profile
  (ADR-0001 closure). The swap re-builds through the same gates as start (fail
  closed) and keeps the listener's port, front route and exposure. `GET
  /campaigns/{id}/proxy/status` gains `profile_id`, `profile_version`,
  `profile_checksum` and `profile_stale`. Reload is never automatic: after
  editing a bound profile, the operator reloads explicitly (audited
  `campaign.proxy.reload`).
- Breaking changes: none.

### 0.24.0 (M13d) — 2026-12-02

- Automatic: migration 0025 `tenant_quotas` (empty by design — quotas are
  never auto-provisioned; an absent row means the resource is uncapped). No
  downtime, no data migration.
- New optional env: `PF_QUOTAS_ENFORCE` (default `false`, report-only). No
  action required; see deploy/README.md "Resource quotas".
- Breaking changes: none.

### 0.23.0 (M13c) — 2026-12-02

- Automatic: migration 0024 `dns_credentials` (per-tenant AES-GCM envelope;
  plaintext tokens never leave persistence).
- New optional env: none required. `CLOUDFLARE_API_TOKEN` (the platform-wide
  fallback for DNS automation) remains optional — per-tenant credentials via
  `PUT /tenants/{id}/dns-credentials` are preferred.
- Breaking changes: none.

### 0.22.0 (M13b) — 2026-12-02

- Automatic: no new migration (provisioning is code-only).
- New optional env: `PF_BOOTSTRAP_*` — used once by the one-shot bootstrap
  service to create the first tenant (see deploy/README.md "First boot").
- Breaking changes: none.

### 0.21.0 (M13a) — compose baseline

- First production compose stack. New deployment: see deploy/README.md
  "Quick start". Required env: `PF_DB_PASSWORD`, `ARTIFACT_ENC_KEY`,
  `BASE_URL`.
