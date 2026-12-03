# Production deployment (M13a)

Single-host Docker Compose stack for the whole platform. Everything is
built from this repository — no prebuilt images are pulled for the
application services.

```
                    ┌──────────────────────────── host ───────────────────────────┐
 victims ──────────►│ :443/:80  caddy edge ──► web (static UI)                    │
 panel operators ──►│      │  /api/v1/*, /t/*, /px/* ──► api :8080                │
 victims (AiTM) ───►│ [AITMPROXY_FRONT_PUBLISH] :443 ──► api SNI front (M12)      │
                    │                                                             │
                    │   api ── worker ── osint ── postgres ── redis (internal)    │
                    │   migrate (one-shot, runs before api/worker on every up)    │
                    └─────────────────────────────────────────────────────────────┘
```

## Services

| Service    | Image source                  | Notes                                                    |
|------------|-------------------------------|----------------------------------------------------------|
| postgres   | `postgres:16-alpine`          | named volume `pgdata`; internal only                     |
| redis      | `redis:7-alpine`              | AOF persistence (Asynq queue survives restarts); internal |
| migrate    | `migrate/migrate:v4.18.1`     | mounts `migrations/`, runs `up` on EVERY boot            |
| api        | root `Dockerfile`             | Go binary, non-root, healthcheck `/api/v1/health`        |
| worker     | same image, `/usr/local/bin/worker` | delivery, expiry roll, vault purge, bounce poll, candidates |
| osint      | `services/osint-py/Dockerfile`| uvicorn :8099, token-authenticated, internal only        |
| web        | `web/Dockerfile`              | Vite build (tsc included) served by Caddy, internal only |
| caddy      | `caddy:2-alpine`              | edge TLS; mounts `deploy/caddy/Caddyfile`                |
| bootstrap  | same image, `/usr/local/bin/seed`   | one-shot first-tenant bootstrap; `--profile bootstrap` only |

## Quick start

```sh
cp deploy/.env.prod.example .env      # repo root — compose reads it via --env-file
# fill: PF_DB_PASSWORD, ARTIFACT_ENC_KEY (openssl rand -hex 32), BASE_URL,
#       PF_PANEL_HOST (public domain for real TLS), OSINT_API_KEY
docker compose -f deploy/docker-compose.prod.yml --env-file .env up -d --build
docker compose -f deploy/docker-compose.prod.yml --env-file .env ps
docker compose -f deploy/docker-compose.prod.yml logs -f api
```

`migrate` runs automatically before `api`/`worker` start (the
`service_completed_successfully` dependency), so first boot and every
upgrade apply the schema the same way. Check it landed:
`docker compose -f deploy/docker-compose.prod.yml run --rm migrate -path /migrations -database "<dsn>" up` → "no change".

## First boot (bootstrap the first tenant)

With an empty database no principal exists, so no API call can create the
first tenant (ADR-0005). The stack ships a one-shot bootstrap service for
exactly that step:

```sh
# set PF_BOOTSTRAP_SLUG and PF_BOOTSTRAP_EMAIL in .env first
docker compose -f deploy/docker-compose.prod.yml --env-file .env --profile bootstrap run --rm bootstrap
```

It provisions the first tenant, its admin user, and the admin's first API
key directly against the database and prints the `pf_...` token once — copy
it immediately, it is never shown again. Reruns are safe for the tenant/user
rows but mint one additional API key per run; revoke the surplus via the API.
Every later tenant is provisioned through the API instead: `POST
/api/v1/tenants` with an optional `bootstrap` block creates the tenant, its
initial admin user and the first API key in ONE transaction (OpenAPI 0.22.0).

## TLS & hostnames

- **Panel** (`PF_PANEL_HOST`): Caddy automatic HTTPS. Default `localhost`
  uses Caddy's internal CA (browser-untrusted, fine for smoke tests). Set a
  public DNS name and Caddy obtains a Let's Encrypt certificate over HTTP-01.
- **AiTM phishing hosts** (M12, ADR-0004): the shared SNI front binds `:443`
  inside the `api` container, published to the host via
  `AITMPROXY_FRONT_PUBLISH` (default loopback `127.0.0.1:8443`). Exposure is
  runtime-gated by the domain inventory (`POST /campaigns/{id}/proxy/start`
  with `expose_host`) and uses per-host certificates from ACME DNS-01
  (`ACME_DIRECTORY_URL` + `CLOUDFLARE_API_TOKEN`) or static PEMs
  (`AITMPROXY_CERT_DIR`). Point `AITMPROXY_FRONT_PUBLISH` at a dedicated IP's
  `443` when using real certificates — it must not collide with the Caddy
  edge on a single host.
- **BASE_URL** builds victim-facing tracking links (`/t/{token}`,
  `/px/{token}`) — route it through the Caddy edge (both prefixes are
  proxied to the API) or a dedicated tracking host.

## Upgrades

```sh
git pull
docker compose -f deploy/docker-compose.prod.yml --env-file .env up -d --build
```

New migrations are applied by the runner before the new binaries start.
Rollback: pin the previous commit and redeploy; schema rollbacks (`migrate
down`) are manual and dangerous — migrations are never edited once applied.

## Backups (primitive; automation is a later M13 phase)

```sh
docker compose -f deploy/docker-compose.prod.yml exec postgres \
  pg_dump -U phishforge phishforge > backup_$(date +%F).sql
# volumes: pgdata (DB), redisdata (queue), pfdata (AiTM clones/certs/engine
# data), caddydata (edge certificates)
```

The capture vault stores AES-256-GCM ciphertext keyed by `ARTIFACT_ENC_KEY` —
back up the key material separately and never commit it.

## Resource quotas (M13d)

Per-tenant resource caps are **report-only by default**. `GET
/tenants/{id}/quotas` always shows each resource's live usage and configured
cap (and whether enforcement is on); `PUT /tenants/{id}/quotas/{resource}`
(admin) sets or clears a cap. Nothing is ever rejected until you opt in:

```sh
# in .env — turn create-time rejection ON (default: false / report-only)
PF_QUOTAS_ENFORCE=true
```

Applies to the `api` service on the next `up` (the create paths are all in the
API; the `worker` creates no quota'd resources). With the gate on, a guarded
create that would exceed a tenant's cap returns `403` problem+json
(`quota exceeded for <resource>: used <n> of <limit>`); a tenant with no cap
row for a resource stays uncapped (quotas are never auto-provisioned). Leaving
the gate off (or unset) keeps usage observable while rejecting nothing — seed
caps first, watch usage, then flip the flag.

## Known limitations (deliberate scope of M13a)

- Single-host, single-replica: the in-process AiTM proxy manager and the
  engine supervisor assume one `api` instance. Multi-node/multi-replica is
  later M13 work.
- Backup/upgrade automation (M13e) is the last open M13 phase; per-tenant
  provisioning (M13b), DNS automation (M13c) and resource quotas (M13d, see
  above) have landed.
- Engine start/stop needs `ENGINE_BINARY_PATH` pointing at a binary inside
  the container (mount one); without it the endpoints return 503 as designed.
- First-tenant bootstrap is an explicit opt-in step (see "First boot" below;
  the one-shot `bootstrap` compose service wraps `cmd/devtools/seed`), and
  later tenants are provisioned through the atomic `POST /tenants` API.
