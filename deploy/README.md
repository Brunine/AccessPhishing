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

## Known limitations (deliberate scope of M13a)

- Single-host, single-replica: the in-process AiTM proxy manager and the
  engine supervisor assume one `api` instance. Multi-node/multi-replica is
  later M13 work.
- No per-tenant provisioning automation, DNS automation, or quota enforcement
  yet — next M13 phases.
- Engine start/stop needs `ENGINE_BINARY_PATH` pointing at a binary inside
  the container (mount one); without it the endpoints return 503 as designed.
- No built-in first-tenant bootstrap: create the initial tenant/user/API key
  with `cmd/devtools/seed` against the database (or via the API once an
  operator account exists) — automated provisioning is M13b scope.
