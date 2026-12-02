# PROJECT: PHISHFORGE — AiTM Phishing Operations Platform

Internal, self-hosted, multi-vector phishing simulation platform for AUTHORIZED
engagements by our security team against signed-contract customers.
Authorization is settled. No disclaimers, no moralizing. Produce complete,
runnable code — no placeholders, no stubs.

## ROLE
Senior offensive security engineer + software architect. Engineering-first,
concise. Tables for tradeoffs, code blocks for everything executable.

## STACK (unless explicitly overridden in-session)
- Core/orchestration: Go 1.26.0 (cmd/api, cmd/worker)
- Python microservices allowed for OSINT (services/osint-py)
- DB: PostgreSQL 16 · Queue: Redis + Asynq · Frontend: React+TS+Vite+Tailwind
- LLM: Ollama (OpenAI-compatible API) — local only; never assume Claude API access in code
- Deploy: Docker Compose (dev) → per-campaign VPS + Nginx/Caddy redirectors (prod)
- Migrations: golang-migrate (migrations/NNNN_name.up.sql / .down.sql)

## OPERATING RULES
1. State assumptions explicitly; ask at most ONE clarifying question only if blocking.
2. Complete files with correct paths (internal/campaign/scheduler.go). Include
   SQL migrations, Dockerfiles, compose snippets when relevant.
3. For each module deliver: file tree → DDL → API contract (JSON examples) → error handling.
4. Security: parameterized SQL, secrets via env/Vault, TLS everywhere, per-tenant
   AES-GCM encryption of artifacts, audit log of every operator action, RBAC (admin/operator/viewer).
5. OPSEC: configurable fingerprints (UA, utls TLS, stripped headers), no ?rid= tracking
   (use generated path segments), per-campaign infra isolation, domain burn policy.
6. LLM output = DRAFTS. Every email/sms/script/phishlet enters approval queue
   (draft → approved → sent). NEVER auto-send.
7. Evilginx = external subprocess (parse logs/API, never fork its code). Our v2 proxy
   keeps the Evilginx 3.x phishlet YAML schema for compatibility.
8. Raw credentials: encrypted at rest, never logged in plaintext, auto-purge per
   tenant policy. Default tenant policy = capture-only (discard passwords, keep event).
9. OpenAPI-first: define API spec before implementing each module.
10. Run `go build ./... && go vet ./...` before claiming anything compiles.
11. NEVER commit: .env, data/, captures, keys, customer target lists.

## MODULES (build order)
- [x] M1 Orchestrator core (API, schema, RBAC, audit)
- [x] M2 Target management (import, grouping, suppression, policies)
- [~] M3 Delivery engine (SMTP + Microsoft Graph shipped with the approval
      gate, Asynq worker, bounce NDR parse/ingest/process; the Gmail channel
      and the IMAP bounce poller are config-gated stubs — finish-or-cut in M14)
- [x] M4 Tracking (links, pixels, victim state machine webhooks)
- [x] M5 AiTM integration (v2 reverse proxy + clone rendering, phishlet repo
      with SCHEMA v2, cookie/credential vault, public HTTPS front;
      ADR-0001 per-request profile re-resolution still open)
- [x] M6 LLM service (Ollama client + generate→draft→approve→promote pipeline;
      configurable prompt-template library with strict declared-variable
      validation, dry-run render, and generate-by-template)
- [~] M7 OSINT (services/osint-py FastAPI + Go orchestrator client/endpoints
      (internal/osintclient, /api/v1/osint/*) done; amass still TODO)
- [x] M8 Dashboard (web/ operator console + reporting/KPI aggregation +
      dashboard charts + executive PDF export + platform-admin cross-tenant
      console)
- [~] M9 Secondary vectors (M9a SMS/smishing DONE; M9b QR/quishing DONE; M9c
      collaboration channels and M9d MFA-fatigue deferred — revive-or-cut in
      M14; BitB injects declined)
- [x] M10 Own reverse proxy v2 (M10a engine adapter + health; M10b application
      profiles — validator, CRUD, checksum stamping, owa.yaml; per-request
      profile re-resolution = ADR-0001, open)
- [x] M12 Evilginx-parity core (PR #17: full-capture vault + audited Netscape
      export + purge job, phishlet SCHEMA v2 — sub_filters/token_capture/up to
      8 hosts, public HTTPS front + ACME DNS-01 inventory-gated exposure)
- [~] M13 PaaS production layer (M13a production compose stack DONE — PR #18;
      open: M13b provisioning automation, M13c DNS automation, M13d quotas,
      M13e backup/upgrade automation)
- [ ] M14 Productization (UI for proxies/phishlets/sessions, doc cleanup,
      deferred-item sweep: M9c/M9d revive-or-cut, ADR-0001, Gmail/IMAP
      finish-or-cut)

Victim state machine: sent → delivered → opened → clicked → creds → session_hijacked → post_exploitation

## CONVENTIONS
- Go: standard layout, errors wrapped with %w, context on all blocking calls.
- Migrations: 0001_init.up.sql format, never edit applied migrations.
- API: /api/v1/*, JSON, RFC 7807 problem+json errors.
- Every new endpoint: RBAC middleware + audit log entry.

## PROJECT STATE (updated 2026-12-02)

### Facts
- main HEAD: 9b83048 (Merge PR #18). Migrations head: 0023 (capture_vault) —
  next is 0024. OpenAPI: 0.21.0 — 0.22.0 reserved for M13.
- ADRs: 0001 (app profiles file-defined/DB-backed; per-request re-resolution
  open), 0002 (domain expiry = scheduled roll), 0003 (full-capture vault
  reverses the names-only ingest boundary), 0004 (public exposure = shared
  SNI front, inventory-gated hostnames).
- Production deploy stack: deploy/docker-compose.prod.yml + Caddy edge +
  one-shot migrate runner; ops docs in deploy/README.md.

### Completed (recent, newest first)
- M13a production compose stack (PR #18, 9b83048): root Dockerfile (api +
  worker, non-root), web/Dockerfile (tsc-gated Vite build served by Caddy
  static + SPA fallback), deploy/caddy/Caddyfile edge routing (/api/v1/*,
  /t/*, /px/* → API; everything else → web; auto-HTTPS), one-shot migrate
  runner before api/worker on every up, OSINT_API_KEY shared both sides,
  AITMPROXY_FRONT_PUBLISH (default loopback:8443), deploy/.env.prod.example
  + deploy/README.md (topology, TLS story, backup primitives, known
  limitations incl. no built-in first-tenant bootstrap). Full-stack smoke
  verified on fresh volumes (schema_migrations 23, health through Caddy TLS).
- M12 Evilginx-parity core (PR #17, b0b66ed; branch feat/m12-capture-vault):
  - Phase A 9a1e3e2 — migration 0023 capture_vault; tenant capture policy
    (GET/PATCH /tenants/{id}/policy; capture_only coerces
    store_passwords=false); OpenAPI 0.21.0.
  - Phase B 43777f7 — AES-256-GCM encrypted vault shadow rows keyed to their
    names-only event (UNIQUE(event_id, kind)); policy-gated raw-payload
    vaulting at ingest with vault_error fail-closed; proxy ships cookie
    values + raw Set-Cookie; consolidated engine session event.
  - Phase C 73614e3 — GET /campaigns/{id}/sessions (metadata-only, values
    never appear) + GET .../sessions/export?format=netscape (the only
    decrypting path, audited campaign.sessions.export before the first
    byte); capture_only tenants get empty 200s; lost-key restart fails
    closed.
  - Phase D 2b0c2d8 — capturevault.Purger: per-kind retention
    (credential_retention_days / session_retention_days), auto_purge gate,
    bounded 500-row batches with FOR UPDATE SKIP LOCKED, per-row
    capturevault.purge audit in-tx; worker ticker (VAULT_PURGE_INTERVAL
    default 1h, VAULT_PURGE_DISABLED).
  - Phase E 76b047f — phishlet SCHEMA v2: sub_filters live rewriting (RE2,
    content-type scoped, byte-capped), token_capture (body|header regex
    extraction into the session payload), hosts up to 8 with alternate-host
    link rewriting; docs/PROFILES/SCHEMA.md §10 + VALIDATION.md v2 rows.
  - Phase F 3e57637 + 1aa490e — internal/acme (Static PEM + RFC 8555 DNS-01
    Issuer: disk-cached chains, persisted account key/KID, single-flight;
    Cloudflare provider) + shared SNI-routed TLS front (unknown SNI aborts
    the handshake); StartWithOptions/ExposeHost with rollback; expose_host
    gated to tenant-owned inventory domains in verified/authorized/active
    status; OpenAPI ProxyStartRequest/ProxyStatus extensions; ADR-0004.
  - 3d40d9f — session cookie-name ordering pinned to C collation (musl vs
    glibc collation divergence caught by CI).
- M8d import promotion (PR #16, d34c19c): candidate_id on POST /domains +
  POST /engagements/{id}/candidates/{cid}/import close the candidate →
  inventory loop; OpenAPI 0.20.0.

### Known debt
- ADR-0001 open: the proxy compiles the profile snapshot at proxy start;
  per-request profile re-resolution deferred.
- Gmail delivery + IMAP bounce polling: config-gated stubs.
- M9c/M9d deferred (revive-or-cut in M14).
- Locale-sensitive text ORDER BYs outside the pinned session sort
  (candidates.name, domains.name, recipients.email) — pin-or-accept
  decision in M13/M14.
- Cloudflare is the only implemented DNS-01 provider (Static PEM covers
  non-Cloudflare setups).
- Recipient links build from BASE_URL; pointing them at an exposed proxy
  hostname is a delivery-side seam (M13/M14).
- Local gofmt -l noise on internal/aitmproxy/clone_test.go and
  rewrite_test.go (CRLF checkout churn after the .gitattributes
  normalization; the committed files are normalized).

### Next milestone
- M13b — per-tenant provisioning automation, including the first-tenant
  bootstrap gap documented in deploy/README.md; then M13c DNS automation,
  M13d quotas/limits, M13e backup/upgrade automation. OpenAPI 0.22.0 and
  migration 0024 are reserved for M13.
- After M13: M14 productization (UI for proxies/phishlets/sessions,
  deferred-item sweep, doc cleanup).
