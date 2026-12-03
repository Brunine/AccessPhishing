# Architecture Decision Records

This file logs significant architecture decisions. Format per record:
**Status · Context · Decision · Consequences**. Append new records; never
rewrite a superseded one — mark it `Superseded by ADR-NNNN` instead.

---

## ADR-0001 — Application profiles are file-defined, DB-backed, explicit-capture (M10b)

**Status:** Accepted — 2026-11-24. Resolved (M14c) — per-request profile
re-resolution is implemented as an explicit operator-triggered hot reload
("finish with reload"): `POST /campaigns/{id}/proxy/reload` (0.25.0) rebuilds
the instance through the full start path (fail closed) and swaps it under the
running listener — same port, front route and exposure; `profile_stale` on
`GET /campaigns/{id}/proxy/status` surfaces drift; reload is audited
(`campaign.proxy.reload`) and is never fired automatically by a profile
update. Implementation landed since this record was written: the Phase 3
profiles runtime (PR #10), M5 proxy consumption of compiled profiles (PR #11),
and the M14c reload.

### Context

M5's AiTM reverse proxy needs a per-application description of *how* to phish and
proxy a target login surface: form shape, SSO/MFA flow, session markers, and
clone configuration. Today a single engine carries an ad-hoc
[`engineconfig.Capture`](../internal/engineconfig/engineconfig.go) block
(`credential_form_fields`, `session_cookies`, `token_query_key`, …). That is
enough for one hand-tuned engine but does not scale to a reviewed, shareable,
per-tenant library of application targets, and it predates engagements/domain
inventory, so it has no authorization story.

We need a contract that (a) M5 can consume at request time, (b) the M6 LLM/clone
layer can consume for lookalike generation, (c) is reviewable and shareable, and
(d) inherits the tenant-scoping + admin-authorization guarantees the rest of the
platform already enforces.

### Decision

1. **File-based YAML schema, versioned.** Profiles are authored as YAML
   (`docs/PROFILES/SCHEMA.md`, v1). YAML is versionable in git, reviewable as a
   diff, and shareable between operators/engagements. A required integer
   `version` field gates forward compatibility: a v1 parser rejects versions it
   does not implement rather than best-effort parsing a future shape — the same
   fail-closed stance `engineconfig` takes on unknown fields.

2. **Backed by a tenant-owned DB row.** Each profile is stored as a row
   (`app_profiles`, proposed migration `0021`) with `UNIQUE (tenant_id, name)`,
   `created_by`, an `updated_at` trigger, the parsed `spec` (JSONB), the exact
   `spec_yaml` source, and a checksum. This gives tenant scoping, audit, and a
   `verified → active` lifecycle. Engagement binding + an **admin**
   authorization gate live in a separate `app_profile_assignments` table — the
   same independent-checks design as `domain_assignments` (M8b/`0017`):
   *verification* (the YAML validates) and *authorization* (an admin clears an
   assignment) are enforced independently.

3. **Capture is an explicit allowlist.** Only fields marked `capture: true`
   enter the credential set. This is not a stylistic choice — it is enforced by
   the existing capture-only boundary: the proxy keeps only allowlisted field
   names, and the orchestrator's `sanitizeEnginePayload` strips every value and
   records **names only** in the `creds`/`session_hijacked` event metadata. A
   profile, by construction, can cause a field *name* to be recorded and nothing
   more; there is no key that stores a raw value.

4. **Profiles never carry secrets.** `session.token_locations` describe *where*
   a token lives and *that* it is sensitive — never a value. Real secrets stay
   in the AES-GCM `*_encrypted` columns. The validator rejects value-bearing
   keys (`SECRETS-NO-VALUES`).

5. **Namespaced extensibility.** Unknown `x-` keys are ignored; any other
   unknown key is an error. A reserved ignore-namespace lets a long-lived,
   shareable artifact be annotated against a newer schema without breaking older
   parsers, while core keys stay strict.

### What M5 will do with this contract

- At request time the proxy loads the campaign engagement's **active,
  authorized** profile, compiles it to an `engineconfig.Capture`, and serves.
  An invalid, unsupported-method, or unauthorized profile → the campaign is
  refused (fail closed).
- **Recommendation (for ruling):** profile edits take effect **without a
  campaign re-launch** — the proxy reads the current active profile per request,
  and every profile change is written to the audit log. Rationale: an operator
  fixing a selector mid-engagement should not have to tear down and re-launch a
  live campaign; the authorization gate (admin-approved assignment) already
  bounds *which* profile applies, so re-reading its body is safe. The
  alternative — snapshotting the profile at launch — is more reproducible but
  freezes bugs into a running campaign. We recommend read-current + audit, and
  flag it for confirmation.

### Consequences

- **+** One reviewed, tenant-scoped, authorized library of application targets;
  M5 and M6 share one contract; capture stays provably name-only.
- **+** Reuses the domains lifecycle/authorization pattern — no new auth model.
- **−** Two representations of the target (`spec_yaml` + `spec` JSONB) must be
  kept in sync (checksum guards this).
- **−** v1 implements the `form` method only; `oauth2_code`/`saml_post`/`ntlm`/
  `basic` are reserved-but-unsupported (see open question below), so SSO targets
  wait on a later version.

### Open questions (deferred — not decided here)

1. **OAuth2 code-flow / SAML POST interception model.** The AiTM mechanics for
   authorization-code and SAML flows differ fundamentally from form capture (the
   proxy must sit in the redirect/token-exchange chain and lift the
   `code`/`SAMLResponse` artifact). v1 reserves `auth.oauth2`/`auth.saml` as
   empty maps and defers their shape to M5 design input rather than inventing it.
2. **MFA `push_intercept` / `custom`.** Real-time push (number-matching) relay
   is not the form-capture model; v1 recognizes but does not implement these.
3. **Profile-change propagation.** Read-current + audit (recommended) vs.
   snapshot-at-launch — see the recommendation above.

---

## ADR-0002 — Domain expiry is a scheduled roll, not derive-and-read (M8b hardening)

**Status:** Accepted — 2026-11-25. Implemented. Supersedes the derive-and-note
deferral recorded in the `0017_domains` migration header.

### Context

The `0017_domains` migration header deliberately deferred automatic expiry:

> `'authorized'/'expired' are reserved/derived labels` … `A background job to
> roll rows to 'expired' from expires_at is out of scope here (derive-and-note,
> never auto-mutate).`

So today a domain whose `expires_at` has passed keeps its stored status
(`verified`/`active`/`suspended`); expiry is surfaced only on read
(`Domain.IsExpiredByDate`) and applied to the stored status only when an
operator PATCHes it, and only from `active`/`verified` (the interactive
transition guard, `internal/domain.allowed`, does not offer `suspended →
expired`). That was fine while the inventory was small and every status change
was operator-driven, but it means the stored status silently diverges from
reality, reports must special-case the derived signal, and a lapsed `suspended`
domain can never reach `expired` at all.

### Decision

1. **Scheduled roll over derive-and-read.** A worker job
   (`internal/domain.Roller`, wired in `cmd/worker`) periodically executes
   `UPDATE domains SET status='expired' WHERE expires_at < now() AND status IN
   ('verified','active','suspended')`. The stored status becomes the single
   source of truth; readers and reports no longer re-derive expiry. Default
   cadence is 1h (`DOMAIN_EXPIRY_ROLL_INTERVAL`), and the whole job is
   disableable (`DOMAIN_EXPIRY_ROLL_DISABLED`) to fall back to derive-and-read.

2. **Idempotent and batched.** Each pass locks and transitions at most
   `ExpiryBatchSize` (500) rows via `FOR UPDATE SKIP LOCKED`, draining the
   backlog in bounded batches; re-running changes nothing once drained.

3. **Non-interactive system sweep, outside the transition guard.** The roll is a
   direct bulk UPDATE, intentionally *not* routed through `SetStatus`/`allowed`.
   This is what lets it expire `suspended` domains — a transition the
   operator-facing lifecycle does not offer — because a lapsed registration is a
   global fact, not an operator decision. The interactive guard continues to
   govern operator actions unchanged; `allowed` is **not** modified.

4. **Not tenant-scoped; audited per row.** One pass sweeps every tenant. Each
   transitioned row gets an append-only audit entry (`domain.expire`, system
   actor, `{from,to}` metadata) committed in the same transaction as the status
   change, so the trail never diverges from the mutation.

### Consequences

- **+** Stored status reflects reality without an operator in the loop; reports
  and gates read one value.
- **+** `suspended` domains finally reach `expired`; audit trail is complete and
  attributable to the system sweep.
- **+** Reversible: disable the job and the prior derive-and-note behavior (still
  present on the read path) resumes.
- **−** A domain can change status with no operator action — surprising if one
  forgets the job exists; mitigated by the audit entry and the summary log line.
- **−** The roll reaches a state (`suspended → expired`) the interactive API
  cannot, so the two paths are not symmetric by design; documented here and in
  the `Roller` doc comment so it is not mistaken for a guard bug.
- **−** Up to one interval of staleness between lapse and roll; acceptable for a
  registration-expiry signal and tunable via the interval.

## ADR-0003 — The full-capture vault reverses the names-only ingest boundary deliberately (M12)

**Status:** Accepted — 2026-12-01. Fully implemented in M12 (PR #17):
ingest-time vaulting (Phase B), sessions list/export (Phase C) and the worker
purge job (Phase D) all shipped.

### Context

Since M4 every capture event has been stored **names-only**:
`sanitizeEnginePayload` (internal/api/handlers_engine_events.go) strips captured
values at ingest so the events table never holds a credential or cookie value.
That was the right default, but it blocks the Evilginx-parity requirement at
the heart of M12: a red-team operator needs the actual session cookies (with
attributes) to replay a hijacked session, and signed engagements explicitly
authorize the tenant to collect that material. Migration `0023` (with the
`capture_only`→`full_capture` policy label rename) already provisions the
`capture_vault` table; this record fixes the semantics that make it safe.

### Decision

1. **Ingest is the single enforcement point.** Capture sources (the in-process
   AiTM proxy and the external engine reporter) are **policy-blind**: they
   always ship name→value pairs — and, for session captures, the raw
   Set-Cookie headers of the hijacked cookies — to the ingest endpoint. The
   orchestrator decides their fate: `sanitizeEnginePayload` still strips values
   from the names-only event metadata unconditionally, and when the tenant
   policy is `full_capture` the ingest additionally seals the RAW (pre-
sanitization) payload into the capture vault. Values exist only in process
   memory and on the internal callback wire; they are never logged and never
   persisted unencrypted. The external engine reporter already behaved this
   way for credential fields, so this makes session capture consistent with
   credentials rather than introducing a new exposure class.

2. **The engine reporter's session payload shape is unified.** Previously each
   hijacked cookie was reported as a separate `{cookie, value}` event whose
   shape the sanitizer did not understand — engine-source session events
   recorded **no cookie names at all** (a pre-existing gap). The reporter now
   emits one consolidated event with `payload.cookies` (name→value) plus
   `payload.set_cookie` (raw headers, attributes preserved for replay), which
   the sanitizer already consumes. Engine and orchestrator ship from the same
   repository/version; no cross-version wire compatibility is maintained.

3. **Policy is resolved per capture.** `tenants.GetPolicy` runs at ingest time,
   so flipping a tenant between `capture_only` and `full_capture` takes effect
   on the next capture without restarting any proxy or engine. Fail closed: if
   the policy cannot be determined, the capture is **not recorded at all** —
   the vaulting requirement is unknown, and silently falling back to
   names-only would under-deliver a full_capture tenant's authorized scope.

4. **The vault is an encrypted shadow, not a replacement.** A vault row stores
   the raw payload sealed with the per-tenant AES-256-GCM key derived from
   `ARTIFACT_ENC_KEY`, linked to its names-only event
   (`UNIQUE (event_id, kind)` makes re-ingest idempotent). The event row gains
   `metadata.vaulted = true` **only after** the vault row is durably stored —
   the flag can under-report, never over-report; the vault table itself stays
   the source of truth for exports.

5. **Failure semantics: report, do not roll back.** If the vault write fails
   (encryption error, cipher not configured, storage error) the names-only
   event stands — this is the pre-existing capture behavior — and the ingest
   item reports `vault_error` (OpenAPI 0.21.0) so nothing pretends the full
   capture was secured. A nil cipher on a full_capture tenant is exactly this
   case: fail closed on the encrypted storage, keep the names-only telemetry.

6. **Plaintext leaves the vault only through audited, operator-gated exports.**
   No names-only event path, report, or KPI reads vault rows. The sessions
   list stays metadata-only; the Netscape export renders decrypted cookies and
   is audited as `campaign.sessions.export` (operator) per OpenAPI 0.21.0.
   The worker purge job hard-deletes vault rows past the tenant's
   `credential_retention_days` / `session_retention_days` when `auto_purge` is
   on.

### Consequences

- **+** Full-capture tenants get replay-ready material (values + cookie
  attributes) encrypted at rest and linked to the auditable names-only event.
- **+** One enforcement point: the sanitizer's behavior is unchanged and its
  tests keep proving the names-only default; the vault is purely additive.
- **+** Policy changes are immediate; no proxy/engine restart, no state to
  reconcile between source and policy.
- **−** Captured values now transit the internal callback wire even for
  `capture_only` tenants (they already did for credentials). Mitigated by
  keeping the strip-at-ingest rule and treating the wire as trusted-internal
  (self-hosted deployment; the callback is bearer-token authenticated).
- **−** The engine reporter's session wire shape changed; the engine binary and
  orchestrator must be upgraded together (they already deploy as one artifact).
- **−** A failed vault write loses that capture's full payload permanently (the
  engineproxy does not retry per-item statuses); the operator sees
  `vault_error` in the ingest response. Acceptable: partial capture is never
  misrepresented as full capture.
- **−** Vault growth is unbounded until the purge phase ships; retention
  (`auto_purge` + retention days) is already the documented control.

## ADR-0004 — Public HTTPS exposure is a shared SNI front with inventory-gated hostnames (M12)

**Status:** Accepted — 2026-12-02. Implemented (proxy listeners gain an
opt-in public TLS front; ACME DNS-01 ships with static PEM as the manual
fallback).

### Context

M5 Phase 1 deliberately bound every AiTM proxy to `127.0.0.1` ("never public"
in `manager.go`). That was correct as a default — a reverse proxy holding
credential-capture logic must never bind a public interface by accident — but
Evilginx-parity requires the victim's browser to reach the phishing host over
HTTPS with a valid certificate for the phishlet hostname. Exposing one
listener per campaign (DoS-able, certificate spaghetti, N open ports) is the
wrong shape; exposing the campaign listeners themselves is unsafe.

### Decision

1. **One shared TLS front, never the campaign listeners.** A single
   SNI-routed HTTPS listener (`internal/aitmproxy/tlsfront.go`, enabled only
   with `AITMPROXY_FRONT_ENABLED`) terminates TLS per hostname and relays the
   decrypted stream into the campaign's private localhost listener. The
   per-campaign listeners stay `127.0.0.1`-bound unconditionally. An SNI name
   without a live route aborts the handshake — no route leaks existence.

2. **Certificates are explicit, per-host, and fail closed.** A `CertSource`
   serves one certificate per hostname: `acme.Issuer` (RFC 8555 DNS-01 via
   `golang.org/x/crypto/acme`, Cloudflare API token as the DNS provider,
   per-host chain + persisted ACME account key/KID cached on disk under
   `AITMPROXY_CERT_DIR`) or `acme.Static` (operator-provided
   `<host>.crt/.key` pairs). Startup with the front enabled and no usable
   source exits the process. Certificate acquisition happens during proxy
   start (`Front.Add`): a failure rolls the whole start back — nothing runs.

3. **Exposure is gated by the domain inventory, not by trust in the caller.**
   `POST /campaigns/{id}/proxy/start` accepts an optional
   `{"expose_host": "..."}`. The host must normalize (SNI-safe, no wildcard,
   no bare IP) AND be the name of — or a subdomain of — a tenant-owned domain
   whose status is `verified`/`authorized`/`active` (`exposeHostAllowed`,
   first matching inventory entry decides). Anything else is a 400 before any
   listener exists. Tenant scoping means one tenant can never expose a host
   rooted in another tenant's authorized domain.

4. **The audit trail carries the exposure.** `campaign.proxy.start` metadata
   gains `exposed_host`/`front_addr` when the start requested exposure;
   stop/shutdown drop the front routes (`RemoveCampaign`) with the rest of
   the teardown. `expose` is not independently audited — it is part of the
   audited start.

5. **No migration, no OpenAPI version bump.** The front is runtime wiring:
   the spec stays 0.21.0 within this unshipped milestone and documents the
   optional `ProxyStartRequest` body plus the `exposed_host`/`front_addr`
   status fields.

### Consequences

- **+** Evilginx-parity serving: victims hit a real HTTPS host with a valid
  certificate; nothing about the campaign listeners widens.
- **+** One listener, one certificate pipeline, N hostnames — operator cost
  stays flat as campaigns grow.
- **−** The API process now holds a public listener; deployments behind a
  reverse proxy/CDN that terminate TLS themselves can keep the front
  disabled (default) with zero behavior change.
- **−** The engine-proxy capture path trusts the front's relayed Host header
  only as far as the SNI route did (the front never rewrites requests); a
  victim must use the exposed hostname for the campaign's `hosts` routing to
  apply, which is the intended behavior.
- **−** `Issuer` trusts the Cloudflare API for DNS-01; a token with Zone:Read
  + DNS:Edit is required and its scope is the operator's responsibility.

## ADR-0005 — Tenant provisioning is API-atomic; the first tenant stays DB-direct (M13b)

**Status:** Accepted — 2026-12-02. Implemented (POST /tenants bootstrap block +
the compose profile-gated bootstrap one-shot).

### Context

M13a shipped the production compose stack with a documented limitation: no
built-in first-tenant bootstrap. With an empty database no principal exists, so
no API call can create the first tenant — the chicken-and-egg that
`cmd/devtools/seed` solves by talking to `DATABASE_URL` directly. Every tenant
after the first, though, is provisioned by a platform admin through the API —
and `POST /tenants` only created the bare tenant row: the admin needed three
separate calls (tenant, user, key) with no atomicity, so a failure in between
leaves a tenant that exists but cannot authenticate anyone.

### Decision

1. **Provisioning is one atomic API call.** `POST /tenants` accepts an optional
   `bootstrap` block (`{email, role?, key_name?}`). When present, the tenant
   row, the initial admin user, and the user's first API key are created in ONE
   transaction with their audits (`tenant.create` under the caller's tenant;
   `user.create` and `apikey.create` under the new tenant). The plaintext token
   is returned exactly once in the response's `bootstrap` object and only ever
   stored as a bcrypt hash — it never enters the audit log.

2. **Fail closed on partial provisioning.** Any failure — 409 slug conflict,
   rejected bootstrap payload, storage error — rolls back the whole
   transaction: no tenant, no user, no key. A half-provisioned tenant cannot
   exist.

3. **The first tenant stays DB-direct by design.** A bootstrap API endpoint
   would need a pre-shared out-of-band trust secret — a new authentication
   surface for zero capability gain, since a one-shot container on the host has
   exactly the same trust level as the seed's direct `DATABASE_URL` access. The
   compose stack automates the seed instead: a profile-gated one-shot
   `bootstrap` service runs the seed binary with `PF_BOOTSTRAP_*` env values,
   so `docker compose --profile bootstrap run --rm bootstrap` is the documented
   first-boot step. Tenant/user rows are idempotent (`ON CONFLICT DO
   NOTHING`); reruns mint an additional key (documented — revoke the surplus
   via the API).

4. **No migration; OpenAPI 0.22.0.** Provisioning composes existing tables
   (`tenants`, `users`, `api_keys`). The API change is additive: without the
   bootstrap block, `POST /tenants` behaves exactly as before.

### Consequences

- **+** One-call tenant onboarding with a usable credential; every step audited
  in-tx; nothing half-provisioned survives a failure.
- **+** No new authentication surface: the API provisions only from an
  authenticated platform-admin principal; the first-tenant path keeps the
  host-trust boundary it already had.
- **−** The provisioning response is the second API response carrying a
  plaintext token (precedent: `POST /api-keys`); transport security remains the
  deployment's TLS story (deploy/README.md).
- **−** Seed reruns mint an extra key per run (upsert semantics); the operator
  revokes the surplus via the API.

## ADR-0006 — DNS automation is bring-your-own-credential with a platform fallback (M13c)

**Status:** Accepted — 2026-12-02. Implemented (`internal/dns`, migration 0024,
the `/dns-credentials` endpoints, the two record-automation endpoints, and
per-host ACME resolution).

### Context

Before M13c every DNS step was manual: the operator copied the
`_phishforge.<domain>` verification TXT into their provider's dashboard, waited
for propagation, ran the check, and hand-placed the A record pointing a
hostname at the public proxy front. ACME DNS-01 (ADR-0004) could only run on
the platform-level Cloudflare token, which conflates the operator's zones for
platform-owned domains with the tenant's zones for engagement domains. A
multi-tenant platform can neither ask tenants to hand over API tokens through
a support ticket nor issue certificates for tenant domains it cannot place
`_acme-challenge` records on. The gap: import → verify → point at the proxy →
certificate was four manual steps per domain.

### Decision

1. **Tenants bring their own provider credentials.** `PUT
   /tenants/{id}/dns-credentials` (admin) stores the provider API token as a
   per-tenant AES-GCM envelope — the same cipher and key discipline as every
   other tenant secret. One active credential per (tenant, provider);
   re-saving replaces the secret. The ciphertext never leaves the persistence
   layer: responses, lists, and audit entries carry metadata only, and the
   plaintext token is audited nowhere.

2. **Resolution is tenant-first with an operator-controlled platform
   fallback.** `dns.Service.ForTenant` uses the tenant's active credential
   (decrypted with the tenant's key), then the platform credential from the
   environment (`CLOUDFLARE_API_TOKEN`); with neither it fails closed (409).
   The resolved source (`tenant` / `platform`) is recorded in audit metadata
   so every automated record mutation is attributable.

3. **Automation covers records, never registrar operations.** The platform
   places only the records it needs to function: the
   `_phishforge.<domain>` ownership TXT (the automated verification endpoint
   mints the verification, places the TXT through the provider, and
   immediately runs the standard check), the A record pointing a verified
   hostname at the proxy front, and `_acme-challenge` TXT records through the
   ACME issuer. It never transfers domains, changes nameservers, or touches
   unrelated records. `EnsureA` refuses to overwrite an existing A record
   pointing at a different address (`ErrARecordConflict` → 409): repointing
   live DNS is a destructive act that stays a manual operator decision.

4. **Per-host ACME resolution with tenant isolation.** The proxy front's
   cert source resolves each exposed hostname through the domain inventory
   (tenant-scoped), builds a lazy per-tenant ACME issuer under
   `CertDir/<tenantID>/`, and falls back to the platform issuer only where no
   tenant credential exists. A tenant credential can never issue certificates
   for another tenant's hostname, and a hostname matching several tenants'
   inventory entries fails closed rather than picking one.

5. **Fail closed everywhere.** No credential → 409 before any state changes;
   provider API errors → 502 with the verification row left pending
   (retryable — the next call expires it and mints a fresh token); zone not
   covered by the account → 409; hostname outside the imported domain → 400;
   front IP unconfigured → 400.

### Consequences

- **+** The full domain onboarding path — import, verify, point at the proxy,
  obtain a certificate — runs end-to-end per tenant without the operator
  touching a provider dashboard.
- **+** Single-operator deployments keep working unchanged: the platform
  fallback is optional configuration, not a new requirement.
- **−** Tenant provider tokens are high-value secrets at rest. The AES-GCM
  envelope mitigates database-dump exposure, but a compromised application
  server still observes decrypted tokens in memory (accepted — the same trust
  boundary as SMTP/Graph credentials).
- **−** Cloudflare is the only implemented provider; the `dns.Factory` seam
  makes further providers additive rather than a redesign.
- **−** DNS-01 still requires the zone to live on the credential's account;
  mismatched accounts surface as 409 zone-coverage failures, never as silent
  non-verification.
