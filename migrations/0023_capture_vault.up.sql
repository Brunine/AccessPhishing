-- 0023_capture_vault.up.sql — M12: full-capture vault (ADR-0003).
--
-- Reverses the names-only ingest boundary DELIBERATELY for tenants whose
-- policy opts in. tenant_policies.capture already existed since 0002 with the
-- values 'capture_only' | 'full' and zero Go consumers; migration 0023 renames
-- the 'full' label to 'full_capture' so the stored vocabulary matches the
-- documented M12 policy surface (PostgreSQL enum values are referenced by Oid,
-- so the chk_capture_only_no_passwords CHECK follows the rename unchanged).
-- The default remains 'capture_only': without an explicit policy change, the
-- names-only ingest boundary stands exactly as before.
--
-- When a tenant's policy is 'full_capture', every creds / session_hijacked
-- capture (either source: the external engine reporter or the in-process AiTM
-- proxy) is ALSO stored here, encrypted at rest with the per-tenant
-- AES-256-GCM envelope produced by internal/crypto — the same cipher that
-- protects sending-profile secrets (ARTIFACT_ENC_KEY master key, HKDF-derived
-- per-tenant key). Plaintext credentials and cookie values are never stored in
-- the clear, never logged, and never returned by the names-only event path.
--
-- Retention is enforced by the worker's vault purge job (M12) using the
-- tenant_policies columns that have existed since 0002:
-- credential_retention_days (creds rows), session_retention_days (session
-- rows), auto_purge=false skips the tenant entirely. Rows are HARD-deleted;
-- there are no tombstones for captured material.
--
-- Additive only; no backfill. Numbering continues from 0022 (clients).

BEGIN;

ALTER TYPE capture_mode RENAME VALUE 'full' TO 'full_capture';

CREATE TABLE capture_vault (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    campaign_id  UUID NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    recipient_id UUID NOT NULL REFERENCES recipients(id) ON DELETE CASCADE,
    event_id     UUID NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    kind         TEXT NOT NULL CHECK (kind IN ('creds', 'session')),
    payload_enc  TEXT NOT NULL,   -- internal/crypto envelope: version(1) || nonce(12) || ciphertext+tag, base64
    captured_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- One vault row per captured event per kind: the events row is the
    -- names-only record; the vault row is its encrypted full-capture shadow.
    UNIQUE (event_id, kind)
);

CREATE INDEX idx_capture_vault_tenant   ON capture_vault (tenant_id);
CREATE INDEX idx_capture_vault_campaign ON capture_vault (campaign_id, kind, captured_at);
CREATE INDEX idx_capture_vault_purge    ON capture_vault (tenant_id, kind, captured_at);

COMMIT;
