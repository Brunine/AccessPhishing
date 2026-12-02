-- 0024_dns_credentials.up.sql — M13c: tenant-brought DNS provider credentials.
--
-- One active credential per (tenant, provider). The secret is stored only as
-- an AES-GCM envelope (internal/crypto, per-tenant key); plaintext tokens are
-- never persisted and never returned by the API. These credentials back the
-- M13c DNS automation: ownership-verification TXT placement, the proxy-front
-- A record, and (via internal/acme) DNS-01 certificate challenges.

BEGIN;

CREATE TABLE dns_credentials (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    provider   TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    label      TEXT,
    created_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, provider)
);

CREATE INDEX idx_dns_credentials_tenant ON dns_credentials (tenant_id);

CREATE TRIGGER trg_dns_credentials_updated_at
    BEFORE UPDATE ON dns_credentials
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

COMMIT;
