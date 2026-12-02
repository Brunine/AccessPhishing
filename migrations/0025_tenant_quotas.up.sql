-- 0025_tenant_quotas.up.sql — per-tenant resource quotas/limits (M13d).
--
-- Hybrid enforcement: the API always exposes usage; rejections happen only
-- when the process-level gate PF_QUOTAS_ENFORCE is on (report-only by default).
-- A tenant is UNCAPPED for a resource when it has no row here: quotas are NOT
-- auto-provisioned (unlike tenant_policies 0002), so an absent row = no limit.
-- Each row caps one of the v1 13-resource set; the resource vocabulary is
-- CHECK-constrained so an unknown resource can never be stored.

BEGIN;

CREATE TABLE tenant_quotas (
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    resource    TEXT NOT NULL CHECK (resource IN (
        'campaigns', 'contacts', 'recipients', 'templates', 'sending_profiles',
        'domains', 'engines', 'api_keys', 'users', 'engagements', 'clients',
        'app_profiles', 'dns_credentials'
    )),
    limit_value INTEGER NOT NULL CHECK (limit_value >= 0),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, resource)
);

CREATE TRIGGER trg_tenant_quotas_updated_at
    BEFORE UPDATE ON tenant_quotas
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

COMMIT;
