-- 0025_tenant_quotas.down.sql — drop per-tenant resource quotas (M13d).

BEGIN;

DROP TABLE IF EXISTS tenant_quotas;

COMMIT;
