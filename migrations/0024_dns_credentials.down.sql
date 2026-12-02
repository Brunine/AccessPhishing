-- 0024_dns_credentials.down.sql — drop the M13c DNS credential store.

BEGIN;

DROP TABLE IF EXISTS dns_credentials;

COMMIT;
