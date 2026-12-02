-- 0023_capture_vault.down.sql — reverse 0023: drop the capture vault and
-- restore the pre-M12 enum label ('full_capture' -> 'full').
--
-- DESTRUCTIVE by design: dropping capture_vault destroys stored captured
-- material. That is the correct direction for a rollback — credential and
-- session material must never outlive the schema that protects it.

BEGIN;

DROP TABLE IF EXISTS capture_vault;

ALTER TYPE capture_mode RENAME VALUE 'full_capture' TO 'full';

COMMIT;
