ALTER TABLE datastore DROP COLUMN issued_at;
DROP INDEX IF EXISTS datastore_backfill_pending;
DROP INDEX IF EXISTS datastore_delete_after;
ALTER TABLE datastore DROP COLUMN delete_after;
