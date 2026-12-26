ALTER TABLE datastore DROP COLUMN issued_at;
DROP INDEX datastore_delete_after ON datastore;
ALTER TABLE datastore DROP COLUMN delete_after;
