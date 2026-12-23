-- delete_after is the per-document deadline a retention rule produced. It is
-- nullable because most documents have no deadline: every document under
-- "indefinite" retention, and every document with no valid_not_after under
-- the default, carries none.
ALTER TABLE datastore ADD COLUMN delete_after TIMESTAMP NULL;

-- The sweep reads "delete_after <= now()" and nothing else, so it is the
-- whole index. MariaDB has no partial index, so the rows without a deadline
-- ride along as NULLs rather than being left out.
CREATE INDEX datastore_delete_after ON datastore (delete_after);
