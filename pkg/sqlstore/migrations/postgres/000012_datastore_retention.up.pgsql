-- delete_after is the per-document deadline a retention rule produced. It is
-- nullable because most documents have no deadline: every document under
-- "indefinite" retention, and every document with no valid_not_after under
-- the default, carries none.
ALTER TABLE datastore ADD COLUMN delete_after TIMESTAMPTZ;

-- The sweep reads "delete_after <= now()" and nothing else, so it is the
-- whole index. Partial, because the rows without a deadline are the ones it
-- must never touch and there is no reason to carry them here.
CREATE INDEX datastore_delete_after ON datastore (delete_after)
    WHERE delete_after IS NOT NULL;
