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

-- The backfill reads the rows the sweep's index deliberately leaves out:
-- "delete_after IS NULL AND valid_not_after IS NOT NULL ORDER BY
-- valid_not_after", a batch at a time. Without an index for them that is a
-- sequential scan and a sort of the whole unstamped backlog, repeated once
-- per batch - so draining a legacy datastore of N documents scans it N/500
-- times.
--
-- Partial on the same predicate, which is what makes it cheap to carry: it
-- holds only the documents still waiting for a deadline, and a row leaves
-- it the moment the backfill stamps one. On a datastore with nothing to
-- reconcile the index is empty.
CREATE INDEX datastore_backfill_pending ON datastore (valid_not_after)
    WHERE delete_after IS NULL AND valid_not_after IS NOT NULL;

-- issued_at records when the most recent completed issuance stamped this
-- row, so that two issuances can be put in order. The deadline cannot do
-- it: retention takes the earliest deadline any rule produces, so a first
-- issuance may legitimately move delete_after earlier than the save's
-- expiry-only one. Nullable because a document that has never been issued
-- carries none, and Replace clears it with the deadline.
--
-- No index: it is only ever read as a guard on a row already located by
-- the primary key.
ALTER TABLE datastore ADD COLUMN issued_at TIMESTAMPTZ;
