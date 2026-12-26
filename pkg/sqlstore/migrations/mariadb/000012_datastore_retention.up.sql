-- delete_after is the per-document deadline a retention rule produced. It is
-- nullable because most documents have no deadline: every document under
-- "indefinite" retention, and every document with no valid_not_after under
-- the default, carries none.
--
-- DATETIME(6), written in UTC, as migration 000011 already uses for the same
-- reason: a TIMESTAMP ends in 2038 (2106 on newer MariaDB), and a retention
-- rule may legitimately schedule a deletion past either. Saving a document
-- whose deadline does not fit would fail outright, so the column has to hold
-- every deadline the configuration can express.
ALTER TABLE datastore ADD COLUMN delete_after DATETIME(6) NULL;

-- The sweep reads "delete_after <= now()" and nothing else, so it is the
-- whole index. MariaDB has no partial index, so the rows without a deadline
-- ride along as NULLs rather than being left out.
CREATE INDEX datastore_delete_after ON datastore (delete_after);

-- issued_at records when the most recent completed issuance stamped this
-- row, so that two issuances can be put in order. The deadline cannot do
-- it: retention takes the earliest deadline any rule produces, so a first
-- issuance may legitimately move delete_after earlier than the save's
-- expiry-only one. Nullable because a document that has never been issued
-- carries none, and Replace clears it with the deadline.
--
-- DATETIME(6) for the reason delete_after is, and because the two are
-- compared against the same clock.
ALTER TABLE datastore ADD COLUMN issued_at DATETIME(6) NULL;
