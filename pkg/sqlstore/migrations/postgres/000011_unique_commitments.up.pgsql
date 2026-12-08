-- One commitment per key value for each unique hash_commitment entry of
-- Credential Auxiliary Data. The primary key is what makes concurrent
-- issuances on different replicas agree on the first commitment stored.
CREATE TABLE unique_commitments (
    scope        VARCHAR(128) NOT NULL,
    path         VARCHAR(256) NOT NULL,
    key_hash     VARCHAR(64) NOT NULL,
    commitment   VARCHAR(128) NOT NULL,
    accepted_at  TIMESTAMPTZ NOT NULL,
    -- The Accept call that may remove the row, or empty once the row stays
    -- until a reset.
    releasable_by VARCHAR(32) NOT NULL,
    -- The Accept call whose keep made the row stay, or empty while the row
    -- is still releasable. It is what lets a keep that failed afterwards
    -- give back the rows IT made permanent and only those: a retry and a
    -- concurrent reservation of the same commitment both see a row they did
    -- not keep, and leave the issuance that keeps it on record.
    kept_by VARCHAR(32) NOT NULL,
    -- Names THIS row, and changes only when a row is stored where none
    -- was. A reset deletes by it, so an approval can only remove the
    -- record it was given for - not one a reissuance stored, under the
    -- same commitment, after the approval was read.
    generation VARCHAR(32) NOT NULL,
    PRIMARY KEY (scope, path, key_hash)
);

-- The audit trail of operator-approved resets.
CREATE TABLE unique_commitment_resets (
    scope                       VARCHAR(128) NOT NULL,
    path                        VARCHAR(256) NOT NULL,
    key_hash                    VARCHAR(64) NOT NULL,
    evidence_ref                VARCHAR(256) NOT NULL,
    previous_commitment_sha256  VARCHAR(64) NOT NULL,
    approved_by                 VARCHAR(256) NOT NULL,
    approved_at                 TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (scope, path, key_hash, evidence_ref)
);
