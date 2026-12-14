package db

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/sirosfoundation/siros-vc/pkg/sqlstore"

	"github.com/jmoiron/sqlx"
)

// sqlUniqueCommitments is the SQL backend of UniqueCommitments.
type sqlUniqueCommitments struct {
	db      *sqlx.DB
	dialect sqlstore.Dialect
}

// NewSQLUniqueCommitmentColl creates the SQL-backed UniqueCommitments.
func NewSQLUniqueCommitmentColl(service *Service, db *sqlx.DB, dialect sqlstore.Dialect) *UniqueCommitments {
	return &UniqueCommitments{Service: service, backend: &sqlUniqueCommitments{db: db, dialect: dialect}}
}

func (s *sqlUniqueCommitments) insertCommitment(ctx context.Context, row uniqueCommitmentRow) error {
	query := s.dialect.Rebind(`INSERT INTO unique_commitments (scope, path, key_hash, commitment, accepted_at, releasable_by, kept_by, generation) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ` +
		s.dialect.UpsertClause([]string{"scope", "path", "key_hash"}, nil))
	_, err := s.db.ExecContext(ctx, query, row.Scope, row.Path, row.KeyHash, row.Commitment, row.AcceptedAt, row.ReleasableBy, row.KeptBy, row.Generation)
	return err
}

func (s *sqlUniqueCommitments) record(ctx context.Context, key storedKey) (uniqueCommitmentRow, error) {
	var row uniqueCommitmentRow
	query := s.dialect.Rebind(`SELECT scope, path, key_hash, commitment, accepted_at, releasable_by, kept_by, generation FROM unique_commitments WHERE scope = ? AND path = ? AND key_hash = ?`)
	if err := s.db.GetContext(ctx, &row, query, key.Scope, key.Path, key.KeyHash); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return row, ErrNoDocuments
		}
		return row, err
	}
	return row, nil
}

// A row whose releasable_by is already empty is one somebody else's keep
// made permanent, and is left alone - including its kept_by, which is what
// says whose keep that was.
func (s *sqlUniqueCommitments) keepCommitments(ctx context.Context, rows []uniqueCommitmentRow, call string) error {
	match := make([]string, 0, len(rows))
	args := make([]any, 0, 4*len(rows)+1)
	args = append(args, call)
	for _, row := range rows {
		match = append(match, `(scope = ? AND path = ? AND key_hash = ? AND commitment = ?)`)
		args = append(args, row.Scope, row.Path, row.KeyHash, row.Commitment)
	}
	query := s.dialect.Rebind(`UPDATE unique_commitments SET releasable_by = '', kept_by = ? WHERE releasable_by <> '' AND (` + strings.Join(match, ` OR `) + `)`)
	_, err := s.db.ExecContext(ctx, query, args...)
	return err
}

func (s *sqlUniqueCommitments) releaseCommitment(ctx context.Context, key storedKey, call string) error {
	query := s.dialect.Rebind(`DELETE FROM unique_commitments WHERE scope = ? AND path = ? AND key_hash = ? AND releasable_by = ?`)
	_, err := s.db.ExecContext(ctx, query, key.Scope, key.Path, key.KeyHash, call)
	return err
}

func (s *sqlUniqueCommitments) rearmCommitment(ctx context.Context, key storedKey, commitment, call string) error {
	query := s.dialect.Rebind(`UPDATE unique_commitments SET releasable_by = ?, kept_by = '' WHERE scope = ? AND path = ? AND key_hash = ? AND commitment = ? AND releasable_by = '' AND kept_by = ?`)
	_, err := s.db.ExecContext(ctx, query, call, key.Scope, key.Path, key.KeyHash, commitment, call)
	return err
}

func (s *sqlUniqueCommitments) disownCommitment(ctx context.Context, key storedKey, commitment string) error {
	query := s.dialect.Rebind(`UPDATE unique_commitments SET kept_by = '' WHERE scope = ? AND path = ? AND key_hash = ? AND commitment = ? AND releasable_by = ''`)
	_, err := s.db.ExecContext(ctx, query, key.Scope, key.Path, key.KeyHash, commitment)
	return err
}

func (s *sqlUniqueCommitments) insertReset(ctx context.Context, row uniqueCommitmentResetRow) error {
	query := s.dialect.Rebind(`INSERT INTO unique_commitment_resets (scope, path, key_hash, evidence_ref, previous_commitment_sha256, approved_by, approved_at) VALUES (?, ?, ?, ?, ?, ?, ?) ` +
		s.dialect.UpsertClause([]string{"scope", "path", "key_hash", "evidence_ref"}, nil))
	_, err := s.db.ExecContext(ctx, query, row.Scope, row.Path, row.KeyHash, row.EvidenceRef, row.PreviousSHA256, row.ApprovedBy, row.ApprovedAt)
	return err
}

func (s *sqlUniqueCommitments) resetPrevious(ctx context.Context, key storedKey, evidenceRef string) (string, error) {
	var previous string
	query := s.dialect.Rebind(`SELECT previous_commitment_sha256 FROM unique_commitment_resets WHERE scope = ? AND path = ? AND key_hash = ? AND evidence_ref = ?`)
	err := s.db.GetContext(ctx, &previous, query, key.Scope, key.Path, key.KeyHash, evidenceRef)
	return previous, err
}

func (s *sqlUniqueCommitments) deleteCommitment(ctx context.Context, key storedKey, commitment, generation string) (bool, error) {
	query := s.dialect.Rebind(`DELETE FROM unique_commitments WHERE scope = ? AND path = ? AND key_hash = ? AND commitment = ? AND generation = ?`)
	n, err := affectedRows(s.db.ExecContext(ctx, query, key.Scope, key.Path, key.KeyHash, commitment, generation))
	return n > 0, err
}

// affectedRows returns the rows a statement changed.
func affectedRows(result sql.Result, err error) (int64, error) {
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}
