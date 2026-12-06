package db

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"go.opentelemetry.io/otel/codes"
)

// settlementTimeout bounds a settlement that outlives its request. Keeping
// and releasing a reservation must not be stopped by the client hanging up,
// but context.WithoutCancel drops the deadline along with the cancellation,
// and no SQL backend here sets an operation timeout of its own - so a
// stalled database would hold the settlement open with nothing to end it.
const settlementTimeout = 20 * time.Second

// settling returns a context that no longer cancels with ctx and is bounded
// on its own. Each call gets its own deadline, so one slow settlement does
// not eat another's budget.
func settling(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), settlementTimeout)
}

// UniqueCommitments is the UniqueCommitmentStore. Its protocol is the same
// on every backend, which provides the row operations.
type UniqueCommitments struct {
	Service *Service
	backend uniqueCommitmentBackend
}

// uniqueCommitmentBackend stores the commitment and reset rows. An insert
// leaves a row already stored under the same key in place.
type uniqueCommitmentBackend interface {
	insertCommitment(ctx context.Context, row uniqueCommitmentRow) error
	// record returns the row of key, or ErrNoDocuments.
	record(ctx context.Context, key storedKey) (uniqueCommitmentRow, error)
	// keepCommitments empties, in one statement, the releasable_by of each
	// row a key of rows holds with that row's commitment, and names call as
	// the row's kept_by. A row already kept is left exactly as it is, so a
	// keep never takes over a row another reservation made permanent.
	// rows is not empty.
	keepCommitments(ctx context.Context, rows []uniqueCommitmentRow, call string) error
	// releaseCommitment removes the row of key whose releasable_by is call,
	// if there is one.
	releaseCommitment(ctx context.Context, key storedKey, call string) error
	// rearmCommitment makes the row of key releasable by call again, if the
	// row holds commitment and is the one call's own keep made permanent.
	// It is how a keep that made rows permanent and then failed gives them
	// back, and the kept_by match is what keeps it to its own.
	rearmCommitment(ctx context.Context, key storedKey, commitment, call string) error
	// disownCommitment empties the kept_by of the kept row of key that
	// holds commitment, so no rollback can take it back. It is what a keep
	// says when it has SUCCEEDED on a row another reservation made
	// permanent, and it matches only a row that is still permanent - a row
	// its owner has given back is releasable again, and this leaves it
	// alone for the confirming round to find.
	disownCommitment(ctx context.Context, key storedKey, commitment string) error
	insertReset(ctx context.Context, row uniqueCommitmentResetRow) error
	// resetPrevious returns the previous commitment hash the reset with
	// evidenceRef recorded for key.
	resetPrevious(ctx context.Context, key storedKey, evidenceRef string) (string, error)
	// deleteCommitment removes the row of key that holds commitment and
	// was stored as generation, and reports whether there was one. The
	// generation is what keeps it to the record its caller read.
	deleteCommitment(ctx context.Context, key storedKey, commitment, generation string) (bool, error)
}

// storedKey is a UniqueCommitmentKey as the rows store it: the path
// JSON-encoded and the key hash base64url.
type storedKey struct {
	Scope   string `bson:"scope"`
	Path    string `bson:"path"`
	KeyHash string `bson:"key_hash"`
}

func storedKeyOf(key UniqueCommitmentKey) (storedKey, error) {
	path, err := json.Marshal(key.Path)
	if err != nil {
		return storedKey{}, err
	}
	return storedKey{Scope: key.Scope, Path: string(path), KeyHash: base64.RawURLEncoding.EncodeToString(key.KeyHash)}, nil
}

type uniqueCommitmentRow struct {
	Scope      string    `bson:"scope" db:"scope"`
	Path       string    `bson:"path" db:"path"`
	KeyHash    string    `bson:"key_hash" db:"key_hash"`
	Commitment string    `bson:"commitment" db:"commitment"`
	AcceptedAt time.Time `bson:"accepted_at" db:"accepted_at"`
	// ReleasableBy names the reservation that stored the row, which removes
	// the row when it is released. It is empty once a reservation was kept:
	// the row then stays until a reset.
	ReleasableBy string `bson:"releasable_by" db:"releasable_by"`
	// KeptBy names the reservation whose keep made the row stay, and is
	// empty while the row is still releasable. Only that reservation may
	// give the row back, so a keep that fails after a DIFFERENT one made
	// the same commitment permanent leaves the issuance on record.
	KeptBy string `bson:"kept_by" db:"kept_by"`
	// Generation names THIS row, and changes only when a row is stored
	// where none was. A row re-accepted for the same commitment keeps the
	// generation the stored row has, because the insert leaves that row in
	// place - so the generation is the record, not the commitment.
	//
	// It is what a reset deletes BY. Deleting by key and commitment alone
	// matched a row stored after the reset read the one it approved: two
	// resets reading the same commitment, with a reissuance recording that
	// commitment again between them, had the second delete the new
	// issuance's record and report success. The approval was for the
	// record that was read, and now so is the deletion.
	Generation string `bson:"generation" db:"generation"`
}

// key is the key the row is stored under.
func (r uniqueCommitmentRow) key() storedKey {
	return storedKey{Scope: r.Scope, Path: r.Path, KeyHash: r.KeyHash}
}

type uniqueCommitmentResetRow struct {
	Scope       string `bson:"scope"`
	Path        string `bson:"path"`
	KeyHash     string `bson:"key_hash"`
	EvidenceRef string `bson:"evidence_ref"`
	// PreviousSHA256 is the base64url SHA-256 of the removed commitment:
	// the row shows that a reset happened, and holds no copy of the
	// commitment.
	PreviousSHA256 string    `bson:"previous_commitment_sha256"`
	ApprovedBy     string    `bson:"approved_by"`
	ApprovedAt     time.Time `bson:"approved_at"`
}

// Reserve implements UniqueCommitmentStore.
func (h *UniqueCommitments) Reserve(ctx context.Context, commitments []UniqueCommitment, at time.Time) (UniqueCommitmentReservation, error) {
	ctx, span := h.Service.tracer.Start(ctx, "db:vc:unique_commitment:reserve")
	defer span.End()

	reserved, err := h.reserve(ctx, commitments, at)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return nil, err
	}
	return reserved, nil
}

// acceptRounds bounds the rounds of acceptRow and of keep. Each concurrent
// removal of a row takes one more.
const acceptRounds = 4

// releasableLease is how long a releasable row stays its reservation's. A
// reservation neither kept nor released, as a crash leaves it, leaves its rows
// releasable, and past the lease they give way to the next reservation. A
// reservation kept after the lease can lose its rows that way, and its keep
// then refuses it. Ten minutes is far beyond the server's 30-second write
// timeout and the clock skew between replicas.
const releasableLease = 10 * time.Minute

// errAcceptRounds is returned when concurrent removals of a row left every
// round undecided.
var errAcceptRounds = errors.New("the commitment on record changed during every round of the accept")

// reservation is the rows a Reserve stored as releasable by call.
type reservation struct {
	store *UniqueCommitments
	rows  []uniqueCommitmentRow
	call  string
}

// reserve stores the commitments as releasable by a random call name. On a
// failure it removes the rows that name may still remove.
func (h *UniqueCommitments) reserve(ctx context.Context, commitments []UniqueCommitment, at time.Time) (*reservation, error) {
	call := rand.Text()
	rows := make([]uniqueCommitmentRow, 0, len(commitments))
	for _, c := range commitments {
		k, err := storedKeyOf(c.Key)
		if err != nil {
			return nil, err
		}
		rows = append(rows, uniqueCommitmentRow{Scope: k.Scope, Path: k.Path, KeyHash: k.KeyHash,
			Commitment: base64.RawURLEncoding.EncodeToString(c.Commitment), AcceptedAt: at.UTC(), ReleasableBy: call})
	}
	for i, row := range rows {
		if err := h.acceptRow(ctx, row, i); err != nil {
			return nil, h.refuse(ctx, rows[:i+1], call, err)
		}
	}
	return &reservation{store: h, rows: rows, call: call}, nil
}

// Keep implements UniqueCommitmentReservation. Of the rows of a reservation,
// a row outlasts it only when it or another reservation of the row's
// commitment is kept. On MongoDB the keep updates the rows one document at a
// time, so a database failure during it can keep some rows of a refused
// reservation.
func (r *reservation) Keep(ctx context.Context) error {
	ctx, span := r.store.Service.tracer.Start(ctx, "db:vc:unique_commitment:keep")
	defer span.End()

	err := r.keep(ctx)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
	}
	return err
}

func (r *reservation) keep(ctx context.Context) error {
	if len(r.rows) == 0 {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return r.store.refuse(ctx, r.rows, r.call, err)
	}
	// The keep decides the batch, so a cancelled request cannot stop it -
	// but it is bounded, so a stalled database cannot hold it open.
	settle, cancel := settling(ctx)
	defer cancel()
	if err := r.store.keep(settle, r.rows, r.call); err != nil {
		return r.store.refuse(ctx, r.rows, r.call, err)
	}
	return nil
}

// Release implements UniqueCommitmentReservation.
func (r *reservation) Release(ctx context.Context) error {
	ctx, span := r.store.Service.tracer.Start(ctx, "db:vc:unique_commitment:release")
	defer span.End()

	err := r.store.release(ctx, r.rows, r.call)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
	}
	return err
}

// refuse removes what a refused reservation may still remove, and returns why
// it was refused. A failed removal is the error returned, so the caller cannot
// take it for a conflict.
func (h *UniqueCommitments) refuse(ctx context.Context, rows []uniqueCommitmentRow, call string, reason error) error {
	if released := h.release(ctx, rows, call); released != nil {
		return fmt.Errorf("%w, after: %v", released, reason)
	}
	return reason
}

// acceptRow stores row when its key holds no row, and accepts a row that
// holds the same commitment, whichever call stored it. A different row still
// releasable past releasableLease is removed, and row takes its place. The
// removal names the row's call, so a row its storer kept meanwhile stays.
func (h *UniqueCommitments) acceptRow(ctx context.Context, row uniqueCommitmentRow, index int) error {
	for range acceptRounds {
		// A fresh one per attempt, because this may be STORING the row
		// rather than finding it: a reset removed a row and this call
		// puts one back, and reusing the generation the reservation was
		// built with would hand the restored record the identity of the
		// one that was reset. A second reset holding that identity would
		// then remove a record this call went on to keep. An insert that
		// finds a row leaves it alone, generation included, so a
		// re-accept of the same commitment still reads back whatever the
		// stored row has.
		row.Generation = rand.Text()
		if err := h.backend.insertCommitment(ctx, row); err != nil {
			return err
		}
		stored, err := h.backend.record(ctx, row.key())
		switch {
		case errors.Is(err, ErrNoDocuments):
			// A reset, or the release of the call that stored the row,
			// removed it after the insert.
			continue
		case err != nil:
			return err
		case stored.Commitment != row.Commitment && stored.ReleasableBy != "" && row.AcceptedAt.Sub(stored.AcceptedAt) > releasableLease:
			if err := h.backend.releaseCommitment(ctx, row.key(), stored.ReleasableBy); err != nil {
				return err
			}
			continue
		case stored.Commitment != row.Commitment:
			return &UniqueCommitmentConflict{Index: index}
		}
		return nil
	}
	return errAcceptRounds
}

// keep makes the reserved rows stay, and returns once every row is kept. A
// row that a failed call's release or a reset removed before the keep is
// stored again. A different commitment in its place refuses the call, and the
// rows already kept stay until a reset.
func (h *UniqueCommitments) keep(ctx context.Context, rows []uniqueCommitmentRow, call string) error {
	for range acceptRounds {
		if err := h.backend.keepCommitments(ctx, rows, call); err != nil {
			return h.rearm(ctx, rows, call, err)
		}
		kept, disown, err := h.allKept(ctx, rows, call)
		if err != nil {
			return h.rearm(ctx, rows, call, err)
		}
		if !kept {
			continue
		}
		if len(disown) == 0 {
			return nil
		}
		// Rows another reservation made permanent, which this call is
		// now committed to issuing against. They are disowned HERE and
		// not where they were read, because a keep that disowns as it
		// goes and then fails leaves them owned by nobody: neither its
		// own rollback nor the owner's could remove them, and a
		// commitment stayed permanent with no credential ever issued
		// against it.
		for _, row := range disown {
			if err := h.backend.disownCommitment(ctx, row.key(), row.Commitment); err != nil {
				return h.rearm(ctx, rows, call, err)
			}
		}
		// And confirmed again, because the owner may have given a row
		// back between the read that saw it kept and the disown: the
		// disown then matched nothing, and counting the round as kept
		// would issue a credential against a row the owner is about to
		// release - leaving the key free to take a different commitment
		// with no reset. A row the owner gave back is releasable again,
		// so this round sees it and takes it in the next one.
		//
		// What is left is a failure AFTER a disown in this round: those
		// rows are permanent and owned by nobody, and stay until a
		// reset. That is the same bounded loss as the crash window
		// rearm describes, and it leaves the key pinned to a commitment
		// the holder can still present rather than blocked.
		kept, disown, err = h.allKept(ctx, rows, call)
		if err != nil {
			return h.rearm(ctx, rows, call, err)
		}
		if kept && len(disown) == 0 {
			return nil
		}
	}
	return h.rearm(ctx, rows, call, errAcceptRounds)
}

// rearm gives the rows back to call after a keep that failed, and returns
// the reason it failed.
//
// keepCommitments clears releasable_by; release removes a row BY its
// releasable_by. So between the two, a keep that cleared the rows and then
// could not confirm them - a reset replacing one of them, or a read that
// failed after the update - left the refusal with nothing to remove: the
// rows stayed, permanent, holding a commitment no credential was issued
// for, and blocking the next wallet to present it until an operator reset
// them by hand.
//
// Neither backend can do the clear and the confirmation as one atomic
// step. SQL could, but MongoDB needs a replica set for a transaction and
// nothing else in this deployment assumes one, so the two halves would
// have different guarantees and the contract tests could no longer say one
// thing about both. Undoing is the portable half of the same promise: the
// rows end up releasable by the call that is about to release them, which
// is where they were before the keep.
//
// Scoped to key AND commitment AND "kept by this call", so it can only take
// back a row that THIS keep made permanent. Scoping it to "releasable by
// nobody" alone was not enough, because that is also what a row looks like
// once somebody else kept it: a retry of a commitment already issued
// against, and a concurrent reservation of the same commitment whose keep
// won, both leave a permanent row this call did not make. Rearming one of
// those and then releasing it removed the record of an issued credential,
// and the key could then accept a different commitment with no operator
// reset - the fail-open this whole store exists to prevent, reached by
// undoing a keep that never happened.
//
// The window it does not close is a crash between the keep and here, which
// is the same bounded loss as a crash anywhere else in this flow, and the
// reset tool is what answers it.
func (h *UniqueCommitments) rearm(ctx context.Context, rows []uniqueCommitmentRow, call string, reason error) error {
	// Its own deadline: the keep's may be spent, and this has to run
	// precisely when things have already gone wrong.
	ctx, cancel := settling(ctx)
	defer cancel()
	for _, row := range rows {
		if err := h.backend.rearmCommitment(ctx, row.key(), row.Commitment, call); err != nil {
			// The DATABASE error is what this wraps, and the reason
			// it was rearming comes along as text. Wrapped the other
			// way round, a conflict that then failed to clean up
			// unwrapped as an ordinary UniqueCommitmentConflict and
			// was answered as one - while the rows this call made
			// permanent stayed permanent, because the release that
			// follows removes a row BY its releasable_by and this is
			// what was meant to put it back. A commitment no
			// credential was issued for then sat on the key until an
			// operator reset it, and nothing in the answer said so.
			return fmt.Errorf("the commitments this call had kept could not be made releasable again after %v: %w", reason, err)
		}
	}
	return reason
}

// allKept reports whether each key holds its row with an empty
// releasable_by, and which of those rows some OTHER call made permanent.
// It stores again a row that was removed.
//
// A row another call made permanent has to be disowned before this call
// may rely on it: this call is about to issue a credential against it, and
// the call that made it permanent may still fail afterwards and roll back
// - which would delete the record of a credential that was issued, and let
// the key take a different commitment with no operator reset. Clearing
// kept_by leaves the row permanent and owned by nobody, so neither call
// can take it back; a row this call made permanent itself stays its own,
// because that one it may still give back.
//
// Reported rather than done here. Disowning as the rows are read makes a
// keep that fails LATER in the same round leave those rows owned by
// nobody: this call's rollback cannot remove them, because they were never
// its own, and the owner's cannot either, because its kept_by is gone. The
// commitment then stays permanent with no credential issued against it.
// keep disowns once the whole round has been confirmed, and confirms
// again after.
func (h *UniqueCommitments) allKept(ctx context.Context, rows []uniqueCommitmentRow, call string) (bool, []uniqueCommitmentRow, error) {
	kept := true
	var disown []uniqueCommitmentRow
	for i, row := range rows {
		stored, err := h.backend.record(ctx, row.key())
		switch {
		case errors.Is(err, ErrNoDocuments):
			if err := h.acceptRow(ctx, row, i); err != nil {
				return false, nil, err
			}
			kept = false
		case err != nil:
			return false, nil, err
		case stored.Commitment != row.Commitment:
			return false, nil, &UniqueCommitmentConflict{Index: i}
		case stored.ReleasableBy != "":
			kept = false
		case stored.KeptBy != "" && stored.KeptBy != call:
			disown = append(disown, row)
		}
	}
	return kept, disown, nil
}

// release removes the rows of rows' keys that call stored and may still
// remove. It runs when ctx is cancelled as well: a cancelled request is
// refused too.
func (h *UniqueCommitments) release(ctx context.Context, rows []uniqueCommitmentRow, call string) error {
	ctx, cancel := settling(ctx)
	defer cancel()
	for _, row := range rows {
		if err := h.backend.releaseCommitment(ctx, row.key(), call); err != nil {
			return fmt.Errorf("removing the commitments of a refused reservation: %w", err)
		}
	}
	return nil
}

// Find implements UniqueCommitmentStore.
func (h *UniqueCommitments) Find(ctx context.Context, key UniqueCommitmentKey) (UniqueCommitmentRecord, error) {
	ctx, span := h.Service.tracer.Start(ctx, "db:vc:unique_commitment:find")
	defer span.End()

	k, err := storedKeyOf(key)
	if err != nil {
		return UniqueCommitmentRecord{}, err
	}
	row, err := h.backend.record(ctx, k)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return UniqueCommitmentRecord{}, err
	}
	return UniqueCommitmentRecord{AcceptedAt: row.AcceptedAt, Token: row.Generation}, nil
}

// Reset implements UniqueCommitmentStore.
func (h *UniqueCommitments) Reset(ctx context.Context, key UniqueCommitmentKey, approval UniqueCommitmentReset) error {
	ctx, span := h.Service.tracer.Start(ctx, "db:vc:unique_commitment:reset")
	defer span.End()

	err := h.reset(ctx, key, approval)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
	}
	return err
}

// reset records the approval before it removes the commitment, and the
// approval stays. The removal names the generation of the record it read,
// so an approval can only remove the record it was given for: two resets
// reading the same commitment, with a reissuance recording that commitment
// again between them, had the second delete the new issuance'"'"'s record and
// report success. A retry with the same evidence reference completes a reset
// interrupted between the two, and is refused once the key holds another
// commitment. When a concurrent reset removed the commitment first, reset
// returns ErrNoDocuments.
func (h *UniqueCommitments) reset(ctx context.Context, key UniqueCommitmentKey, approval UniqueCommitmentReset) error {
	k, err := storedKeyOf(key)
	if err != nil {
		return err
	}
	stored, err := h.backend.record(ctx, k)
	if err != nil {
		return err
	}
	if approval.RecordToken != stored.Generation {
		// The approval was given for a record this key no longer holds.
		// Between the operator reading it and sending this, another
		// reset removed it and an issuance put a new one in its place -
		// and with the identity dropped, a stale form deleted the new
		// record and reported success.
		return ErrResetRecordReplaced
	}
	previous, err := sha256Of(stored.Commitment)
	if err != nil {
		return err
	}
	row := uniqueCommitmentResetRow{Scope: k.Scope, Path: k.Path, KeyHash: k.KeyHash, EvidenceRef: approval.EvidenceRef,
		PreviousSHA256: previous, ApprovedBy: approval.ApprovedBy, ApprovedAt: approval.At.UTC()}
	if err := h.backend.insertReset(ctx, row); err != nil {
		return err
	}
	recorded, err := h.backend.resetPrevious(ctx, k, approval.EvidenceRef)
	if err != nil {
		return err
	}
	if recorded != previous {
		return ErrResetEvidenceUsed
	}
	removed, err := h.backend.deleteCommitment(ctx, k, stored.Commitment, stored.Generation)
	if err != nil {
		return err
	}
	if !removed {
		return ErrNoDocuments
	}
	return nil
}

// sha256Of is the base64url SHA-256 of the commitment a stored base64url
// value holds.
func sha256Of(stored string) (string, error) {
	commitment, err := base64.RawURLEncoding.DecodeString(stored)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(commitment)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}
