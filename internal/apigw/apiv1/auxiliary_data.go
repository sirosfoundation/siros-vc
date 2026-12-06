package apiv1

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/SUNET/vc/internal/apigw/db"
	"github.com/SUNET/vc/pkg/cache"
	"github.com/SUNET/vc/pkg/claimpath"
	"github.com/SUNET/vc/pkg/credential/primitives"
	"github.com/SUNET/vc/pkg/mdoc"
	"github.com/SUNET/vc/pkg/model"
	"github.com/SUNET/vc/pkg/openid4vci"
	"github.com/SUNET/vc/pkg/openid4vp"
)

// Credential Auxiliary Data
// (openid-4-verifiable-credential-issuance-auxiliary-data.md in
// sirosfoundation/nym_auth_rulebook).

// derivationSource is the derivations of the data source an issuance
// uses, with the claims they read and the shape that holds those claims.
type derivationSource struct {
	derivations []primitives.Derivation
	claims      map[string]any
	shape       claimpath.Shape
}

// sourceDerivations returns the derivations of the data source this
// issuance uses, and the claims they read: the verified presented claims
// for a presentation source, source otherwise.
func (c *Client) sourceDerivations(scope string, authContext *cache.AuthorizationContext, source map[string]any) (derivationSource, error) {
	src := model.SourceScope{Source: model.DataSourceType(authContext.DataSource), Scope: scope}
	out := derivationSource{claims: source}
	if src.Source == model.DataSourcePresentation {
		src.Presented = authContext.PresentedScope
		out.derivations = c.cfg.APIGW.DataSources.Presentation.Scopes[scope].From[src.Presented].Derivations
		out.claims = storedClaims(authContext.VerifiedClaims)
	} else {
		out.derivations = c.cfg.APIGW.DataSources.DerivationsForSource(scope, src.Source)
	}
	shapes, err := c.cfg.DerivationShapes(src)
	if err != nil {
		return derivationSource{}, err
	}
	out.shape = shapes.Source
	return out, nil
}

// openingSourceClaims returns the claims an opening reads for a source other
// than a presentation, as the source supplied them: a datastore or external
// API document before its derivations run, and for an assertion the claims
// the callback captured before it derived and filtered them. A document
// cached without them gives its document data.
func openingSourceClaims(authContext *cache.AuthorizationContext, document *model.CompleteDocument) map[string]any {
	if authContext.DataSource == string(model.DataSourceAssertion) && len(document.OpeningClaims) > 0 {
		return document.OpeningClaims
	}
	return document.DocumentData
}

// storedClaims is claims as plain maps and slices: a Mongo-backed store
// returns nested objects as bson.D, which a claims path pointer cannot
// walk.
func storedClaims(claims map[string]any) map[string]any {
	normalised, _ := normalizeBSONValue(claims).(map[string]any)
	return normalised
}

// appliedAuxiliaryData is what scope's auxiliary_data makes of an
// issuance.
type appliedAuxiliaryData struct {
	// documentData is the document data with the commitments.
	documentData []byte
	// toWallet are the to_wallet entries with their openings.
	toWallet []openid4vci.AuxiliaryDataEntry
	// unique are the commitments VCICredential records once the request
	// has passed its checks.
	unique []uniqueCommitment
	// reservation holds the unique commitments from the last check until
	// the credential is issued, which keeps them, or fails, which releases
	// them.
	reservation db.UniqueCommitmentReservation
}

// noReservation is the reservation of a credential without unique
// commitments.
type noReservation struct{}

func (noReservation) Keep(context.Context) error    { return nil }
func (noReservation) Release(context.Context) error { return nil }

// applyAuxiliaryData writes the commitments of scope's auxiliary_data into
// the document data. A to_issuer path holds the commitment the wallet sent,
// or nothing.
func (c *Client) applyAuxiliaryData(ctx context.Context, scope string, source derivationSource, documentData []byte, fromWallet []openid4vci.AuxiliaryDataEntry) (appliedAuxiliaryData, error) {
	supported := c.scopeAuxiliaryData(scope)
	commitments, err := walletCommitments(supported.ToIssuer, fromWallet)
	if err != nil {
		return appliedAuxiliaryData{}, err
	}
	if len(supported.ToWallet) == 0 && len(supported.ToIssuer) == 0 {
		return appliedAuxiliaryData{documentData: documentData}, nil
	}
	doc, err := newCommitmentDocument(c.cfg.GetCredentialMetadata(scope), documentData)
	if err != nil {
		return appliedAuxiliaryData{}, fmt.Errorf("scope %q: %w", scope, err)
	}
	toWallet, err := deliverOpenings(ctx, doc, supported.ToWallet, source)
	if err != nil {
		return appliedAuxiliaryData{}, fmt.Errorf("scope %q: %w", scope, err)
	}
	if err := writeCommitments(doc, commitments); err != nil {
		return appliedAuxiliaryData{}, err
	}
	if err := clearUnsent(doc, supported.ToIssuer, fromWallet); err != nil {
		return appliedAuxiliaryData{}, fmt.Errorf("scope %q: %w", scope, err)
	}
	unique, err := uniqueCommitments(scope, source.derivations, supported, doc)
	if err != nil {
		return appliedAuxiliaryData{}, err
	}
	out, err := json.Marshal(doc.claims)
	if err != nil {
		return appliedAuxiliaryData{}, fmt.Errorf("scope %q: %w", scope, err)
	}
	return appliedAuxiliaryData{documentData: out, toWallet: toWallet, unique: unique}, nil
}

// admitAuxiliaryData applies scope's Credential Auxiliary Data to
// documentData, and reserves the unique commitments as the last check before
// signing. A request refused here records no commitment, and of two
// concurrent requests for one key value the store admits one. The caller
// keeps the reservation once the credential is issued, and releases it when
// the issuance fails.
func (c *Client) admitAuxiliaryData(ctx context.Context, scope string, source derivationSource, documentData []byte, fromWallet []openid4vci.AuxiliaryDataEntry, responseEncrypted bool) (appliedAuxiliaryData, error) {
	applied, err := c.applyAuxiliaryData(ctx, scope, source, documentData, fromWallet)
	if err != nil {
		return appliedAuxiliaryData{}, err
	}
	if len(applied.toWallet) > 0 && !responseEncrypted {
		return appliedAuxiliaryData{}, &openid4vci.Error{
			Err:              openid4vci.ErrInvalidEncryptionParameters,
			ErrorDescription: "this credential sends an opening: request credential_response_encryption",
		}
	}
	reservation, err := c.reserveUniqueCommitments(ctx, applied.unique)
	if err != nil {
		return appliedAuxiliaryData{}, err
	}
	applied.reservation = reservation
	return applied, nil
}

// settleUniqueCommitments keeps the unique commitments of an issued
// credential, and releases those of an issuance that failed with issueErr,
// which it returns.
func (c *Client) settleUniqueCommitments(ctx context.Context, applied appliedAuxiliaryData, issueErr error) error {
	if issueErr != nil {
		if err := applied.reservation.Release(ctx); err != nil {
			return fmt.Errorf("%w, after: %v", err, issueErr)
		}
		return issueErr
	}
	return uniqueCommitmentError(applied.unique, applied.reservation.Keep(ctx))
}

// scopeAuxiliaryData returns the auxiliary_data of scope's credential
// metadata, empty for a credential without it.
func (c *Client) scopeAuxiliaryData(scope string) openid4vci.AuxiliaryDataSupported {
	meta := c.cfg.GetCredentialMetadata(scope)
	if meta == nil || meta.AuxiliaryData == nil {
		return openid4vci.AuxiliaryDataSupported{}
	}
	return *meta.AuxiliaryData
}

// deliverOpenings fulfils each to_wallet entry with the source's
// hash_commitment derivation, and returns the entries with their openings.
func deliverOpenings(ctx context.Context, doc *commitmentDocument, entries []openid4vci.AuxiliaryDataEntry, source derivationSource) ([]openid4vci.AuxiliaryDataEntry, error) {
	delivered := make([]openid4vci.AuxiliaryDataEntry, 0, len(entries))
	for _, entry := range entries {
		hc := primitives.HashCommitmentFor(source.derivations, entry.Path)
		if hc == nil {
			return nil, fmt.Errorf("no hash_commitment derivation fulfils to_wallet path %s", entry.Path)
		}
		opening, err := hc.NewOpening(source.claims, source.shape)
		if err != nil {
			return nil, fmt.Errorf("to_wallet path %s: %w", entry.Path, err)
		}
		commitment, err := openid4vci.HashCommitment(entry.Alg, opening)
		if err != nil {
			return nil, err
		}
		if err := doc.setCommitment(entry.Path, entry.Encoding, commitment, false); err != nil {
			return nil, err
		}
		delivered = append(delivered, openid4vci.AuxiliaryDataEntry{
			Type:    entry.Type,
			Alg:     entry.Alg,
			Path:    entry.Path,
			Opening: base64.RawURLEncoding.EncodeToString(opening),
		})
	}
	return delivered, nil
}

// uniqueCommitment is the commitment of a unique entry, under the record
// key of its key value.
type uniqueCommitment struct {
	key        db.UniqueCommitmentKey
	commitment []byte
	// fromWallet is true for a to_issuer entry, whose commitment the wallet
	// sent, and false for a to_wallet entry, whose commitment the issuer
	// derived.
	fromWallet bool
}

// uniqueCommitments returns the commitment doc carries for each entry that
// its hash_commitment derivation makes unique. An optional to_issuer entry
// the wallet did not send carries none.
func uniqueCommitments(scope string, derivations []primitives.Derivation, supported openid4vci.AuxiliaryDataSupported, doc *commitmentDocument) ([]uniqueCommitment, error) {
	var unique []uniqueCommitment
	for _, d := range derivations {
		hc := d.HashCommitment
		if hc == nil || hc.Unique == nil {
			continue
		}
		commitment, present := doc.writtenAt(hc.Path)
		if !present {
			continue
		}
		u, err := newUniqueCommitment(scope, hc, commitment, supported, doc)
		if err != nil {
			return nil, err
		}
		unique = append(unique, u)
	}
	return unique, nil
}

// newUniqueCommitment is commitment under the record key of the key value
// doc carries for hc.
func newUniqueCommitment(scope string, hc *primitives.HashCommitmentArgs, commitment []byte, supported openid4vci.AuxiliaryDataSupported, doc *commitmentDocument) (uniqueCommitment, error) {
	fromWallet, err := sentByWallet(supported, hc.Path)
	if err != nil {
		return uniqueCommitment{}, fmt.Errorf("scope %q: %w", scope, err)
	}
	texts, err := doc.keyTexts(hc.Unique.Key)
	if err != nil {
		return uniqueCommitment{}, fmt.Errorf("scope %q: %w", scope, err)
	}
	keyHash, err := uniqueKeyHash(hc.Unique.Key, texts)
	if err != nil {
		return uniqueCommitment{}, err
	}
	return uniqueCommitment{
		key:        db.UniqueCommitmentKey{Scope: scope, Path: hc.Path, KeyHash: keyHash},
		commitment: commitment,
		fromWallet: fromWallet,
	}, nil
}

// sentByWallet reports whether the entry at path is a to_issuer entry,
// whose commitment the wallet sends, or a to_wallet entry.
func sentByWallet(supported openid4vci.AuxiliaryDataSupported, path claimpath.Pointer) (bool, error) {
	like := openid4vci.AuxiliaryDataEntry{Type: openid4vci.AuxiliaryDataTypeHashCommitment, Path: path}
	switch {
	case entryLike(supported.ToIssuer, like) != nil:
		return true, nil
	case entryLike(supported.ToWallet, like) != nil:
		return false, nil
	}
	return false, fmt.Errorf("path %s is no auxiliary_data entry of the credential", path)
}

// reserveUniqueCommitments reserves each unique commitment for its key value
// (section 6.4, step 5), or none.
func (c *Client) reserveUniqueCommitments(ctx context.Context, unique []uniqueCommitment) (db.UniqueCommitmentReservation, error) {
	if len(unique) == 0 {
		return noReservation{}, nil
	}
	commitments := make([]db.UniqueCommitment, 0, len(unique))
	for _, u := range unique {
		commitments = append(commitments, db.UniqueCommitment{Key: u.key, Commitment: u.commitment})
	}
	reservation, err := c.uniqueCommitmentStore.Reserve(ctx, commitments, time.Now())
	if err != nil {
		return nil, uniqueCommitmentError(unique, err)
	}
	return reservation, nil
}

// uniqueCommitmentError is the answer to a store error of the unique
// commitments. Another commitment on record for a key value refuses the
// request. A to_issuer entry is the wallet's, so that is
// auxiliary_data_conflict (section 6.4, steps 1 and 5). A to_wallet entry is
// the issuer's own value, so the request is denied (OpenID4VCI 1.0 section
// 8.3.1.2).
func uniqueCommitmentError(unique []uniqueCommitment, err error) error {
	var conflict *db.UniqueCommitmentConflict
	switch {
	case err == nil:
		return nil
	case !errors.As(err, &conflict):
		return fmt.Errorf("scope %q: %w", unique[0].key.Scope, err)
	case conflict.Index < 0 || conflict.Index >= len(unique):
		return fmt.Errorf("scope %q: the store names commitment %d of %d", unique[0].key.Scope, conflict.Index, len(unique))
	}
	u := unique[conflict.Index]
	code := openid4vci.ErrCredentialRequestDenied
	if u.fromWallet {
		code = openid4vci.ErrAuxiliaryDataConflict
	}
	return &openid4vci.Error{
		Err:              code,
		ErrorDescription: fmt.Sprintf("auxiliary_data: another commitment for %s is on record; an operator-approved reset replaces it", u.key.Path),
	}
}

// keyTexts returns the text of each key part's value in d.
func (d *commitmentDocument) keyTexts(key []claimpath.Pointer) ([]string, error) {
	texts := make([]string, 0, len(key))
	for _, part := range key {
		value, present, err := d.shape.Get(d.claims, part)
		if err != nil {
			return nil, fmt.Errorf("unique key part %s: %w", part, err)
		}
		if !present || value == nil {
			return nil, fmt.Errorf("the credential carries no value at unique key part %s", part)
		}
		text, err := d.keyText(part, value)
		if err != nil {
			return nil, fmt.Errorf("unique key part %s: %w", part, err)
		}
		texts = append(texts, text)
	}
	return texts, nil
}

// keyText is the value at path as the credential carries it, which is how an
// operator enters it: text as it is, bytes in padded standard base64, any
// other value as JSON. The credential builders decode the document with
// encoding/json, which reads each number as a float64, so the text does too:
// 1.0 reads 1, and integers beyond 2^53 round as the signed claim does. An
// mso_mdoc element then converts as the builder converts it, so base64
// spellings of the same bytes read as one.
func (d *commitmentDocument) keyText(path claimpath.Pointer, value any) (string, error) {
	literal, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	var carried any
	if err := json.Unmarshal(literal, &carried); err != nil {
		return "", err
	}
	if d.mdoc {
		if d.schema == nil {
			return "", errors.New("the mso_mdoc credential has no MDDL schema loaded, so a key part cannot be read the way the builder writes it")
		}
		namespace, element, err := path.MDoc()
		if err != nil {
			return "", err
		}
		if declared, ok := d.schema.Claims[namespace][element]; ok {
			if carried, err = mdoc.ConvertElementValue(declared, carried); err != nil {
				return "", err
			}
		}
	}
	switch v := carried.(type) {
	case string:
		return v, nil
	case mdoc.FullDate:
		return string(v), nil
	case mdoc.TDate:
		return string(v), nil
	case []byte:
		return base64.StdEncoding.EncodeToString(v), nil
	}
	encoded, err := json.Marshal(carried)
	return string(encoded), err
}

// uniqueKeyHash is the record key of a key value: SHA-256 of the key's
// paths and the texts of their values, JSON-encoded. Each key of an entry
// has its own records.
func uniqueKeyHash(key []claimpath.Pointer, texts []string) ([]byte, error) {
	encoded, err := json.Marshal([]any{key, texts})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(encoded)
	return sum[:], nil
}

// clearUnsent removes the value doc holds at each to_issuer path the wallet
// sent no entry for.
//
// A path whose claim is not there to remove is not an error: the object
// above it may be absent, or present and null - `{"commitments":null}` is
// what a source that knows the credential has a commitments object but
// has no value for it produces - and an optional entry the wallet left out
// is exactly the case where nothing was ever written beneath it.
// setCommitment turns those nulls into objects on the way IN, which is
// where it matters; on the way out there is simply nothing to delete.
func clearUnsent(doc *commitmentDocument, toIssuer, fromWallet []openid4vci.AuxiliaryDataEntry) error {
	for _, entry := range toIssuer {
		if entryLike(fromWallet, entry) != nil {
			continue
		}
		if _, present, err := doc.shape.Get(doc.claims, entry.Path); err != nil || !present {
			// Nothing stored there, or nothing that can hold it.
			continue
		}
		if err := doc.shape.Delete(doc.claims, entry.Path); err != nil {
			return fmt.Errorf("path %s: %w", entry.Path, err)
		}
	}
	return nil
}

// writeCommitments writes each commitment the wallet sent at its path.
func writeCommitments(doc *commitmentDocument, commitments []walletCommitment) error {
	for _, commitment := range commitments {
		if err := doc.setCommitment(commitment.path, commitment.encoding, commitment.value, true); err != nil {
			return err
		}
	}
	return nil
}

// commitmentCarrier is how a credential format carries a commitment in
// its document data.
type commitmentCarrier struct {
	// mdoc carries bytes as the standard base64 the mso_mdoc signer
	// decodes into a bstr. The claims of a JSON-based credential hold
	// text.
	mdoc bool
}

// commitmentCarrierOf returns how a credential format carries a
// commitment.
func commitmentCarrierOf(format string) (commitmentCarrier, error) {
	switch {
	case format == openid4vp.FormatMsoMdoc:
		return commitmentCarrier{mdoc: true}, nil
	case openid4vp.IsSDJWTVCCredentialFormat(format):
		return commitmentCarrier{}, nil
	}
	return commitmentCarrier{}, fmt.Errorf("a %q credential carries no hash commitment", format)
}

// claimText is a commitment as the claim represents it: text in the
// entry's encoding, or the bytes.
func (c commitmentCarrier) claimText(encoding string, commitment []byte) (string, error) {
	switch {
	case encoding != "":
		return openid4vci.EncodeCommitment(encoding, commitment)
	case c.mdoc:
		return base64.StdEncoding.EncodeToString(commitment), nil
	}
	return "", errors.New("a claim of a JSON-based credential holds text, so the entry needs an encoding")
}

// commitmentDocument is a credential's document data, with the way its
// format carries a commitment and the shape that places its claims.
type commitmentDocument struct {
	commitmentCarrier
	shape  claimpath.Shape
	claims map[string]any
	// schema is the MDDL of an mso_mdoc credential, which a unique key
	// part is read through so its text is the one the builder writes.
	schema *mdoc.MDDLSchema
	// written holds the commitments set on the document.
	written []walletCommitment
}

func newCommitmentDocument(meta *model.CredentialMetadata, documentData []byte) (*commitmentDocument, error) {
	carrier, err := commitmentCarrierOf(meta.Format)
	if err != nil {
		return nil, err
	}
	shape, err := meta.DocumentShape()
	if err != nil {
		return nil, err
	}
	claims, err := decodeDocumentData(documentData)
	if err != nil {
		return nil, err
	}
	return &commitmentDocument{commitmentCarrier: carrier, shape: shape, claims: claims, schema: meta.GetMDDL()}, nil
}

// writtenAt returns the commitment set on the document at path.
func (d *commitmentDocument) writtenAt(path claimpath.Pointer) ([]byte, bool) {
	i := slices.IndexFunc(d.written, func(w walletCommitment) bool { return w.path.Equal(path) })
	if i < 0 {
		return nil, false
	}
	return d.written[i].value, true
}

// setCommitment writes a commitment at path, in the entry's encoding. A
// value already there is a server fault, unless the wallet sent the
// commitment: then an equal value stands, and a different one is a
// conflict the wallet can see.
func (d *commitmentDocument) setCommitment(path claimpath.Pointer, encoding string, commitment []byte, fromWallet bool) error {
	text, err := d.claimText(encoding, commitment)
	if err != nil {
		return fmt.Errorf("path %s: %w", path, err)
	}
	if err := d.objectsAbove(path); err != nil {
		return fmt.Errorf("path %s: %w", path, err)
	}
	existing, present, err := d.shape.Get(d.claims, path)
	if err != nil {
		return fmt.Errorf("path %s: %w", path, err)
	}
	if present && existing != nil {
		if !fromWallet {
			return fmt.Errorf("the document data already carries a value at %s", path)
		}
		if existing != text {
			return &openid4vci.Error{Err: openid4vci.ErrAuxiliaryDataConflict, ErrorDescription: fmt.Sprintf("auxiliary_data: the issuer holds a different commitment for %s", path)}
		}
	} else if err := d.shape.Set(d.claims, path, text); err != nil {
		return err
	}
	d.written = append(d.written, walletCommitment{path: path, encoding: encoding, value: commitment})
	return nil
}

// objectsAbove replaces each null that holds the claim at path with an
// object, which the commitment is then written into.
func (d *commitmentDocument) objectsAbove(path claimpath.Pointer) error {
	location, err := d.shape.LocateOne(path)
	if err != nil {
		return err
	}
	document := claimpath.Nested()
	for _, above := range location.Ancestors() {
		value, present, err := document.Get(d.claims, above)
		if err != nil {
			return err
		}
		if present && value == nil {
			if err := document.Set(d.claims, above, map[string]any{}); err != nil {
				return err
			}
		}
	}
	return nil
}

// decodeDocumentData reads the document, preserving numbers exactly.
func decodeDocumentData(documentData []byte) (map[string]any, error) {
	var doc map[string]any
	decoder := json.NewDecoder(bytes.NewReader(documentData))
	decoder.UseNumber()
	if err := decoder.Decode(&doc); err != nil {
		return nil, fmt.Errorf("document data: %w", err)
	}
	if doc == nil {
		doc = map[string]any{}
	}
	return doc, nil
}

// auxiliaryDataExtractor is a key proof that can carry auxiliary_data.
type auxiliaryDataExtractor interface {
	ExtractAuxiliaryData() ([]openid4vci.AuxiliaryDataEntry, error)
}

// keyProofs returns the request's jwt or attestation key proofs.
func keyProofs(req *openid4vci.CredentialRequest) []auxiliaryDataExtractor {
	switch {
	case req.Proof != nil && req.Proof.ProofType == "jwt":
		return []auxiliaryDataExtractor{openid4vci.ProofJWTToken(req.Proof.JWT)}
	case req.Proofs == nil:
		return nil
	case req.Proofs.ProofType() == "jwt":
		return asAuxiliaryDataExtractors(req.Proofs.JWT)
	case req.Proofs.ProofType() == "attestation":
		return asAuxiliaryDataExtractors(req.Proofs.Attestation)
	default:
		return nil
	}
}

func asAuxiliaryDataExtractors[P auxiliaryDataExtractor](proofs []P) []auxiliaryDataExtractor {
	out := make([]auxiliaryDataExtractor, 0, len(proofs))
	for _, proof := range proofs {
		out = append(out, proof)
	}
	return out
}

// walletAuxiliaryData returns the auxiliary_data of the request's key
// proofs, which VCICredential has verified. Every proof must carry the same
// entries.
func walletAuxiliaryData(req *openid4vci.CredentialRequest) ([]openid4vci.AuxiliaryDataEntry, error) {
	var agreed []openid4vci.AuxiliaryDataEntry
	for i, proof := range keyProofs(req) {
		entries, err := proof.ExtractAuxiliaryData()
		if err != nil {
			return nil, invalidAuxiliaryData(err.Error())
		}
		if i > 0 && !reflect.DeepEqual(entries, agreed) {
			return nil, invalidAuxiliaryData("the key proofs carry different auxiliary_data")
		}
		agreed = entries
	}
	return agreed, nil
}

// walletCommitment is the commitment the wallet sent for a to_issuer entry.
type walletCommitment struct {
	path claimpath.Pointer
	// encoding is how the to_issuer entry's claim represents it.
	encoding string
	value    []byte
}

// walletCommitments checks the wallet's entries against the to_issuer
// entries: each entry matches a to_issuer entry, and the wallet sends
// every required one.
func walletCommitments(toIssuer, fromWallet []openid4vci.AuxiliaryDataEntry) ([]walletCommitment, error) {
	commitments := make([]walletCommitment, 0, len(fromWallet))
	for _, entry := range fromWallet {
		commitment, err := acceptedCommitment(toIssuer, entry)
		if err != nil {
			return nil, err
		}
		commitments = append(commitments, commitment)
	}
	for _, want := range toIssuer {
		if want.Required && entryLike(fromWallet, want) == nil {
			return nil, invalidAuxiliaryData(fmt.Sprintf("the entry for %s is required", want.Path))
		}
	}
	return commitments, nil
}

// acceptedCommitment returns the commitment of a wallet entry that matches
// the to_issuer entry at its path in type and alg.
func acceptedCommitment(toIssuer []openid4vci.AuxiliaryDataEntry, entry openid4vci.AuxiliaryDataEntry) (walletCommitment, error) {
	want := entryLike(toIssuer, entry)
	switch {
	case want == nil:
		return walletCommitment{}, invalidAuxiliaryData(fmt.Sprintf("to_issuer of this credential lists no entry for %s", entry.Path))
	case entry.Alg != want.Alg:
		return walletCommitment{}, invalidAuxiliaryData(fmt.Sprintf("the entry for %s must use alg %s", entry.Path, want.Alg))
	}
	value, err := base64.RawURLEncoding.DecodeString(entry.Commitment)
	if err != nil || len(value) != sha256.Size {
		return walletCommitment{}, invalidAuxiliaryData(fmt.Sprintf("the commitment for %s must be a base64url sha-256 hash", entry.Path))
	}
	return walletCommitment{path: entry.Path, encoding: want.Encoding, value: value}, nil
}

// entryLike returns the entry of entries with the type and path of like.
func entryLike(entries []openid4vci.AuxiliaryDataEntry, like openid4vci.AuxiliaryDataEntry) *openid4vci.AuxiliaryDataEntry {
	for i := range entries {
		if entries[i].Type == like.Type && entries[i].Path.Equal(like.Path) {
			return &entries[i]
		}
	}
	return nil
}

func invalidAuxiliaryData(description string) error {
	return &openid4vci.Error{Err: openid4vci.ErrInvalidProof, ErrorDescription: "auxiliary_data: " + description}
}
