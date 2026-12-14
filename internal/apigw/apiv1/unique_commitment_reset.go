package apiv1

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/sirosfoundation/siros-vc/internal/apigw/db"
	"github.com/sirosfoundation/siros-vc/pkg/claimpath"
	"github.com/sirosfoundation/siros-vc/pkg/credential/primitives"
	"github.com/sirosfoundation/siros-vc/pkg/helpers"
	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vci"
)

// UniqueCommitmentQuery names a key value of a unique entry.
type UniqueCommitmentQuery struct {
	// Scope is the credential scope.
	Scope string `json:"scope" validate:"required"`
	// Path is the claims path pointer of the entry.
	Path claimpath.Pointer `json:"path" validate:"required,nonempty_keys"`
	// Key gives a value for each part of the entry's key, in its order.
	Key []KeyValue `json:"key" validate:"required,dive"`
}

// ResetUniqueCommitmentRequest names the key value whose commitment an
// operator resets.
type ResetUniqueCommitmentRequest struct {
	UniqueCommitmentQuery
	// EvidenceRef references the operator's case record of the reset.
	EvidenceRef string `json:"evidence_ref" validate:"required,max=256"`
	// RecordToken is the record_token the lookup returned for the record
	// being reset, sent back unchanged.
	//
	// Required, because the approval is for a RECORD and not for a key.
	// Between the lookup an operator reads and the reset they send,
	// another reset can remove that record and an issuance put a new one
	// in its place - and a reset naming only the key deleted the new
	// record, for a credential nobody approved removing, and reported
	// success.
	RecordToken string `json:"record_token" validate:"required,max=64"`
}

// KeyValue is the value of a key part: Value as the credential carries
// it, or the Inputs a to_wallet part with an hkdf or hmac opening derives
// from, each input claim with its value. Value is the exact text: a string as
// it is, bytes in padded standard base64, a number as the shortest JSON of the
// float64 the credential holds, an mdoc int or uint element as the decimal
// digits of the integer that float64 equals, any other value as JSON.
type KeyValue struct {
	Path   claimpath.Pointer `json:"path" validate:"required,nonempty_keys"`
	Value  *string           `json:"value,omitempty"`
	Inputs map[string]string `json:"inputs,omitempty"`
}

// UniqueCommitmentLookup tells when the commitment of a key value was
// recorded.
type UniqueCommitmentLookup struct {
	RecordedAt time.Time `json:"recorded_at"`
	// RecordToken names this record. It is opaque, and a reset sends it
	// back so the approval can only remove the record it was read from.
	RecordToken string `json:"record_token"`
}

// LookupUniqueCommitment finds the commitment on record for a key value.
func (c *Client) LookupUniqueCommitment(ctx context.Context, query *UniqueCommitmentQuery) (*UniqueCommitmentLookup, error) {
	keys, err := c.recordKeys(query)
	if err != nil {
		return nil, err
	}
	var found *UniqueCommitmentLookup
	for _, key := range keys {
		record, err := c.uniqueCommitmentStore.Find(ctx, key)
		switch {
		case errors.Is(err, db.ErrNoDocuments):
			continue
		case err != nil:
			return nil, err
		}
		if found == nil || record.AcceptedAt.Before(found.RecordedAt) {
			found = &UniqueCommitmentLookup{RecordedAt: record.AcceptedAt, RecordToken: record.Token}
		}
	}
	if found == nil {
		return nil, noCommitment()
	}
	return found, nil
}

// ResetUniqueCommitment removes the commitment on record for a key value,
// with the operator's approval on record, so the next issuance records a
// new one.
func (c *Client) ResetUniqueCommitment(ctx context.Context, req *ResetUniqueCommitmentRequest, approvedBy string) error {
	keys, err := c.recordKeys(&req.UniqueCommitmentQuery)
	if err != nil {
		return err
	}
	approval := db.UniqueCommitmentReset{ApprovedBy: approvedBy, EvidenceRef: req.EvidenceRef, At: time.Now(), RecordToken: req.RecordToken}
	// One record, and the token says which. A key part whose openings read
	// the same claims gives several candidate keys, and a lookup answers
	// from the first that holds a record - so the other candidates hold
	// records this approval was not read from, and a 409 from one of them
	// says nothing about the one that was. They are skipped, and
	// record_replaced is the answer only when no candidate holds the
	// record the approval names.
	var replaced error
	for _, key := range keys {
		err := c.uniqueCommitmentStore.Reset(ctx, key, approval)
		switch {
		case errors.Is(err, db.ErrNoDocuments):
			continue
		case errors.Is(err, db.ErrResetRecordReplaced):
			replaced = err
			continue
		case errors.Is(err, db.ErrResetEvidenceUsed):
			return helpers.NewErrorDetailsWithStatus("evidence_used", err.Error(), http.StatusConflict)
		case err != nil:
			return err
		}
		// The approval named one record and it has been reset. Nothing
		// else can hold that token.
		return nil
	}
	if replaced != nil {
		return helpers.NewErrorDetailsWithStatus("record_replaced", replaced.Error(), http.StatusConflict)
	}
	return noCommitment()
}

func noCommitment() error {
	return helpers.NewErrorDetailsWithStatus("no_commitment", "no commitment is on record for this key value", http.StatusNotFound)
}

// recordKeys returns the record keys the query can name.
func (c *Client) recordKeys(query *UniqueCommitmentQuery) ([]db.UniqueCommitmentKey, error) {
	entry, err := c.uniqueEntry(query)
	if err != nil {
		return nil, err
	}
	hashes, err := c.keyHashes(query.Scope, entry, query.Key)
	if err != nil {
		return nil, err
	}
	keys := make([]db.UniqueCommitmentKey, 0, len(hashes))
	for _, hash := range hashes {
		keys = append(keys, db.UniqueCommitmentKey{Scope: query.Scope, Path: query.Path, KeyHash: hash})
	}
	return keys, nil
}

// uniqueEntry returns the unique entry with the query's path and key.
func (c *Client) uniqueEntry(query *UniqueCommitmentQuery) (model.UniqueEntry, error) {
	key := make([]claimpath.Pointer, 0, len(query.Key))
	for _, value := range query.Key {
		key = append(key, value.Path)
	}
	for _, entry := range c.cfg.APIGW.DataSources.UniqueEntries(query.Scope) {
		if entry.Path.Equal(query.Path) && slices.EqualFunc(entry.KeyPaths(), key, claimpath.Pointer.Equal) {
			return entry, nil
		}
	}
	return model.UniqueEntry{}, helpers.NewErrorDetailsWithStatus("unknown_entry",
		fmt.Sprintf("scope %q has no unique entry %s with key %v", query.Scope, query.Path, key), http.StatusBadRequest)
}

// maxKeyCandidates bounds the keys one lookup or reset derives.
//
// A key part answered with inputs rather than a value has one candidate
// text per opening that reads exactly those claims, and the key is the
// PRODUCT of its parts - so the count is a product of two numbers the
// configuration sets, and the request chooses which parts contribute to
// it. Sixteen parts with four openings each is 4^16 keys built before any
// store call, which is an allocation no request should be able to ask
// for. The product is counted as the parts are read, so nothing is built
// before it is refused.
//
// 256 is far past any real configuration: a key is a handful of parts and
// a part has one opening per key still in rotation.
const maxKeyCandidates = 256

// keyHashes returns the record keys the values can name. A part derived
// with hkdf or hmac gives one value per distinct opening of the source
// scopes.
func (c *Client) keyHashes(scope string, entry model.UniqueEntry, values []KeyValue) ([][]byte, error) {
	candidates := make([][]string, 0, len(entry.Key))
	for i, part := range entry.Key {
		texts, err := c.partTexts(scope, part, values[i])
		if err != nil {
			return nil, err
		}
		candidates = append(candidates, texts)
	}
	if !withinKeyCandidates(candidates) {
		return nil, helpers.NewErrorDetailsWithStatus("too_many_keys",
			fmt.Sprintf("these key parts name more than %d keys between them, because each part given inputs is tried with every opening that reads them; give a value for the parts that have one",
				maxKeyCandidates), http.StatusBadRequest)
	}
	key := entry.KeyPaths()
	var hashes [][]byte
	for _, texts := range combinations(candidates) {
		hash, err := uniqueKeyHash(key, texts)
		if err != nil {
			return nil, err
		}
		hashes = append(hashes, hash)
	}
	return hashes, nil
}

// partTexts returns the texts a key part's value can have.
func (c *Client) partTexts(scope string, part model.KeyPart, value KeyValue) ([]string, error) {
	switch {
	case value.Value != nil && value.Inputs == nil:
		return []string{*value.Value}, nil
	case value.Inputs != nil && value.Value == nil && len(part.Openings) > 0:
		return c.derivedTexts(scope, part, value.Inputs)
	}
	return nil, helpers.NewErrorDetailsWithStatus("invalid_key",
		fmt.Sprintf("key part %s takes a value, or inputs where it is a to_wallet entry with an hkdf or hmac opening", part.Path), http.StatusBadRequest)
}

// derivedTexts derives a part's commitment from the identifiers with each
// hkdf or hmac opening that reads exactly their claims.
func (c *Client) derivedTexts(scope string, part model.KeyPart, inputs map[string]string) ([]string, error) {
	meta := c.cfg.GetCredentialMetadata(scope)
	toWallet := entryLike(meta.AuxiliaryDataSupported().ToWallet,
		openid4vci.AuxiliaryDataEntry{Type: openid4vci.AuxiliaryDataTypeHashCommitment, Path: part.Path})
	if toWallet == nil {
		return nil, fmt.Errorf("scope %q: key part %s is no to_wallet entry", scope, part.Path)
	}
	carrier, err := commitmentCarrierOf(meta.Format)
	if err != nil {
		return nil, err
	}
	var texts []string
	for _, opening := range part.Openings {
		values, read := openingValues(opening.InputClaims(), inputs)
		if !read {
			continue
		}
		text, err := derivedText(opening, *toWallet, carrier, values)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(texts, text) {
			texts = append(texts, text)
		}
	}
	if len(texts) == 0 {
		return nil, helpers.NewErrorDetailsWithStatus("invalid_key",
			fmt.Sprintf("no hkdf or hmac opening of key part %s reads exactly the claims %q", part.Path, slices.Sorted(maps.Keys(inputs))), http.StatusBadRequest)
	}
	return texts, nil
}

// openingValues returns the values of an opening's input claims, in their
// order, and whether inputs names exactly those claims.
func openingValues(claims []claimpath.Ref, inputs map[string]string) ([]string, bool) {
	names := make([]string, 0, len(claims))
	for _, claim := range claims {
		names = append(names, inputName(claim))
	}
	for claim := range inputs {
		if !slices.Contains(names, claim) {
			return nil, false
		}
	}
	values := make([]string, 0, len(names))
	for _, name := range names {
		value, named := inputs[name]
		if !named {
			return nil, false
		}
		values = append(values, value)
	}
	return values, true
}

// inputName is how an opening input is named in a reset request: the dotted
// name it was configured with, a single key as that key, and anything else
// as the rendering of its claims path pointer. The operator reads the name
// off the form and sends it back, so the two have to agree, and a plain
// claim has to stay the plain name it was before claims path pointers.
func inputName(claim claimpath.Ref) string {
	if dotted, ok := claim.Dotted(); ok {
		return dotted
	}
	if key, ok := claim.Path.Name(); ok && claim.Path.Len() == 1 {
		return key
	}
	return claim.String()
}

// derivedText is the commitment text an hkdf or hmac opening derives from
// inputs, as the entry's claim carries it.
func derivedText(opening primitives.ValueOpener, entry openid4vci.AuxiliaryDataEntry, carrier commitmentCarrier, inputs []string) (string, error) {
	raw, err := opening.OpenValues(inputs)
	if errors.Is(err, primitives.ErrInvalidClaimInput) {
		return "", helpers.NewErrorDetailsWithStatus("invalid_key", err.Error(), http.StatusBadRequest)
	}
	if err != nil {
		return "", err
	}
	commitment, err := openid4vci.HashCommitment(entry.Alg, raw)
	if err != nil {
		return "", err
	}
	return carrier.claimText(entry.Encoding, commitment)
}

// withinKeyCandidates reports whether the choices make at most
// maxKeyCandidates keys between them.
//
// Multiplied step by step and stopped at the limit, so the count itself
// cannot overflow on the configuration it exists to refuse: 16 parts of 4
// is 4^16, and a few more parts than that passes what an int holds and
// comes back a small number.
func withinKeyCandidates(candidates [][]string) bool {
	product := 1
	for _, texts := range candidates {
		product *= len(texts)
		if product > maxKeyCandidates {
			return false
		}
	}
	return true
}

// combinations returns every choice of one text per part.
func combinations(candidates [][]string) [][]string {
	combos := [][]string{{}}
	for _, texts := range candidates {
		next := make([][]string, 0, len(combos)*len(texts))
		for _, combo := range combos {
			for _, text := range texts {
				next = append(next, append(slices.Clone(combo), text))
			}
		}
		combos = next
	}
	return combos
}

// ResettableEntry is a unique entry whose commitments an operator can
// reset.
type ResettableEntry struct {
	Scope string            `json:"scope"`
	Path  claimpath.Pointer `json:"path"`
	// Label names the credential and the entry.
	Label string              `json:"label"`
	Key   []ResettableKeyPart `json:"key"`
}

// ResettableKeyPart is a key part as the reset form asks for it.
type ResettableKeyPart struct {
	Path claimpath.Pointer `json:"path"`
	// Label names a part the operator enters as the credential carries it.
	Label string `json:"label,omitempty"`
	// Inputs lists the identifiers a part derived with hkdf or hmac takes
	// instead: one list for each set of claims its openings read, which is
	// what derivedTexts tells them apart by.
	Inputs [][]ResettableInput `json:"inputs,omitempty"`
}

// ResettableInput is an identifier the reset form asks for.
type ResettableInput struct {
	// Claim is the input claim the identifier's value is sent under.
	Claim string `json:"claim"`
	Label string `json:"label"`
}

// ResettableEntries lists the unique entries of scopes.
func ResettableEntries(cfg *model.Cfg, scopes []string) []ResettableEntry {
	entries := []ResettableEntry{}
	if cfg.APIGW == nil {
		return entries
	}
	for _, scope := range scopes {
		meta := cfg.GetCredentialMetadata(scope)
		for _, unique := range cfg.APIGW.DataSources.UniqueEntries(scope) {
			entry := ResettableEntry{Scope: scope, Path: unique.Path, Label: credentialName(meta, scope) + " · " + claimName(meta, unique.Path), Key: []ResettableKeyPart{}}
			for _, part := range unique.Key {
				entry.Key = append(entry.Key, resettableKeyPart(meta, part))
			}
			entries = append(entries, entry)
		}
	}
	return entries
}

// resettableKeyPart labels a key part: by the inputs of its hkdf or hmac
// openings, or by its claim.
func resettableKeyPart(meta *model.CredentialMetadata, part model.KeyPart) ResettableKeyPart {
	if len(part.Openings) == 0 {
		return ResettableKeyPart{Path: part.Path, Label: claimName(meta, part.Path)}
	}
	labelled := ResettableKeyPart{Path: part.Path}
	for _, opening := range part.Openings {
		inputs := resettableInputs(opening.InputClaims())
		if !slices.ContainsFunc(labelled.Inputs, func(offered []ResettableInput) bool { return sameInputs(offered, inputs) }) {
			labelled.Inputs = append(labelled.Inputs, inputs)
		}
	}
	return labelled
}

// resettableInputs lists each claim once, in the order of claims.
func resettableInputs(claims []claimpath.Ref) []ResettableInput {
	inputs := make([]ResettableInput, 0, len(claims))
	for _, claim := range claims {
		name := inputName(claim)
		input := ResettableInput{Claim: name, Label: humanize(name)}
		if !slices.Contains(inputs, input) {
			inputs = append(inputs, input)
		}
	}
	return inputs
}

// sameInputs reports whether two lists, each of distinct inputs, hold the
// same inputs in any order.
func sameInputs(a, b []ResettableInput) bool {
	return len(a) == len(b) && !slices.ContainsFunc(a, func(input ResettableInput) bool { return !slices.Contains(b, input) })
}

// credentialName is the credential's name as the consent page shows it to a
// holder who names no language, or its scope.
func credentialName(meta *model.CredentialMetadata, scope string) string {
	if meta == nil {
		return scope
	}
	display := mddlCredentialDisplay(meta.MDDL, "", nil, nil)
	if display == nil {
		display = vctmCredentialDisplay(meta.GetVCTM(), "", nil, nil)
	}
	if display == nil || display.Name == "" {
		return scope
	}
	return display.Name
}

// claimName is the display label the type metadata gives the claim at
// path, or its last segment as words.
func claimName(meta *model.CredentialMetadata, path claimpath.Pointer) string {
	if meta != nil && meta.MDDL != nil {
		if namespace, element, err := path.MDoc(); err == nil {
			if label := meta.MDDL.Claims[namespace][element].Label(); label != "" {
				return label
			}
		}
	}
	if meta != nil {
		if claim, ok := meta.GetVCTM().ClaimAt(path); ok && len(claim.Display) > 0 && claim.Display[0].Label != "" {
			return claim.Display[0].Label
		}
	}
	if name, ok := path.Name(); ok {
		return humanize(name)
	}
	return path.String()
}

// humanize writes a claim name as words: issuing_country reads "Issuing
// country", and a dotted name reads its last segment.
func humanize(name string) string {
	words := strings.ReplaceAll(name[strings.LastIndex(name, ".")+1:], "_", " ")
	if words == "" {
		return name
	}
	return strings.ToUpper(words[:1]) + words[1:]
}

// warnUnresettableCommitments warns at startup for each unique entry when
// no operator can reset its commitments: a reset is approved by an
// authenticated operator, and the admin API authenticates nobody.
func (c *Client) warnUnresettableCommitments() {
	if c.cfg.APIGW.APIServer.APIAuth.Enabled() {
		return
	}
	for _, entry := range ResettableEntries(c.cfg, slices.Sorted(maps.Keys(c.cfg.Common.CredentialMetadata))) {
		c.log.Warn("a commitment that conflicts with the one on record is refused until an operator resets it, "+
			"and a reset needs apigw.api_server.api_auth", "scope", entry.Scope, "path", entry.Path)
	}
}
