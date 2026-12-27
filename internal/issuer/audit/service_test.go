package audit

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sirosfoundation/go-siros-set/emit"
	"github.com/sirosfoundation/go-siros-set/set"

	"github.com/sirosfoundation/siros-vc/pkg/logger"
	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/pki"
)

func testLog(t *testing.T) *logger.Log {
	t.Helper()
	l, err := logger.New("audit-test", t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func testSigner(t *testing.T) (pki.Signer, *ecdsa.PublicKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := pki.NewSoftwareSigner(k, "audit-key")
	if err != nil {
		t.Fatal(err)
	}
	return s, &k.PublicKey
}

func cfgWith(dest string, claims *model.AuditClaims, failClosed bool) *model.Cfg {
	return &model.Cfg{Issuer: &model.Issuer{AuditLog: &model.AuditLog{
		Enable:      true,
		Destination: dest,
		FailClosed:  failClosed,
		Claims:      claims,
	}}}
}

// TestADisabledServiceIsStillSafeToCall. Audit calls sit in request
// paths; if a disabled service were nil, or needed a guard at each call
// site, the one guard someone forgets panics in the middle of issuing a
// credential.
func TestADisabledServiceIsStillSafeToCall(t *testing.T) {
	for name, cfg := range map[string]*model.Cfg{
		"audit_log absent": {Issuer: &model.Issuer{}},
		"issuer absent":    {},
		"explicitly off":   {Issuer: &model.Issuer{AuditLog: &model.AuditLog{Enable: false}}},
	} {
		t.Run(name, func(t *testing.T) {
			s, err := New(cfg, nil, "", testLog(t))
			if err != nil {
				t.Fatalf("a disabled audit log must not fail to build: %v", err)
			}
			if s == nil {
				t.Fatal("a disabled audit log must still be a usable service")
			}
			if s.Enabled() {
				t.Error("Enabled() is true for a disabled service")
			}
			if err := s.CredentialIssued("sub", set.CredentialIssued{}, nil); err != nil {
				t.Errorf("CredentialIssued on a disabled service: %v", err)
			}
			if err := s.CredentialFailed("sub", nil); err != nil {
				t.Errorf("CredentialFailed on a disabled service: %v", err)
			}
			if err := s.AdminAccess("", nil); err != nil {
				t.Errorf("AdminAccess on a disabled service: %v", err)
			}
			if err := s.Close(t.Context()); err != nil {
				t.Errorf("Close on a disabled service: %v", err)
			}
		})
	}
}

// TestHashingWithoutASaltIsRefused. An identity claim is a small search
// space - a personal number has maybe ten million plausible values - so
// an unsalted digest of one is reversible by anyone holding the log. And
// because the records are signed and chained, a digest written today
// cannot be taken back out.
func TestHashingWithoutASaltIsRefused(t *testing.T) {
	signer, _ := testSigner(t)
	cfg := cfgWith("stderr", &model.AuditClaims{Hash: ptrTo(true), Salt: ""}, false)

	_, err := New(cfg, signer, "https://issuer.example", testLog(t))
	if err == nil {
		t.Fatal("hashing with no salt must be refused at startup")
	}
	if !strings.Contains(err.Error(), "salt") {
		t.Errorf("the error must name the missing salt, got: %v", err)
	}
}

// TestAnEnabledLogWithNoClaimPolicyIsRefused rather than silently
// defaulting. Writing matched identity claims in the clear, or not
// writing them at all, are both defensible - but they are the
// deployment's call, and guessing either would be made permanent by the
// first signed record.
func TestAnEnabledLogWithNoClaimPolicyIsRefused(t *testing.T) {
	signer, _ := testSigner(t)
	_, err := New(cfgWith("stderr", nil, false), signer, "https://issuer.example", testLog(t))
	if err == nil {
		t.Fatal("an enabled audit log with no claims policy must be refused")
	}
	if !strings.Contains(err.Error(), "claims") {
		t.Errorf("the error must name the claims policy, got: %v", err)
	}
}

// TestAnEnabledLogWithNoSignerIsRefused: an unsigned audit record is a
// line of text, and the point of these is that they cannot be forged.
func TestAnEnabledLogWithNoSignerIsRefused(t *testing.T) {
	cfg := cfgWith("stderr", &model.AuditClaims{}, false)
	if _, err := New(cfg, nil, "https://issuer.example", testLog(t)); err == nil {
		t.Fatal("an enabled audit log with no signer must be refused")
	}
}

// TestAnEnabledLogWithNoIssuerIsRefused: a record that does not say who
// made it cannot be attributed later.
func TestAnEnabledLogWithNoIssuerIsRefused(t *testing.T) {
	signer, _ := testSigner(t)
	cfg := cfgWith("stderr", &model.AuditClaims{}, false)
	if _, err := New(cfg, signer, "", testLog(t)); err == nil {
		t.Fatal("an enabled audit log with no issuer identifier must be refused")
	}
}

// TestAnUnusableDestinationStopsStartup rather than the first issuance.
//
// The claims policy has to be one New accepts. An empty AuditClaims
// means hashing with no salt, which New refuses before it opens
// anything - so with one of those this test passed whether the
// destination was checked or not.
func TestAnUnusableDestinationStopsStartup(t *testing.T) {
	signer, _ := testSigner(t)
	cfg := cfgWith("file:///this/path/does/not/exist/audit.log",
		&model.AuditClaims{Hash: ptrTo(true), Salt: "a-real-salt"}, false)
	_, err := New(cfg, signer, "https://issuer.example", testLog(t))
	if err == nil {
		t.Fatal("a destination that cannot be opened must stop startup")
	}
	if !strings.Contains(err.Error(), "/this/path/does/not/exist/audit.log") {
		t.Errorf("the error must name the destination it could not open, got: %v", err)
	}
}

// TestAnIssuedCredentialIsRecordedAndVerifies is the whole point: the
// record reaches the destination, verifies against the issuer's public
// key, and carries the status entry a revocation backend needs.
func TestAnIssuedCredentialIsRecordedAndVerifies(t *testing.T) {
	signer, pub := testSigner(t)
	path := filepath.Join(t.TempDir(), "audit.log")
	cfg := cfgWith("file://"+path+"?fsync=always",
		&model.AuditClaims{Hash: ptrTo(true), Salt: "a-real-salt"}, false)

	s, err := New(cfg, signer, "https://issuer.example", testLog(t))
	if err != nil {
		t.Fatal(err)
	}
	err = s.CredentialIssued("", set.CredentialIssued{
		Type:   "urn:eudi:pid:1",
		Format: "dc+sd-jwt",
		Status: &set.CredentialStatus{StatusList: set.StatusListEntry{
			URI:   "https://status.example/lists/7",
			Index: 42,
		}},
		Identity: &set.MatchedIdentity{Source: "pid"},
	}, map[string]any{"personal_number": "190001011234", "given_name": "Ada"})
	if err != nil {
		t.Fatalf("CredentialIssued: %v", err)
	}
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(path) //nolint:gosec // test-controlled path
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(raw))
	if line == "" {
		t.Fatal("nothing reached the audit destination")
	}
	jws, ok := emit.ExtractJWS([]byte(line))
	if !ok {
		t.Fatalf("the line is not a secevent record: %s", line)
	}
	rec, err := set.Parse(jws, pub)
	if err != nil {
		t.Fatalf("the emitted record does not verify against the issuer key: %v", err)
	}
	if rec.Issuer != "https://issuer.example" {
		t.Errorf("issuer = %q", rec.Issuer)
	}

	data, _ := json.Marshal(rec.Events)
	body := string(data)
	if !strings.Contains(body, "https://status.example/lists/7") {
		t.Errorf("the status list uri is missing from the record: %s", body)
	}
	// The salted digest must be there and the value must not.
	if strings.Contains(body, "190001011234") {
		t.Errorf("a personal number was written in the clear into a signed, permanent record: %s", body)
	}
	if !strings.Contains(body, "claims_hashed") {
		t.Errorf("the record does not say its claims are digests: %s", body)
	}
}

// TestClaimsAreWrittenInTheClearOnlyWhenAsked. The inverse of the test
// above: a deployment that turns hashing off gets values, and nothing
// quietly hashes them anyway.
func TestClaimsAreWrittenInTheClearOnlyWhenAsked(t *testing.T) {
	signer, pub := testSigner(t)
	path := filepath.Join(t.TempDir(), "audit.log")
	cfg := cfgWith("file://"+path+"?fsync=always",
		&model.AuditClaims{Hash: ptrTo(false)}, false)

	s, err := New(cfg, signer, "https://issuer.example", testLog(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CredentialIssued("", set.CredentialIssued{
		Type: "t", Format: "dc+sd-jwt",
		Status: &set.CredentialStatus{StatusList: set.StatusListEntry{
			URI: "https://status.example/l/1", Index: 1,
		}},
	}, map[string]any{"given_name": "Ada"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}

	raw, _ := os.ReadFile(path) //nolint:gosec // test-controlled path
	jws, ok := emit.ExtractJWS([]byte(strings.TrimSpace(string(raw))))
	if !ok {
		t.Fatal("no record")
	}
	rec, err := set.Parse(jws, pub)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(rec.Events)
	if !strings.Contains(string(data), "Ada") {
		t.Errorf("hash is off, so the value should be present: %s", data)
	}
}

// TestRecordsAreChained: each record carries the hash of the one before
// it, which is what makes a removed record detectable.
func TestRecordsAreChained(t *testing.T) {
	signer, pub := testSigner(t)
	path := filepath.Join(t.TempDir(), "audit.log")
	cfg := cfgWith("file://"+path+"?fsync=always", &model.AuditClaims{Hash: ptrTo(false)}, false)

	s, err := New(cfg, signer, "https://issuer.example", testLog(t))
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := s.AdminAccess("admin-1", map[string]any{"action": "list"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}

	raw, _ := os.ReadFile(path) //nolint:gosec // test-controlled path
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d records, want 3", len(lines))
	}
	// The link is the hash of the record before it. Checked by
	// computing that hash, not by seeing that the field is non-empty
	// and keeps changing - a counter, a timestamp or a random nonce
	// would satisfy that, and under none of them would removing a
	// record be detectable, which is the only reason the field exists.
	jwsOf := make([]string, len(lines))
	for i, l := range lines {
		jws, ok := emit.ExtractJWS([]byte(l))
		if !ok {
			t.Fatalf("record %d is not a secevent", i)
		}
		jwsOf[i] = jws

		rec, err := set.Parse(jws, pub)
		if err != nil {
			t.Fatalf("record %d does not verify: %v", i, err)
		}
		if i == 0 {
			if rec.Prev != "" {
				t.Errorf("the first record claims a predecessor: %q", rec.Prev)
			}
			continue
		}
		if want := linkTo(jwsOf[i-1]); rec.Prev != want {
			t.Errorf("record %d links to %q, want %q - the hash of record %d",
				i, rec.Prev, want, i-1)
		}
	}

	// What the links are for: with the middle record gone, the pair
	// that survives does not join up.
	third, err := set.Parse(jwsOf[2], pub)
	if err != nil {
		t.Fatal(err)
	}
	if third.Prev == linkTo(jwsOf[0]) {
		t.Error("the third record links to the first, so deleting the second would leave an intact chain")
	}
}

// linkTo is the link a record following this one must carry: the
// SHA-256 of its compact JWS, hex encoded, as go-siros-set computes it.
func linkTo(jws string) string {
	sum := sha256.Sum256([]byte(jws))
	return hex.EncodeToString(sum[:])
}

func ptrTo[T any](v T) *T { return &v }

// TestHashingIsOnWhenUnset. The safe reading of an absent setting: a
// deployment that says nothing about identity claims gets digests, not
// values written permanently into a signed chain. And because unset
// means on, it is also refused without a salt - which is why Hash is a
// *bool and not a plain one.
func TestHashingIsOnWhenUnset(t *testing.T) {
	signer, _ := testSigner(t)

	_, err := New(cfgWith("stderr", &model.AuditClaims{}, false), signer, "https://i.example", testLog(t))
	if err == nil {
		t.Fatal("claims with no hash setting and no salt must be refused: unset means hashing is on")
	}
	if !strings.Contains(err.Error(), "salt") {
		t.Errorf("the error must name the salt, got: %v", err)
	}

	// Saying so explicitly is what lets a deployment opt out.
	if _, err := New(cfgWith("stderr", &model.AuditClaims{Hash: ptrTo(false)}, false),
		signer, "https://i.example", testLog(t)); err != nil {
		t.Errorf("hash explicitly off needs no salt: %v", err)
	}
}

// TestAnEmptyIncludeRecordsEveryClaim pins the semantics the startup
// error used to get backwards.
//
// set.ClaimPolicy treats an empty Include as "every claim the caller
// supplied", not "none" - so claims.include: [] together with hash:
// false writes every matched claim into the record in the clear. The
// message an operator sees when they configure nothing at all once
// offered exactly that as the way to record none, which would have
// published the values it was meant to withhold, permanently, in records
// that cannot be rewritten.
//
// There is no setting that records no claims: the privacy answer is
// hashing with a salt, which is the default. This test fails if the
// library's meaning of an empty allowlist ever changes, which is the
// event that would make the advice safe - or make some other advice
// wrong.
func TestAnEmptyIncludeRecordsEveryClaim(t *testing.T) {
	policy, err := claimPolicy(&model.AuditClaims{
		Include: []string{},
		Hash:    ptrTo(false),
	})
	if err != nil {
		t.Fatalf("claimPolicy: %v", err)
	}

	got, err := policy.Apply(map[string]any{
		"personal_number": "199001011234",
		"given_name":      "Ada",
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}

	if len(got) != 2 {
		t.Fatalf("an empty allowlist kept %d claims, want 2 - the meaning of include: [] has changed", len(got))
	}
	if got["personal_number"] != "199001011234" {
		t.Errorf("personal_number = %v, want the value in the clear", got["personal_number"])
	}
}

// TestTheMissingPolicyErrorDoesNotAdviseAnEmptyAllowlist, because
// following that advice is what records everything.
func TestTheMissingPolicyErrorDoesNotAdviseAnEmptyAllowlist(t *testing.T) {
	_, err := claimPolicy(nil)
	if err == nil {
		t.Fatal("a missing claim policy was accepted")
	}
	msg := err.Error()
	if strings.Contains(msg, "include: []") {
		t.Errorf("the error still offers an empty allowlist as a way to record nothing: %s", msg)
	}
	for _, want := range []string{"hash", "salt"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the error does not mention %q: %s", want, msg)
		}
	}
}

// TestAKeyNoReaderCanVerifyStopsStartup.
//
// The adapter in pkg/jose signs with any algorithm a pki.Signer reports,
// including RS256 and ES512. go-siros-set's reader accepts neither. An
// issuer configured with such a key would start, sign, and fill a chain
// with records that the library written to read them refuses before it
// even looks at the signature - evidence that is permanent, tamper
// evident, and unreadable. Startup is the last point where an operator
// can still choose a different key.
func TestAKeyNoReaderCanVerifyStopsStartup(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  func(*testing.T) crypto.Signer
		alg  string
	}{
		{"RSA", func(t *testing.T) crypto.Signer {
			k, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			return k
		}, "RS256"},
		{"P-521", func(t *testing.T) crypto.Signer {
			k, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			return k
		}, "ES512"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer, err := pki.NewSoftwareSigner(tc.key(t), "audit-key")
			if err != nil {
				t.Fatal(err)
			}
			if signer.Algorithm() != tc.alg {
				t.Skipf("this key reports %s, not %s", signer.Algorithm(), tc.alg)
			}

			cfg := &model.Cfg{Issuer: &model.Issuer{AuditLog: &model.AuditLog{
				Enable:      true,
				Destination: "stderr",
				Claims:      &model.AuditClaims{Hash: ptrTo(false)},
			}}}
			_, err = New(cfg, signer, "https://issuer.example", testLog(t))
			if err == nil {
				t.Fatalf("an issuer signing with %s started; its audit chain would be unverifiable", tc.alg)
			}
			if !strings.Contains(err.Error(), tc.alg) {
				t.Errorf("the refusal does not name the algorithm: %v", err)
			}
		})
	}
}

// TestARejectedClaimPolicyOpensNothing.
//
// New used to open the destination first and check the claim policy
// after, so a configuration it was going to refuse had already created a
// file - and, with fsync=interval, started a goroutine syncing it - that
// nothing then closed, because the error path has no sink to close.
func TestARejectedClaimPolicyOpensNothing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")

	cfg := &model.Cfg{Issuer: &model.Issuer{AuditLog: &model.AuditLog{
		Enable:      true,
		Destination: "file://" + path + "?fsync=interval:30s",
		// Hashing on with no salt: refused by claimPolicy.
		Claims: &model.AuditClaims{Hash: ptrTo(true)},
	}}}

	signer, _ := testSigner(t)
	if _, err := New(cfg, signer, "https://issuer.example", testLog(t)); err == nil {
		t.Fatal("an unsalted hashing policy was accepted")
	}

	if _, err := os.Stat(path); err == nil {
		t.Errorf("the destination %s was created for a configuration that was refused", path)
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

// recordedClaim issues one credential whose document data is the given
// JSON object and returns what the signed record holds for claim n.
func recordedClaim(t *testing.T, documentData string) any {
	t.Helper()
	return recordedClaimSalted(t, documentData, "a-real-salt")
}

// recordedClaimSalted is recordedClaim with the deployment's salt named,
// for the tests that are about the salt rather than the number.
func recordedClaimSalted(t *testing.T, documentData, salt string) any {
	t.Helper()
	return recordedClaimsSalted(t, documentData, salt)["n"]
}

// recordedClaimsSalted returns everything the signed record holds for
// the claims it was given.
func recordedClaimsSalted(t *testing.T, documentData, salt string) map[string]any {
	t.Helper()
	signer, pub := testSigner(t)
	path := filepath.Join(t.TempDir(), "audit.log")
	cfg := cfgWith("file://"+path+"?fsync=always",
		&model.AuditClaims{Hash: ptrTo(true), Salt: salt}, false)

	s, err := New(cfg, signer, "https://issuer.example", testLog(t))
	if err != nil {
		t.Fatal(err)
	}
	// Decoded the way the issuer decodes document data: UseNumber, so
	// the literal text reaches the policy exactly as it was written.
	var claims map[string]any
	dec := json.NewDecoder(strings.NewReader(documentData))
	dec.UseNumber()
	if err := dec.Decode(&claims); err != nil {
		t.Fatal(err)
	}
	if err := s.CredentialIssued("", set.CredentialIssued{
		Type:   "urn:eudi:pid:1",
		Format: "dc+sd-jwt",
		Status: &set.CredentialStatus{StatusList: set.StatusListEntry{
			URI: "https://status.example/lists/7", Index: 42,
		}},
	}, claims); err != nil {
		t.Fatalf("CredentialIssued(%s): %v", documentData, err)
	}
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(path) //nolint:gosec // test-controlled path
	if err != nil {
		t.Fatal(err)
	}
	jws, ok := emit.ExtractJWS([]byte(strings.TrimSpace(string(raw))))
	if !ok {
		t.Fatalf("the line is not a secevent record: %s", raw)
	}
	rec, err := set.Parse(jws, pub)
	if err != nil {
		t.Fatal(err)
	}
	identity, ok := rec.Events[set.EventCredentialIssued]["identity"].(map[string]any)
	if !ok {
		t.Fatalf("the record carries no matched identity")
	}
	recorded, ok := identity["claims"].(map[string]any)
	if !ok {
		t.Fatalf("the matched identity carries no claims: %v", identity)
	}
	return recorded
}

// TestAnIntegerSpelledAsADecimalHashesLikeTheInteger.
//
// 18, 18.0 and 1.8e1 are one number written three ways, and a credential
// request may carry any of them. go-siros-set hashes a number by its
// integer value and refuses text it cannot read as one, so without
// normalisation the last two refuse the issuance outright under
// fail_closed - over the spelling of a number, not its value.
//
// The digests must also agree, because a consumer recomputing one from
// the integer it holds is the whole use for them.
func TestAnIntegerSpelledAsADecimalHashesLikeTheInteger(t *testing.T) {
	want := recordedClaim(t, `{"n":18}`)
	if want == nil || want == "" {
		t.Fatal("the plain integer was not recorded at all")
	}
	for _, spelling := range []string{`{"n":18.0}`, `{"n":1.8e1}`, `{"n":1.80E+1}`} {
		if got := recordedClaim(t, spelling); got != want {
			t.Errorf("%s hashed to %v, want %v (the same number must hash alike however it is spelled)",
				spelling, got, want)
		}
	}
}

// TestALargeIntegerSpelledAsADecimalIsNotRounded.
//
// Normalising "18.0" to 18 is only safe if it does not go through
// float64 to get there. 2^53+1 has no float64 of its own, so a
// normalisation that parsed the text as one would turn
// 9007199254740993.0 into ...992 and hash a number nobody supplied -
// permanently, since the record is signed and chained.
//
// Written as a decimal on purpose: the plain integer form never reaches
// the normalisation at all, so it cannot test it.
func TestALargeIntegerSpelledAsADecimalIsNotRounded(t *testing.T) {
	exact := recordedClaim(t, `{"n":9007199254740993}`)
	if got := recordedClaim(t, `{"n":9007199254740993.0}`); got != exact {
		t.Errorf("9007199254740993.0 hashed to %v, want %v (the digest of the integer it is)", got, exact)
	}
	if got := recordedClaim(t, `{"n":9007199254740992}`); got == exact {
		t.Error("...993 and ...992 hashed alike: the test cannot tell a rounded value from an exact one")
	}
}

// TestARefusedClaimKeepsItsValueOutOfTheError.
//
// A fractional claim is one go-siros-set will not hash, because no
// canonical text for it reproduces across runtimes. Its refusal names
// the value - and the caller logs this error. A deployment that turned
// hashing on to keep claim values out of durable storage would find them
// in the issuer's log instead.
func TestARefusedClaimKeepsItsValueOutOfTheError(t *testing.T) {
	signer, _ := testSigner(t)
	path := filepath.Join(t.TempDir(), "audit.log")
	cfg := cfgWith("file://"+path+"?fsync=always",
		&model.AuditClaims{Hash: ptrTo(true), Salt: "a-real-salt"}, false)
	s, err := New(cfg, signer, "https://issuer.example", testLog(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close(t.Context()) })

	const secret = "12345.67"
	var claims map[string]any
	dec := json.NewDecoder(strings.NewReader(`{"salary":` + secret + `}`))
	dec.UseNumber()
	if err := dec.Decode(&claims); err != nil {
		t.Fatal(err)
	}

	err = s.CredentialIssued("", set.CredentialIssued{
		Type:   "urn:eudi:pid:1",
		Format: "dc+sd-jwt",
		Status: &set.CredentialStatus{StatusList: set.StatusListEntry{
			URI: "https://status.example/lists/7", Index: 42,
		}},
	}, claims)
	if err == nil {
		t.Fatal("a claim the policy cannot hash must be reported, not recorded")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("the error carries the claim value %s: %v", secret, err)
	}
	if !strings.Contains(err.Error(), "salary") {
		t.Errorf("the error must name the claim it refused, got: %v", err)
	}
}

// TestADeliveryFailureIsReportedAsItself: the redaction above must not
// swallow the errors that have nothing to do with claims.
func TestADeliveryFailureIsReportedAsItself(t *testing.T) {
	signer, _ := testSigner(t)
	cfg := cfgWith("stderr",
		&model.AuditClaims{Hash: ptrTo(true), Salt: "a-real-salt"}, false)
	s, err := New(cfg, signer, "https://issuer.example", testLog(t))
	if err != nil {
		t.Fatal(err)
	}
	// No status list entry: a preparation failure that is not about a
	// claim, and whose cause the operator needs to read.
	err = s.CredentialIssued("", set.CredentialIssued{
		Type:   "urn:eudi:pid:1",
		Format: "dc+sd-jwt",
	}, map[string]any{"given_name": "Ada"})
	if err == nil {
		t.Fatal("a record with no status list entry must be refused")
	}
	if strings.Contains(err.Error(), "claim policy") {
		t.Errorf("a failure that is not about claims was reported as one: %v", err)
	}
	if !strings.Contains(err.Error(), "status") {
		t.Errorf("the error must still say what went wrong, got: %v", err)
	}
}

// TestIntegerSpellingsAreRecognisedAndFractionsAreNot covers the
// normaliser directly, because the interesting inputs are spellings
// rather than values and an end-to-end test of each would say less.
func TestIntegerSpellingsAreRecognisedAndFractionsAreNot(t *testing.T) {
	for _, c := range []struct {
		in, want string
	}{
		// Already readable as integers: left exactly as they came.
		{"0", "0"}, {"-0", "-0"}, {"42", "42"},
		{"9007199254740993", "9007199254740993"},
		{"18446744073709551615", "18446744073709551615"},

		// Integers wearing a decimal point or an exponent.
		{"18.0", "18"}, {"1e3", "1000"}, {"1.8e1", "18"}, {"1.80E+1", "18"},
		{"-18.00", "-18"}, {"0.0", "0"}, {"-0.0", "0"}, {"0e100", "0"},
		{"9007199254740993.0", "9007199254740993"},
		{"2.5e1", "25"},

		// Not integers: left alone, for the library to refuse by name.
		{"1.5", "1.5"}, {"-0.5", "-0.5"}, {"1e-3", "1e-3"},

		// Integers too large for the library to read as one however
		// they are spelled, so there is nothing to gain by rewriting.
		{"1e30", "1e30"}, {"18446744073709551616.0", "18446744073709551616.0"},

		// Bounded: an exponent this long cannot produce a recordable
		// number, and is refused without being expanded.
		{"1e-1000000", "1e-1000000"}, {"1e1000000", "1e1000000"},

		// The bound is on how large the exponent is, not on how
		// verbosely it is written. All of these are valid JSON.
		{"18e0000", "18"}, {"1.8e+0001", "18"}, {"18e-0000", "18"},
		{"1e000000000000000000001", "10"},

		// Zero is zero whatever follows the e, and saying so does not
		// require reading the exponent as a magnitude at all.
		{"0e1000000", "0"}, {"-0e1000000", "0"}, {"0.0e-1000000", "0"},

		// Not a number: refused outright.
		{"1e", "1e"}, {"1e+", "1e+"}, {"1ex", "1ex"},

		// A large exponent cancelled by the digits it applies to. Both
		// of these are the integer 1, and a bound read off the
		// exponent's length alone would refuse them.
		{"1" + strings.Repeat("0", 1000) + "e-1000", "1"},
		{"0." + strings.Repeat("0", 999) + "1e1000", "1"},

		{"1" + strings.Repeat("0", 1000) + "e-999", "10"},

		// A large exponent only partly cancelled: a fraction, and a
		// number too large to record. Both refused, and both without
		// building the number.
		{"1" + strings.Repeat("0", 1000) + "e-1001", "1" + strings.Repeat("0", 1000) + "e-1001"},
		{"1" + strings.Repeat("0", 1000) + "e-900", "1" + strings.Repeat("0", 1000) + "e-900"},
	} {
		if got := canonicalNumber(json.Number(c.in)); string(got) != c.want {
			t.Errorf("canonicalNumber(%s) = %s, want %s", c.in, got, c.want)
		}
	}
}

// TestAHugeExponentIsNotExpanded.
//
// "1e-1000000" is ten bytes of document data. Asking math/big whether it
// is an integer builds a denominator of 10^1000000 to answer no: 15ms of
// CPU and 2.8MiB, per claim, on an issuance path a caller reaches before
// any allowlist applies.
//
// Asserted on allocation rather than on the clock, because a budget
// forty times under the cheap answer and two hundred times under the
// expensive one does not depend on how loaded the machine is.
func TestAHugeExponentIsNotExpanded(t *testing.T) {
	const budget = 64 << 10

	// Both signs. The negative one is what math/big turned into a
	// denominator; the positive one is what a digit-by-digit
	// normalisation turns into a million zeros, and the exponent
	// saturating just past the literal's length is all that stops it.
	for _, literal := range []string{"1e-1000000", "1e1000000", "-1e1000000", "9e999999999999999999999"} {
		var m0, m1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m0)
		got := canonicalNumber(json.Number(literal))
		runtime.ReadMemStats(&m1)

		if string(got) != literal {
			t.Errorf("canonicalNumber(%s) = %s, want it left alone", literal, got)
		}
		if used := m1.TotalAlloc - m0.TotalAlloc; used > budget {
			t.Errorf("normalising %s allocated %d bytes, over the %d-byte budget: "+
				"a short literal is being expanded into a long number", literal, used, budget)
		}
	}
}

// TestAnExcludedClaimIsNotNormalised: a claim the allowlist leaves out
// is never recorded, so it is not worth touching an attacker's input
// for. The claims map itself is the caller's and is not written to.
//
// Defence in depth rather than the bound itself - integerText is what
// makes a hostile literal cheap - but normalising a value that is about
// to be discarded is work an attacker chooses the size of.
func TestAnExcludedClaimIsNotNormalised(t *testing.T) {
	// Both claims are spelled the same way, so the only thing that can
	// make them come out differently is the allowlist.
	claims := map[string]any{
		"recorded": json.Number("18.0"),
		"excluded": json.Number("18.0"),
	}
	out := canonicalNumbers(claims, []string{"recorded"})

	if got := out["recorded"]; got != json.Number("18") {
		t.Errorf("the allowed claim = %v, want 18", got)
	}
	if got := out["excluded"]; got != json.Number("18.0") {
		t.Errorf("the excluded claim = %v, want it untouched", got)
	}
	if got := claims["recorded"]; got != json.Number("18.0") {
		t.Errorf("the caller's map was modified: recorded = %v", got)
	}
}

// TestTheSaltReachesTheDigest.
//
// The salt is required at startup, and until now that was all this
// package checked. An identity claim is a small search space - a
// personal number has about 1e10 candidates - so an unsalted digest of
// one is reversible by anyone who can enumerate them, and these records
// are signed and chained, so a digest written today cannot be taken
// back. Refusing an empty salt in the configuration means nothing if the
// value never reaches the hash.
func TestTheSaltReachesTheDigest(t *testing.T) {
	const claim = `{"n":"190001011234"}`

	one := recordedClaimSalted(t, claim, "salt-one")
	two := recordedClaimSalted(t, claim, "salt-two")

	if one == nil || one == "" {
		t.Fatal("nothing was recorded")
	}
	if one == two {
		t.Errorf("the same claim hashed to %v under two different salts; "+
			"the salt is not reaching the digest, and the digests are reversible", one)
	}
}

// TestOneSaltGivesOneDigest: the other half of the property. A
// revocation backend matches a subject it already knows by recomputing
// the digest, so the same claim under the same salt must agree across
// runs - two processes, two files, two signing keys.
func TestOneSaltGivesOneDigest(t *testing.T) {
	const claim = `{"n":"190001011234"}`

	first := recordedClaimSalted(t, claim, "the-deployment-salt")
	second := recordedClaimSalted(t, claim, "the-deployment-salt")

	if first != second {
		t.Errorf("the same claim and salt hashed to %v and %v; "+
			"a consumer could not match a subject it already holds", first, second)
	}
}

// TestTwoClaimsDoNotShareADigest: the same value under two names must
// not collide, or a consumer joining on one claim would match records
// written about another.
func TestTwoClaimsDoNotShareADigest(t *testing.T) {
	const salt = "a-real-salt"
	const value = "190001011234"

	asN := recordedClaimsSalted(t, `{"n":"`+value+`"}`, salt)["n"]
	asM := recordedClaimsSalted(t, `{"m":"`+value+`"}`, salt)["m"]

	if asN == nil || asM == nil {
		t.Fatal("the claim was not recorded")
	}
	if asN == asM {
		t.Errorf("the same value hashed alike under the names n and m (%v); "+
			"a consumer joining on one claim would match records about another", asN)
	}
}
