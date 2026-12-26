package audit

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"os"
	"path/filepath"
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
func TestAnUnusableDestinationStopsStartup(t *testing.T) {
	signer, _ := testSigner(t)
	cfg := cfgWith("file:///this/path/does/not/exist/audit.log", &model.AuditClaims{}, false)
	if _, err := New(cfg, signer, "https://issuer.example", testLog(t)); err == nil {
		t.Fatal("a destination that cannot be opened must stop startup")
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
	var prev string
	for i, l := range lines {
		jws, ok := emit.ExtractJWS([]byte(l))
		if !ok {
			t.Fatalf("record %d is not a secevent", i)
		}
		rec, err := set.Parse(jws, pub)
		if err != nil {
			t.Fatalf("record %d does not verify: %v", i, err)
		}
		if i == 0 {
			if rec.Prev != "" {
				t.Errorf("the first record claims a predecessor: %q", rec.Prev)
			}
		} else if rec.Prev == "" {
			t.Errorf("record %d has no link to the one before it; a deletion would be invisible", i)
		} else if rec.Prev == prev {
			t.Errorf("record %d repeats the previous link rather than chaining", i)
		}
		prev = rec.Prev
	}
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
		Hash:    boolPtr(false),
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

func boolPtr(b bool) *bool { return &b }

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
				Claims:      &model.AuditClaims{Hash: boolPtr(false)},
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
		Claims: &model.AuditClaims{Hash: boolPtr(true)},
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
