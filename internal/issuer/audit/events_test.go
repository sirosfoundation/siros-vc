package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sirosfoundation/go-siros-set/emit"
	"github.com/sirosfoundation/go-siros-set/set"

	"github.com/sirosfoundation/siros-vc/pkg/model"
)

// recordingService returns an enabled service writing to a file, and a
// function that closes it and returns every record it wrote, verified
// against its own key.
func recordingService(t *testing.T) (*Service, func(*testing.T) []*set.Record) {
	t.Helper()
	signer, pub := testSigner(t)
	path := filepath.Join(t.TempDir(), "audit.log")

	s, err := New(cfgWith("file://"+path+"?fsync=always",
		&model.AuditClaims{Hash: ptrTo(false)}, false),
		signer, "https://issuer.example", testLog(t))
	if err != nil {
		t.Fatal(err)
	}

	return s, func(t *testing.T) []*set.Record {
		t.Helper()
		if err := s.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path) //nolint:gosec // a path this test made
		if err != nil {
			t.Fatal(err)
		}
		var out []*set.Record
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if line == "" {
				continue
			}
			jws, ok := emit.ExtractJWS([]byte(line))
			if !ok {
				t.Fatalf("the audit destination holds a line that is not a secevent: %s", line)
			}
			rec, err := set.Parse(jws, pub)
			if err != nil {
				t.Fatalf("an emitted record does not verify against the issuer key: %v", err)
			}
			out = append(out, rec)
		}
		return out
	}
}

// TestEveryEventReachesTheLogUnderItsOwnURI.
//
// The event URI is what a collector filters, joins and alerts on, so a
// method writing under a neighbouring one is not a visible failure: the
// record is there, signed and chained, and the query that should have
// found it comes back empty. The methods are one-liners over a shared
// emit, which is exactly the shape where a copied line keeps the wrong
// constant.
func TestEveryEventReachesTheLogUnderItsOwnURI(t *testing.T) {
	for name, tc := range map[string]struct {
		call func(*Service) error
		want set.EventURI
	}{
		"credential failed": {
			func(s *Service) error {
				return s.CredentialFailed("sub", map[string]any{"reason": "no match"})
			}, set.EventCredentialFailed,
		},
		"vp accepted": {
			func(s *Service) error { return s.VPAccepted("sub", map[string]any{"vp": "1"}) },
			set.EventVPAccepted,
		},
		"vp rejected": {
			func(s *Service) error { return s.VPRejected("sub", map[string]any{"vp": "1"}) },
			set.EventVPRejected,
		},
		"status allocated": {
			func(s *Service) error { return s.StatusAllocated("sub", map[string]any{"idx": 1}) },
			set.EventStatusAllocated,
		},
		"status revoked": {
			func(s *Service) error { return s.StatusRevoked("sub", map[string]any{"idx": 1}) },
			set.EventStatusRevoked,
		},
		"admin access": {
			func(s *Service) error { return s.AdminAccess("sub", map[string]any{"action": "list"}) },
			set.EventAdminAccess,
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, read := recordingService(t)
			if err := tc.call(s); err != nil {
				t.Fatalf("emitting the event: %v", err)
			}

			recs := read(t)
			if len(recs) != 1 {
				t.Fatalf("got %d records, want 1", len(recs))
			}
			if _, ok := recs[0].Events[tc.want]; !ok {
				t.Errorf("the record does not carry %s; it carries %v", tc.want, recs[0].Events)
			}
			if recs[0].Subject != "sub" {
				t.Errorf("subject = %q, want %q: the event cannot be attributed", recs[0].Subject, "sub")
			}
		})
	}
}

// TestAnEventWithNoSubjectAndNoDataIsStillRecorded.
//
// Not everything an issuer accounts for has someone to attribute it to,
// or anything to say beyond that it happened. Those events still belong
// in the chain, and they have to arrive as an empty object rather than a
// null that every reader of the stream then has to guard against.
//
// The subject assertion here is the weaker of the two: Record.Subject is
// omitempty, so an empty subject and no subject are the same record. It
// is checked because a future change that defaulted the subject to
// something - the issuer, a placeholder - would be a silent attribution
// of an event nobody performed.
func TestAnEventWithNoSubjectAndNoDataIsStillRecorded(t *testing.T) {
	s, read := recordingService(t)
	if err := s.AdminAccess("", nil); err != nil {
		t.Fatalf("a subjectless event must still be recorded: %v", err)
	}

	recs := read(t)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	if recs[0].Subject != "" {
		t.Errorf("subject = %q, want empty", recs[0].Subject)
	}
	data, ok := recs[0].Events[set.EventAdminAccess]
	if !ok {
		t.Fatalf("the record does not carry %s", set.EventAdminAccess)
	}
	if data == nil {
		t.Error("an event with no data must record an empty object, not a null a reader has to guard against")
	}
}
