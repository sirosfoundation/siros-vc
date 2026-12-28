package apiv1

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sirosfoundation/go-siros-set/emit"
	"github.com/sirosfoundation/go-siros-set/set"

	"github.com/sirosfoundation/siros-vc/internal/issuer/audit"
	"github.com/sirosfoundation/siros-vc/pkg/logger"
	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/pki"
)

// functionBody returns the source text of one method in this package.
func functionBody(t *testing.T, file, name string) string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, file, nil, 0)
	if err != nil {
		t.Fatalf("parsing %s: %v", file, err)
	}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != name {
			continue
		}
		start := fset.Position(fn.Pos()).Offset
		end := fset.Position(fn.End()).Offset
		return readFile(t, file)[start:end]
	}
	t.Fatalf("no function %s in %s", name, file)
	return ""
}

// enabledTestAudit builds an audit service that is on, so the guards
// under test are reached rather than short-circuited by Enabled().
func enabledTestAudit(t *testing.T) *audit.Service {
	t.Helper()
	return testAudit(t, "stderr", false)
}

// failClosedTestAudit builds an audit service that is on and that the
// deployment has told to refuse an operation it could not record.
func failClosedTestAudit(t *testing.T, failClosed bool) *audit.Service {
	t.Helper()
	return testAudit(t, "stderr", failClosed)
}

func testAudit(t *testing.T, destination string, failClosed bool) *audit.Service {
	t.Helper()
	cfg := &model.Cfg{Issuer: &model.Issuer{AuditLog: &model.AuditLog{
		Enable:      true,
		Destination: destination,
		FailClosed:  failClosed,
		Claims:      &model.AuditClaims{Hash: boolPtr(false)},
	}}}
	s, err := audit.New(cfg, testPKISigner(t), "https://issuer.example", testLogger(t))
	if err != nil {
		t.Fatalf("building the test audit service: %v", err)
	}
	return s
}

// recordingTestAudit builds an enabled audit service that writes to a
// file, together with a function that closes it and returns every record
// it wrote, verified against its own key.
//
// The stderr helper above is enough to reach a guard, but it cannot show
// what the guard let through. What the record actually says - the status
// entry a revocation backend addresses, the scope the issuer matched -
// is the part worth asserting.
func recordingTestAudit(t *testing.T) (*audit.Service, func(*testing.T) []*set.Record) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")

	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := pki.NewSoftwareSigner(k, "audit-key")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &model.Cfg{Issuer: &model.Issuer{AuditLog: &model.AuditLog{
		Enable:      true,
		Destination: "file://" + path + "?fsync=always",
		Claims:      &model.AuditClaims{Hash: boolPtr(false)},
	}}}
	s, err := audit.New(cfg, signer, "https://issuer.example", testLogger(t))
	if err != nil {
		t.Fatalf("building the test audit service: %v", err)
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
			rec, err := set.Parse(jws, &k.PublicKey)
			if err != nil {
				t.Fatalf("an emitted record does not verify against the issuer key: %v", err)
			}
			out = append(out, rec)
		}
		return out
	}
}

func testLogger(t *testing.T) *logger.Log {
	t.Helper()
	l, err := logger.New("audit-test", t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func boolPtr(b bool) *bool { return &b }

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // a source file in this package
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func testPKISigner(t *testing.T) *pki.SoftwareSigner {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := pki.NewSoftwareSigner(k, "audit-key")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// deadCollectorTestAudit builds an enabled audit service whose collector
// accepted the connection at startup and then went away.
//
// The stderr helpers above fail a record before it is ever handed to a
// sink, so what they exercise is record construction. The failure a
// fail_closed deployment actually buys protection against is the other
// one: the record was built and signed, and could not be delivered. A
// unix socket is the cheap way to stage it, because emit dials it while
// the service is being built - so construction succeeds exactly as it
// would in production, and only the write fails.
func deadCollectorTestAudit(t *testing.T, failClosed bool) *audit.Service {
	t.Helper()

	// Not t.TempDir(): sun_path is about 108 bytes, and a temp directory
	// named after a long subtest overruns it.
	dir, err := os.MkdirTemp("", "audit-collector")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sock := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("staging the collector socket: %v", err)
	}

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			close(accepted)
			return
		}
		accepted <- conn
	}()

	s := testAudit(t, "unix://"+sock, failClosed)

	conn, ok := <-accepted
	if !ok {
		t.Fatal("the collector never accepted the audit connection")
	}
	// The collector goes away with the record still to come: the next
	// write to a stream socket whose peer has closed fails.
	if err := conn.Close(); err != nil {
		t.Fatalf("closing the collector connection: %v", err)
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("closing the collector listener: %v", err)
	}
	return s
}
