package apiv1

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"testing"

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
	l, err := logger.New("audit-test", t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &model.Cfg{Issuer: &model.Issuer{AuditLog: &model.AuditLog{
		Enable:      true,
		Destination: "stderr",
		Claims:      &model.AuditClaims{Hash: boolPtr(false)},
	}}}
	s, err := audit.New(cfg, testPKISigner(t), "https://issuer.example", l)
	if err != nil {
		t.Fatalf("building the test audit service: %v", err)
	}
	return s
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
