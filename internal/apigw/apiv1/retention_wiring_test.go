package apiv1

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The on_issuance anchor is only as good as the one call that reports the
// issuance. markSourceDocumentIssued has tests of its own, but a call
// removed from VCICredential would leave every one of them passing while no
// document was ever scheduled again.
//
// Reaching VCICredential for real needs DPoP, key proofs and a signing
// service, which is a harness out of proportion to a one-line call. So this
// pins the wiring rather than the behaviour, and says so: it asserts the
// call is there, not that it does anything. The same shape as
// pkg/model/presentation_timeout_test.go, for the same reason.
func TestVCICredentialReportsTheIssuanceToTheRetentionClock(t *testing.T) {
	const (
		file   = "handlers_issuer.go"
		caller = "VCICredential"
		callee = "markSourceDocumentIssued"
	)

	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, file, nil, 0)
	require.NoError(t, err)

	var fn *ast.FuncDecl
	ast.Inspect(parsed, func(n ast.Node) bool {
		decl, ok := n.(*ast.FuncDecl)
		if ok && decl.Name.Name == caller && decl.Recv != nil {
			fn = decl
			return false
		}
		return true
	})
	require.NotNil(t, fn, "%s has no method %s", file, caller)

	found := false
	carriesContext := false
	ast.Inspect(fn, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == callee {
			found = true
			// The authorization context is what floors the deadline at
			// the moment issuance from it can no longer happen. Passing
			// nil here compiles, leaves every unit test passing - they
			// hand the horizon in themselves - and silently restores
			// the behaviour issue #152 rules out.
			if len(call.Args) == 3 {
				if ident, ok := call.Args[2].(*ast.Ident); ok && ident.Name == "authContext" {
					carriesContext = true
				}
			}
			return false
		}
		return true
	})
	assert.True(t, found,
		"%s must call %s, or an on_issuance retention rule never starts its clock", caller, callee)
	assert.True(t, carriesContext,
		"%s must pass authContext to %s, or the on_issuance deadline is not held to the context's life",
		caller, callee)
}
