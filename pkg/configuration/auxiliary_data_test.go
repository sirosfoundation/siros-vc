package configuration

import (
	"encoding/base64"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sirosfoundation/siros-vc/pkg/claimpath"
	"github.com/sirosfoundation/siros-vc/pkg/credential/primitives"
	"github.com/sirosfoundation/siros-vc/pkg/mdoc"
	"github.com/sirosfoundation/siros-vc/pkg/model"
	"github.com/sirosfoundation/siros-vc/pkg/openid4vci"
	"github.com/sirosfoundation/siros-vc/pkg/sdjwtvc"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// One fixture per refusal rule of checkAuxiliaryData, and the base case it
// mutates, which loads.
func TestCheckAuxiliaryData(t *testing.T) {
	secretPath := filepath.Join(t.TempDir(), "seed.key")
	require.NoError(t, os.WriteFile(secretPath, []byte(base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("s", 32)))), 0o600))
	const ns = "eu.europa.ec.eudi.nym_auth.1"
	ssc := claimpath.Keys(ns, "ssc")
	encryption := model.CredentialEncryption{Keys: []model.CredentialEncryptionKey{{PrivateKeyPath: p256KeyPath(t)}}}

	base := func() *model.Cfg {
		return &model.Cfg{
			Common: &model.Common{CredentialMetadata: map[string]*model.CredentialMetadata{"nym_auth": {
				Format: "mso_mdoc",
				MDDL: &mdoc.MDDLSchema{Claims: map[string]mdoc.NamespaceClaims{"eu.europa.ec.eudi.nym_auth.1": {
					"birth_date": {ValueType: "full-date"},
					"ssc":        {ValueType: "bstr"},
					"psc":        {Mandatory: true, ValueType: "bstr"},
					"opt":        {ValueType: "bstr"},
				}}},
				AuxiliaryData: &openid4vci.AuxiliaryDataSupported{
					ToWallet: []openid4vci.AuxiliaryDataEntry{{Type: "hash_commitment", Alg: "sha-256", Path: ssc}},
				},
			}, "pid": {Format: "dc+sd-jwt"}}},
			APIGW: &model.APIGW{
				IssuerMetadata: model.IssuerMetadata{CredentialEncryption: encryption},
				DataSources: model.DataSources{Presentation: model.PresentationConfig{
					Scopes: map[string]model.PresentationScope{"nym_auth": {From: map[string]model.PresentedCredential{
						"pid": {RequiredClaims: model.RequiredClaims{{Path: claimpath.Ref{Path: claimpath.Keys("personal_administrative_number")}}, {Path: claimpath.Ref{Path: claimpath.Keys("nym_auth_opening")}}}, Derivations: []primitives.Derivation{{HashCommitment: &primitives.HashCommitmentArgs{
							Path: ssc,
							Opening: &primitives.OpeningArgs{HKDF: &primitives.HKDFOpeningArgs{
								SecretPath: secretPath, Inputs: []claimpath.Ref{{Path: claimpath.Keys("personal_administrative_number")}}, Bytes: 16,
							}},
						}}}},
					}}},
				}},
			},
		}
	}
	entry := func(c *model.Cfg) *openid4vci.AuxiliaryDataEntry {
		return &c.Common.CredentialMetadata["nym_auth"].AuxiliaryData.ToWallet[0]
	}
	derivation := func(c *model.Cfg) *primitives.HashCommitmentArgs {
		return c.APIGW.DataSources.Presentation.Scopes["nym_auth"].From["pid"].Derivations[0].HashCommitment
	}
	psc := claimpath.Keys(ns, "psc")
	// withPSC makes psc a to_issuer entry and configures it in the pid
	// source scope.
	withPSC := func(c *model.Cfg, hc primitives.HashCommitmentArgs) *primitives.HashCommitmentArgs {
		c.Common.CredentialMetadata["nym_auth"].AuxiliaryData.ToIssuer = []openid4vci.AuxiliaryDataEntry{{Type: "hash_commitment", Alg: "sha-256", Path: psc}}
		pid := c.APIGW.DataSources.Presentation.Scopes["nym_auth"].From["pid"]
		pid.Derivations = append(pid.Derivations, primitives.Derivation{HashCommitment: &hc})
		c.APIGW.DataSources.Presentation.Scopes["nym_auth"].From["pid"] = pid
		return &hc
	}

	require.NoError(t, checkAuxiliaryData(base(), "apigw"))

	t.Run("a tstr element holds an encoded commitment", func(t *testing.T) {
		cfg := base()
		cfg.Common.CredentialMetadata["nym_auth"].MDDL.Claims[ns]["text"] = mdoc.ClaimMetadata{ValueType: "tstr"}
		entry(cfg).Path, entry(cfg).Encoding = claimpath.Keys(ns, "text"), "hex"
		derivation(cfg).Path = claimpath.Keys(ns, "text")
		require.NoError(t, checkAuxiliaryData(cfg, "apigw"))
	})

	claimOpening := func(c *model.Cfg, claim string) {
		derivation(c).Opening = &primitives.OpeningArgs{Claim: &primitives.ClaimOpeningArgs{Input: claimpath.Ref{Path: claimpath.Keys(claim)}}}
	}
	t.Run("a claim opening whose claim the credential withholds", func(t *testing.T) {
		cfg := base()
		claimOpening(cfg, "nym_auth_opening")
		require.NoError(t, checkAuxiliaryData(cfg, "apigw"))
	})

	t.Run("required comes from mandatory", func(t *testing.T) {
		cfg := base()
		cfg.Common.CredentialMetadata["nym_auth"].AuxiliaryData.ToIssuer = []openid4vci.AuxiliaryDataEntry{
			{Type: "hash_commitment", Alg: "sha-256", Path: claimpath.Keys(ns, "psc")},
			{Type: "hash_commitment", Alg: "sha-256", Path: claimpath.Keys(ns, "opt")},
		}
		require.NoError(t, checkAuxiliaryData(cfg, "apigw"))
		deriveAuxiliaryDataRequired(cfg)
		toIssuer := cfg.Common.CredentialMetadata["nym_auth"].AuxiliaryData.ToIssuer
		assert.True(t, toIssuer[0].Required, "psc is mandatory")
		assert.False(t, toIssuer[1].Required, "opt is optional")
	})

	t.Run("unique is optional, with a key of any length, on either direction", func(t *testing.T) {
		for name, mutate := range map[string]func(*model.Cfg){
			"a to_issuer entry without a derivation": func(c *model.Cfg) {
				c.Common.CredentialMetadata["nym_auth"].AuxiliaryData.ToIssuer = []openid4vci.AuxiliaryDataEntry{{Type: "hash_commitment", Alg: "sha-256", Path: psc}}
			},
			"a to_issuer derivation without unique": func(c *model.Cfg) { withPSC(c, primitives.HashCommitmentArgs{Path: psc}) },
			"one commitment for the entry": func(c *model.Cfg) {
				withPSC(c, primitives.HashCommitmentArgs{Path: psc, Unique: &primitives.UniqueArgs{Key: []claimpath.Pointer{}}})
			},
			"unique per another entry": func(c *model.Cfg) {
				withPSC(c, primitives.HashCommitmentArgs{Path: psc, Unique: &primitives.UniqueArgs{Key: []claimpath.Pointer{ssc}}})
			},
			"unique per a composite key": func(c *model.Cfg) {
				withPSC(c, primitives.HashCommitmentArgs{Path: psc, Unique: &primitives.UniqueArgs{Key: []claimpath.Pointer{ssc, claimpath.Keys(ns, "birth_date")}}})
			},
			"a unique to_wallet entry": func(c *model.Cfg) {
				derivation(c).Unique = &primitives.UniqueArgs{Key: []claimpath.Pointer{claimpath.Keys(ns, "birth_date")}}
			},
		} {
			cfg := base()
			mutate(cfg)
			require.NoError(t, checkAuxiliaryData(cfg, "apigw"), name)
		}
	})

	for name, tc := range map[string]struct {
		mutate func(*model.Cfg)
		want   string
	}{
		"an unknown type":      {func(c *model.Cfg) { entry(c).Type = "x" }, `type "x"`},
		"an unknown alg":       {func(c *model.Cfg) { entry(c).Alg = "sha-512" }, `alg "sha-512"`},
		"an opening in config": {func(c *model.Cfg) { entry(c).Opening = "AA" }, "carries no opening"},
		"a non-bstr element":   {func(c *model.Cfg) { entry(c).Path = claimpath.Keys(ns, "birth_date") }, "full-date element"},
		"an undeclared path":   {func(c *model.Cfg) { entry(c).Path = claimpath.Keys(ns, "nope") }, "declares no element"},
		"an element id in two namespaces": {func(c *model.Cfg) {
			c.Common.CredentialMetadata["nym_auth"].MDDL.Claims["other.ns"] = mdoc.NamespaceClaims{"ssc": {ValueType: "bstr"}}
		}, "also declares element"},
		"an encoding on a bstr element": {func(c *model.Cfg) { entry(c).Encoding = "hex" }, "a commitment in hex text needs a tstr element"},
		"required set in config": {func(c *model.Cfg) {
			c.Common.CredentialMetadata["nym_auth"].AuxiliaryData.ToIssuer = []openid4vci.AuxiliaryDataEntry{{Type: "hash_commitment", Alg: "sha-256", Path: claimpath.Keys(ns, "psc"), Required: true}}
		}, "comes from the type metadata"},
		"an unfulfilled to_wallet entry": {func(c *model.Cfg) {
			c.APIGW.DataSources.Presentation.Scopes["nym_auth"].From["pid"] = model.PresentedCredential{}
		}, "no hash_commitment derivation fulfils"},
		"to_wallet without a credential encryption key": {func(c *model.Cfg) {
			c.APIGW.IssuerMetadata.CredentialEncryption = model.CredentialEncryption{}
		}, "needs a key under apigw.issuer_metadata.credential_encryption.keys"},
		"a derivation for a path outside auxiliary_data": {func(c *model.Cfg) {
			derivation(c).Path = claimpath.Keys(ns, "birth_date")
		}, "is no auxiliary_data entry"},
		"an unreadable secret": {func(c *model.Cfg) {
			derivation(c).Opening.HKDF.SecretPath = filepath.Join(t.TempDir(), "absent")
		}, "opening: hkdf: the opening secret"},
		"an opening without a length": {func(c *model.Cfg) {
			derivation(c).Opening.HKDF.Bytes = 0
		}, "an opening has 16 to 64 bytes, got 0"},
		"an opening with two generators": {func(c *model.Cfg) {
			derivation(c).Opening.Random = &primitives.RandomOpeningArgs{Bytes: 16}
		}, "exactly one of hkdf, hmac, random and claim"},
		"an hmac opening longer than the HMAC": {func(c *model.Cfg) {
			derivation(c).Opening = &primitives.OpeningArgs{HMAC: &primitives.HMACOpeningArgs{
				SecretPath: secretPath, Inputs: []claimpath.Ref{{Path: claimpath.Keys("personal_administrative_number")}}, Bytes: 33,
			}}
		}, "hmac: an opening has 16 to 32 bytes, got 33"},
		"a claim opening whose claim the MDDL declares": {func(c *model.Cfg) {
			claimOpening(c, "birth_date")
		}, `the credential carries claim ["birth_date"]: the MDDL declares element "birth_date"`},
		"an hkdf input the presentation does not require": {func(c *model.Cfg) {
			derivation(c).Opening.HKDF.Inputs = []claimpath.Ref{{Path: claimpath.Keys("issuing_country")}}
		}, `from.pid.derivations[0].hash_commitment.opening.hkdf: input ["issuing_country"] is the path of no required_claims entry`},
		"an hmac input the presentation does not require": {func(c *model.Cfg) {
			derivation(c).Opening = &primitives.OpeningArgs{HMAC: &primitives.HMACOpeningArgs{
				SecretPath: secretPath, Inputs: []claimpath.Ref{{Path: claimpath.Keys("personal_administrative_number")}, {Path: claimpath.Keys("issuing_country")}}, Bytes: 16,
			}}
		}, `from.pid.derivations[0].hash_commitment.opening.hmac: input ["issuing_country"] is the path of no required_claims entry`},
		"a claim input the presentation does not require": {func(c *model.Cfg) {
			claimOpening(c, "other_opening")
		}, `from.pid.derivations[0].hash_commitment.opening.claim: input ["other_opening"] is the path of no required_claims entry`},
		"a claim opening whose claim another derivation reads": {func(c *model.Cfg) {
			claimOpening(c, "nym_auth_opening")
			pid := c.APIGW.DataSources.Presentation.Scopes["nym_auth"].From["pid"]
			pid.Derivations = append(pid.Derivations, primitives.Derivation{Copy: &primitives.CopyArgs{Input: claimpath.Ref{Path: claimpath.Keys("nym_auth_opening")}, Output: claimpath.Keys("copied")}})
			c.APIGW.DataSources.Presentation.Scopes["nym_auth"].From["pid"] = pid
		}, `derivations[1] reads claim ["nym_auth_opening"]`},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := base()
			tc.mutate(cfg)
			err := checkAuxiliaryData(cfg, "apigw")
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

// The SD-JWT VC rules of checkAuxiliaryData: one fixture per refusal, and
// the base case they mutate, which loads with required taken from the
// VCTM's mandatory flag.
func TestCheckAuxiliaryDataSDJWT(t *testing.T) {
	secretPath := filepath.Join(t.TempDir(), "seed.key")
	require.NoError(t, os.WriteFile(secretPath, []byte(base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("s", 32)))), 0o600))
	ssc, psc := claimpath.Keys("commitments", "ssc"), claimpath.Keys("commitments", "psc")
	encryption := model.CredentialEncryption{Keys: []model.CredentialEncryptionKey{{PrivateKeyPath: p256KeyPath(t)}}}
	claim := func(sd string, mandatory bool, path claimpath.Pointer) sdjwtvc.Claim {
		return sdjwtvc.Claim{Path: path, SD: sd, Mandatory: mandatory}
	}

	base := func() *model.Cfg {
		return &model.Cfg{
			Common: &model.Common{CredentialMetadata: map[string]*model.CredentialMetadata{"example": {
				Format: "dc+sd-jwt",
				VCTM: &sdjwtvc.VCTM{VCT: "https://example.org/example", Claims: []sdjwtvc.Claim{
					claim("always", false, ssc), claim("always", true, psc), claim("", false, claimpath.Keys("given_name")),
				}},
				AuxiliaryData: &openid4vci.AuxiliaryDataSupported{
					ToWallet: []openid4vci.AuxiliaryDataEntry{{Type: "hash_commitment", Alg: "sha-256", Path: ssc, Encoding: "base64url"}},
					ToIssuer: []openid4vci.AuxiliaryDataEntry{{Type: "hash_commitment", Alg: "sha-256", Path: psc, Encoding: "hex"}},
				},
			}, "pid": {Format: "dc+sd-jwt"}}},
			APIGW: &model.APIGW{
				IssuerMetadata: model.IssuerMetadata{CredentialEncryption: encryption},
				DataSources: model.DataSources{Presentation: model.PresentationConfig{
					Scopes: map[string]model.PresentationScope{"example": {From: map[string]model.PresentedCredential{
						"pid": {RequiredClaims: model.RequiredClaims{{Path: claimpath.Ref{Path: claimpath.Keys("personal_administrative_number")}}}, Derivations: []primitives.Derivation{{HashCommitment: &primitives.HashCommitmentArgs{
							Path: ssc,
							Opening: &primitives.OpeningArgs{HKDF: &primitives.HKDFOpeningArgs{
								SecretPath: secretPath, Inputs: []claimpath.Ref{{Path: claimpath.Keys("personal_administrative_number")}}, Bytes: 16,
							}},
						}}}},
					}}},
				}},
			},
		}
	}
	meta := func(c *model.Cfg) *model.CredentialMetadata { return c.Common.CredentialMetadata["example"] }
	uniquePSC := func(c *model.Cfg, key ...claimpath.Pointer) {
		from := c.APIGW.DataSources.Presentation.Scopes["example"].From
		pid := from["pid"]
		pid.Derivations = append(pid.Derivations, primitives.Derivation{HashCommitment: &primitives.HashCommitmentArgs{Path: psc, Unique: &primitives.UniqueArgs{Key: key}}})
		from["pid"] = pid
	}
	claimOpening := func(claim string) []primitives.Derivation {
		return []primitives.Derivation{{HashCommitment: &primitives.HashCommitmentArgs{
			Path:    ssc,
			Opening: &primitives.OpeningArgs{Claim: &primitives.ClaimOpeningArgs{Input: claimpath.Ref{Path: claimpath.Keys(claim)}}},
		}}}
	}

	cfg := base()
	require.NoError(t, checkAuxiliaryData(cfg, "apigw"))
	deriveAuxiliaryDataRequired(cfg)
	assert.True(t, meta(cfg).AuxiliaryData.ToIssuer[0].Required, "psc is mandatory in the VCTM")

	cfg = base()
	cfg.APIGW.DataSources.Presentation.Scopes["example"].From["pid"] = model.PresentedCredential{
		RequiredClaims: model.RequiredClaims{{Path: claimpath.Ref{Path: claimpath.Keys("nym_auth_opening")}}}, Derivations: claimOpening("nym_auth_opening"),
	}
	require.NoError(t, checkAuxiliaryData(cfg, "apigw"), "a presentation's claim the VCTM leaves out stays out of the credential")

	cfg = base()
	uniquePSC(cfg, ssc)
	require.NoError(t, checkAuxiliaryData(cfg, "apigw"), "a key part may sit next to the entry")

	for name, tc := range map[string]struct {
		mutate func(*model.Cfg)
		want   string
	}{
		"a path the VCTM does not declare": {func(c *model.Cfg) {
			meta(c).AuxiliaryData.ToIssuer[0].Path = claimpath.Keys("commitments", "other")
		}, "the VCTM declares no claim"},
		"a key part that selects more than one claim": {func(c *model.Cfg) {
			// The VCTM may well declare it, so every other check here
			// passes; issuance then reads it with Shape.Get, whose
			// LocateOne refuses a pointer that selects more than one,
			// and a configuration that starts cannot issue.
			nationalities := claimpath.New(claimpath.Key("nationalities"), claimpath.All())
			meta(c).VCTM.Claims = append(meta(c).VCTM.Claims, claim("", true, nationalities))
			uniquePSC(c, nationalities)
		}, "selects more than one claim"},
		"a key part that holds the entry": {func(c *model.Cfg) {
			meta(c).VCTM.Claims = append(meta(c).VCTM.Claims, claim("", true, claimpath.Keys("commitments")))
			uniquePSC(c, claimpath.Keys("commitments"))
		}, `key part ["commitments"] holds the entry`},
		"a key part the SD-JWT builder writes": {func(c *model.Cfg) {
			meta(c).VCTM.Claims = append(meta(c).VCTM.Claims, claim("", true, claimpath.Keys("iss")))
			uniquePSC(c, claimpath.Keys("iss"))
		}, "the SD-JWT builder writes"},
		"an empty path": {func(c *model.Cfg) {
			meta(c).AuxiliaryData.ToIssuer[0].Path = claimpath.Pointer{}
		}, "the path is empty"},
		"a claim the holder cannot withhold": {func(c *model.Cfg) {
			meta(c).VCTM.Claims[1].SD = "allowed"
		}, `needs sd "always"`},
		"a claim declared beneath the commitment": {func(c *model.Cfg) {
			meta(c).VCTM.Claims = append(meta(c).VCTM.Claims, claim("always", false, claimpath.Keys("commitments", "psc", "x")))
		}, "declares a claim beneath"},
		"a claim the builder writes": {func(c *model.Cfg) {
			meta(c).AuxiliaryData.ToIssuer[0].Path = claimpath.Keys("cnf")
		}, `the SD-JWT builder writes "cnf"`},
		"a disclosure member": {func(c *model.Cfg) {
			meta(c).AuxiliaryData.ToIssuer[0].Path = claimpath.Keys("commitments", "_sd")
		}, `"_sd" names no claim`},
		"a format without a commitment carrier": {func(c *model.Cfg) {
			meta(c).Format = "ldp_vc"
		}, "auxiliary data is implemented for"},
		"an entry without an encoding": {func(c *model.Cfg) {
			meta(c).AuxiliaryData.ToIssuer[0].Encoding = ""
		}, "the entry needs an encoding"},
		"an unknown encoding": {func(c *model.Cfg) {
			meta(c).AuxiliaryData.ToIssuer[0].Encoding = "base32"
		}, `encoding "base32" is none of`},
		"a claim opening whose claim the VCTM declares": {func(c *model.Cfg) {
			c.APIGW.DataSources.Presentation.Scopes["example"].From["pid"] = model.PresentedCredential{Derivations: claimOpening("given_name")}
		}, `the credential carries claim ["given_name"]: the VCTM declares it`},
		"a claim opening on an SD-JWT VC from the datastore": {func(c *model.Cfg) {
			c.APIGW.DataSources.Presentation = model.PresentationConfig{}
			c.APIGW.DataSources.Datastore.Scopes = map[string]model.DatastoreScope{"example": {Derivations: claimOpening("nym_auth_opening")}}
		}, "an SD-JWT VC from the datastore source carries its whole document"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := base()
			tc.mutate(cfg)
			err := checkAuxiliaryData(cfg, "apigw")
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

// sdjwtBuilderClaims covers every claim the SD-JWT builder assigns at the
// payload root. Derived from the builder's source: a commitment at a claim
// it assigns is replaced, and nothing reports it.
func TestSDJWTBuilderClaimsCoverTheBuilder(t *testing.T) {
	const builder = "../sdjwtvc/methods.go"
	file, err := parser.ParseFile(token.NewFileSet(), builder, nil, 0)
	require.NoError(t, err, "the SD-JWT builder must be parseable at %s; if it moved, point this test at it", builder)

	roots := map[string]bool{"body": true, "data": true, "current": true}
	assigned := map[string]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for _, lhs := range assign.Lhs {
			index, ok := lhs.(*ast.IndexExpr)
			if !ok {
				continue
			}
			ident, ok := index.X.(*ast.Ident)
			lit, isLit := index.Index.(*ast.BasicLit)
			if ok && roots[ident.Name] && isLit && lit.Kind == token.STRING {
				assigned[lit.Value[1:len(lit.Value)-1]] = true
			}
		}
		return true
	})
	require.NotEmpty(t, assigned, "no root assignments found; this check would pass vacuously")
	for name := range assigned {
		assert.Contains(t, sdjwtBuilderClaims, name, "the SD-JWT builder assigns %q at the payload root", name)
	}
}

// A to_issuer entry the wallet does not send is CLEARED, so a value left
// over from an earlier issuance is not published as though the wallet had
// just sent it - and clearing means removing a member of an object.
//
// A path ending in an array index names an element instead, which cannot
// be removed without renumbering everything after it, so the clear fails
// and takes the issuance down with it. An operator finds out at the first
// issuance that omits the entry, which is the one moment nothing can be
// done about it.
func TestAToIssuerPathEndingInAnArrayIndexIsRefused(t *testing.T) {
	meta := &model.CredentialMetadata{
		Format: "dc+sd-jwt",
		AuxiliaryData: &openid4vci.AuxiliaryDataSupported{
			ToIssuer: []openid4vci.AuxiliaryDataEntry{
				{Type: "hash_commitment", Alg: "sha-256", Path: claimpath.New(claimpath.Key("commitments"), claimpath.Index(0))},
			},
		},
	}
	src := model.SourceScope{Scope: "example"}

	err := checkHashCommitmentDerivations(src, meta)
	require.Error(t, err, "a to_issuer path that cannot be cleared was accepted")
	assert.Contains(t, err.Error(), "array index")

	// The same entry named by a key is accepted.
	meta.AuxiliaryData.ToIssuer[0].Path = claimpath.Keys("commitments", "psc")
	assert.NoError(t, checkHashCommitmentDerivations(src, meta))
}
