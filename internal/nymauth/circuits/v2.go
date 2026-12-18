package circuits

import (
	"context"
	"fmt"
	"iter"
	"maps"
	"slices"

	"github.com/sirosfoundation/siros-vc/internal/nymauth"
	"github.com/sirosfoundation/siros-vc/internal/nymauth/verifier"
	"github.com/sirosfoundation/siros-vc/pkg/model"
	nymv2 "github.com/sirosfoundation/siros-wallet-core/proving/nymauth"
)

// NewVerifierAllowlist resolves all configured builds. Content-addressed systems
// select a single backend, independent of the operator's configurable v1 builds.
func NewVerifierAllowlist(ctx context.Context, cfg *model.Verifier) (*Allowlist, error) {
	options := cfg.NymAuth
	list, err := NewAllowlist(options.Circuits)
	if err != nil {
		return nil, err
	}
	if options.V2 == nil {
		if formats := cfg.PreferredVPFormats; formats != nil && formats.ZkpReq != nil {
			for _, id := range formats.ZkpReq.SystemIDValues {
				if _, pinned := nymauth.PinnedBackend(id); pinned {
					return nil, fmt.Errorf("advertising %q requires verifier.nym_auth.v2", id)
				}
			}
		}
		return list, nil
	}
	if cfg.ClientIDScheme != "" && cfg.ClientIDScheme != "x509_san_dns" {
		return nil, fmt.Errorf("verifier.nym_auth.v2 requires client_id_scheme: x509_san_dns")
	}
	if options.VerifierID != "" {
		id, err := cfg.VerifierClientID(nil)
		if err != nil || id != options.VerifierID {
			return nil, fmt.Errorf("verifier.nym_auth.verifier_id must match the v2 request client_id")
		}
	}
	formats := cfg.PreferredVPFormats
	if formats == nil || formats.ZkpReq == nil {
		return nil, fmt.Errorf("verifier.nym_auth.v2 requires explicit preferred_vp_formats.zkp_req")
	}
	offer := formats.ZkpReq
	if len(offer.Extra) != 0 || (offer.ProofSystemValues != nil && offer.ProofBackendValues != nil) || len(offer.Backends()) == 0 {
		return nil, fmt.Errorf("configure one nonempty backend filter for verifier.nym_auth.v2")
	}
	allowed := map[string]bool{}
	for key := range list.byKey {
		allowed[key.systemID] = true
	}
	available := map[string]bool{}
	var ids []string
	for _, id := range offer.SystemIDValues {
		backend, ok := nymauth.ProofSystem(id)
		if !ok {
			return nil, fmt.Errorf("unknown nym_auth system %q", id)
		}
		available[backend] = true
		if !slices.Contains(offer.Backends(), backend) {
			continue
		}
		if _, pinned := nymv2.Lookup(id); pinned {
			ids = append(ids, id)
		} else if !allowed[id] {
			return nil, fmt.Errorf("no allowed circuit for %q", id)
		} else if !verifier.NativeAvailable {
			return nil, fmt.Errorf("advertising %q alongside wallet-core requires the zknative build tag", id)
		}
	}
	for _, backend := range offer.Backends() {
		if !available[backend] {
			return nil, fmt.Errorf("backend %q has no corresponding system in the offer", backend)
		}
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("verifier.nym_auth.v2 requires an offered v2 system and matching backend")
	}
	if !nymv2.Available() {
		return nil, fmt.Errorf("verifier.nym_auth.v2 requires the nymv2 build tag, cgo and a supported CPU")
	}
	var loader nymv2.Loader
	if dir := options.V2.CircuitDir; dir != "" {
		loader = nymv2.Directory(dir)
	}
	list.pinned = make(map[string]*nymv2.Verifier, len(ids))
	for _, id := range ids {
		if list.pinned[id] != nil {
			continue
		}
		list.pinned[id], err = nymv2.Open(ctx, id, loader)
		if err != nil {
			return nil, fmt.Errorf("load nym_auth system %q: %w", id, err)
		}
	}
	return list, nil
}

// Pinned enumerates the verifier handles to register at startup.
func (a *Allowlist) Pinned() iter.Seq2[string, *nymv2.Verifier] { return maps.All(a.pinned) }
