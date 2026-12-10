package httpmiddleware

import (
	"errors"
	"net/http"
	"strings"

	"github.com/ledatu/csar-core/gatewayctx"
)

// ErrUntrustedRouterIdentity intentionally omits request assertions and certificate
// details. Callers must not expose malformed identity metadata in HTTP errors.
var ErrUntrustedRouterIdentity = errors.New("verified router identity required")

// VerifiedRouterIdentity parses gateway assertions only from the explicitly
// configured, verified mTLS router peer. It rejects ambiguous reserved headers and
// malformed caller/origin envelopes without falling back to an earlier context.
// This opt-in helper does not authorize requests: owners retain tenant, subject
// kind, current decision and scope policy. TLS configuration owns the trusted CA.
func VerifiedRouterIdentity(r *http.Request, expectedCN string) (gatewayctx.Identity, error) {
	if r == nil || expectedCN == "" || strings.TrimSpace(expectedCN) != expectedCN || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0] == nil {
		return gatewayctx.Identity{}, ErrUntrustedRouterIdentity
	}
	peer := r.TLS.PeerCertificates[0]
	if peer.Subject.CommonName != expectedCN {
		return gatewayctx.Identity{}, ErrUntrustedRouterIdentity
	}
	verified := false
	for _, chain := range r.TLS.VerifiedChains {
		if len(chain) > 0 && chain[0] != nil && chain[0].Equal(peer) {
			verified = true
			break
		}
	}
	if !verified {
		return gatewayctx.Identity{}, ErrUntrustedRouterIdentity
	}
	counts := make(map[string]int)
	for name, values := range r.Header {
		key := strings.ToLower(name)
		if strings.HasPrefix(key, "x-gateway-") {
			counts[key] += len(values)
			if counts[key] > 1 {
				return gatewayctx.Identity{}, ErrUntrustedRouterIdentity
			}
		}
	}
	id, err := gatewayctx.FromRequestChecked(r)
	if err != nil || strings.TrimSpace(id.Subject) == "" {
		return gatewayctx.Identity{}, ErrUntrustedRouterIdentity
	}
	return id, nil
}
