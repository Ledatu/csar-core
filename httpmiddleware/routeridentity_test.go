package httpmiddleware

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ledatu/csar-core/authntokens"
	"github.com/ledatu/csar-core/caller"
	"github.com/ledatu/csar-core/gatewayctx"
)

func routerIdentityRequest(t *testing.T) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/owner", nil)
	peer := &x509.Certificate{Raw: []byte("router certificate"), Subject: pkix.Name{CommonName: "dedicated-router"}}
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{peer}, VerifiedChains: [][]*x509.Certificate{{peer}}}
	r.Header.Set(gatewayctx.HeaderSubject, "svc:reporting")
	r.Header.Set(gatewayctx.HeaderTenant, "marketplace:cabinet")
	r.Header.Set(gatewayctx.HeaderAuthzResult, "allow")
	r.Header.Set(gatewayctx.HeaderAuthzScope, "tenant")
	if err := gatewayctx.SetCaller(r.Header, &caller.Identity{Version: caller.Version, CallerKind: caller.Service, CallerID: "svc:reporting", EffectiveSubject: "svc:reporting", CredentialKind: caller.STS, Assurance: caller.Verified}); err != nil {
		t.Fatal(err)
	}
	if err := gatewayctx.SetOrigin(r.Header, &gatewayctx.Origin{Account: &authntokens.AccountBinding{Kind: "credential", ProfileID: "test-profile", ProfileRevision: 1, Audience: "https://api.example.test"}, Caller: &caller.Identity{Version: caller.Version, CallerKind: caller.Agent, CallerID: "agent:reporting", OwnerSubject: "user:owner", EffectiveSubject: "user:owner", CredentialKind: caller.APIKey, CredentialID: "key:owner", Assurance: caller.Verified}, OperationID: "164739bf-c0fd-483e-abdd-a40a47f12d44", ParentOperationID: "f3749ab9-b91c-41ce-a0c6-4bdf98dfe27c", ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestVerifiedRouterIdentityChecksTransportAndAssertions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
	}{
		{"plain HTTP", func(r *http.Request) { r.TLS = nil }},
		{"unverified peer", func(r *http.Request) { r.TLS.VerifiedChains = nil }},
		{"empty chain", func(r *http.Request) { r.TLS.VerifiedChains = [][]*x509.Certificate{{}} }},
		{"missing peer", func(r *http.Request) { r.TLS.PeerCertificates = nil }},
		{"nil peer", func(r *http.Request) { r.TLS.PeerCertificates[0] = nil }},
		{"wrong peer", func(r *http.Request) { r.TLS.PeerCertificates[0].Subject.CommonName = "another-service" }},
		{"unmatched verified leaf", func(r *http.Request) {
			r.TLS.VerifiedChains = [][]*x509.Certificate{{{Raw: []byte("different certificate")}}}
		}},
		{"missing subject", func(r *http.Request) { r.Header.Del(gatewayctx.HeaderSubject) }},
		{"blank subject", func(r *http.Request) { r.Header.Set(gatewayctx.HeaderSubject, " ") }},
		{"malformed caller", func(r *http.Request) { r.Header.Set(gatewayctx.HeaderCaller, "private-malformed-assertion") }},
		{"mismatched caller", func(r *http.Request) { r.Header.Set(gatewayctx.HeaderSubject, "another-service") }},
		{"malformed origin", func(r *http.Request) { r.Header.Set(gatewayctx.HeaderOriginCaller, "private-malformed-assertion") }},
		{"incomplete origin", func(r *http.Request) { r.Header.Del(gatewayctx.HeaderOperationID) }},
		{"invalid origin clock", func(r *http.Request) { r.Header.Set(gatewayctx.HeaderOriginExpiresAt, "not-a-clock") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := routerIdentityRequest(t)
			// A previously parsed context must not hide a changed assertion.
			prior, err := gatewayctx.FromRequestChecked(r)
			if err != nil {
				t.Fatal(err)
			}
			r = r.WithContext(gatewayctx.NewContext(r.Context(), &prior))
			tc.change(r)
			id, err := VerifiedRouterIdentity(r, "dedicated-router")
			if !errors.Is(err, ErrUntrustedRouterIdentity) || id.Subject != "" || id.Caller != nil || id.Origin != nil || strings.Contains(err.Error(), "private") {
				t.Fatal("untrusted or malformed identity returned", id, err)
			}
		})
	}
	for _, cn := range []string{"", " dedicated-router", "dedicated-router ", "different-router"} {
		if _, err := VerifiedRouterIdentity(routerIdentityRequest(t), cn); !errors.Is(err, ErrUntrustedRouterIdentity) {
			t.Fatal("invalid router configuration accepted")
		}
	}
	if _, err := VerifiedRouterIdentity(nil, "dedicated-router"); !errors.Is(err, ErrUntrustedRouterIdentity) {
		t.Fatal("nil request accepted")
	}
}

func TestVerifiedRouterIdentityRejectsDuplicateReservedAssertions(t *testing.T) {
	for _, header := range gatewayctx.TrustedHeaders {
		for _, alias := range []bool{false, true} {
			t.Run(header+map[bool]string{true: "/case-alias", false: "/multiple-values"}[alias], func(t *testing.T) {
				r := routerIdentityRequest(t)
				if header == gatewayctx.HeaderCredentialID {
					if err := gatewayctx.SetCaller(r.Header, nil); err != nil {
						t.Fatal(err)
					}
				}
				if r.Header.Get(header) == "" {
					r.Header.Set(header, "assertion")
				}
				if _, err := gatewayctx.FromRequestChecked(r); err != nil {
					t.Fatal("invalid single assertion fixture", err)
				}
				if alias {
					r.Header[strings.ToLower(header)] = []string{r.Header.Get(header)}
				} else {
					r.Header.Add(header, r.Header.Get(header))
				}
				if _, err := VerifiedRouterIdentity(r, "dedicated-router"); !errors.Is(err, ErrUntrustedRouterIdentity) {
					t.Fatal("ambiguous assertion accepted")
				}
			})
		}
	}
}

func TestVerifiedRouterIdentityPreservesOwnerPolicyAndDoesNotMutate(t *testing.T) {
	for _, scope := range []string{"tenant", "platform"} {
		r := routerIdentityRequest(t)
		r.Header.Set(gatewayctx.HeaderAuthzScope, scope)
		before := r.Header.Clone()
		id, err := VerifiedRouterIdentity(r, "dedicated-router")
		if err != nil || id.Subject != "svc:reporting" || id.Tenant != "marketplace:cabinet" || id.AuthzResult != "allow" || !slices.Equal(id.AuthzScopes, []string{scope}) || id.Caller == nil || id.Origin == nil || id.Origin.Caller.CallerID != "agent:reporting" {
			t.Fatal(id, err)
		}
		for name, values := range before {
			if !slices.Equal(values, r.Header[name]) {
				t.Fatal("helper mutated request assertions")
			}
		}
	}
	// Decision and tenant admission remain the caller's responsibility.
	r := routerIdentityRequest(t)
	r.Header.Set(gatewayctx.HeaderAuthzResult, "deny")
	r.Header.Del(gatewayctx.HeaderTenant)
	r.Header.Del(gatewayctx.HeaderAuthzScope)
	id, err := VerifiedRouterIdentity(r, "dedicated-router")
	if err != nil || id.AuthzResult != "deny" || id.Tenant != "" {
		t.Fatal("source trust became a permission decision", id, err)
	}
}

func TestVerifiedRouterPeerDoesNotRequireAssertions(t *testing.T) {
	const cn = "dedicated-router"
	r := routerIdentityRequest(t)
	r.Header = nil
	if !VerifiedRouterPeer(r, cn) {
		t.Fatal("valid STS peer rejected")
	}
	if _, err := VerifiedRouterIdentity(r, cn); err == nil {
		t.Fatal("missing subject accepted")
	}
	if VerifiedRouterPeer(nil, cn) || VerifiedRouterPeer(r, "") || VerifiedRouterPeer(r, " "+cn) || VerifiedRouterPeer(r, "other") {
		t.Fatal("invalid peer accepted")
	}
	r.TLS.VerifiedChains = [][]*x509.Certificate{nil, {nil}, {{Raw: []byte("another")}}}
	if VerifiedRouterPeer(r, cn) {
		t.Fatal("wrong verified leaf")
	}
	r.TLS.PeerCertificates[0] = nil
	if VerifiedRouterPeer(r, cn) {
		t.Fatal("nil peer")
	}
}
