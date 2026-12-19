package authntokens

import (
	"github.com/ledatu/csar-core/caller"
	"testing"
	"time"
)

func TestV2DelegationBindingsCannotDowngrade(t *testing.T) {
	now := time.Now()
	ref := ResourceRef{Namespace: "workspace", ID: "north-branch"}
	req := DelegationRequestV2{Version: 2, Token: "opaque", Purpose: GrantResource, ProfileID: "reports", Audience: "https://reports.test", Scope: "reports:read", Namespace: ref.Namespace, Resource: &ref}
	id := &caller.Identity{Version: 1, CallerKind: caller.Agent, CallerID: "agent", OwnerSubject: "owner", EffectiveSubject: "owner", CredentialID: "grant", CredentialKind: caller.DelegationProof, Assurance: caller.Verified}
	out := DelegationResultV2{Version: 2, Active: true, Purpose: req.Purpose, ProfileID: req.ProfileID, ProfileRevision: 1, Audience: req.Audience, Scope: req.Scope, Namespace: req.Namespace, Resource: &ref, AuthorizedScope: &ScopeRef{Type: "tenant", ID: "workspace:north-branch"}, Identity: id, ExpiresAt: now.Add(time.Minute)}
	if err := out.ValidateFor(&req, now); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*DelegationResultV2){func(o *DelegationResultV2) { o.Version = 1 }, func(o *DelegationResultV2) { o.ProfileRevision = 0 }, func(o *DelegationResultV2) { o.ProfileID = "other" }, func(o *DelegationResultV2) { o.Namespace = "other" }, func(o *DelegationResultV2) { o.Resource = &ResourceRef{Namespace: "other", ID: ref.ID} }, func(o *DelegationResultV2) { o.AuthorizedScope = nil }, func(o *DelegationResultV2) { o.ExpiresAt = now }, func(o *DelegationResultV2) { o.DelegatedToken = "unexpected" }} {
		bad := out
		mutate(&bad)
		if bad.ValidateFor(&req, now) == nil {
			t.Fatal("v2 authority substitution accepted")
		}
	}
	req.Version = 1
	if req.Validate() == nil {
		t.Fatal("v1 accepted")
	}
	if IsDelegation(GrantResourceV2) || IsDelegationV2(GrantResource) {
		t.Fatal("modes silently alias")
	}
}

func TestDirectAccessResourceIsExplicitAndNeverAProof(t *testing.T) {
	now := time.Now()
	ref := ResourceRef{Namespace: "workspace", ID: "north"}
	in := DelegationRequestV2{Version: 2, Token: "access", Purpose: AccessResource, ProfileID: "reports", Audience: "https://reports.test", Scope: "reports:read", Namespace: ref.Namespace, Resource: &ref}
	id := &caller.Identity{Version: 1, CallerKind: caller.Application, CallerID: "app", OwnerSubject: "owner", EffectiveSubject: "owner", CredentialID: "grant", CredentialKind: caller.APIKey, Assurance: caller.Verified}
	out := DelegationResultV2{Version: 2, Active: true, Purpose: AccessResource, ProfileID: in.ProfileID, ProfileRevision: 1, Audience: in.Audience, Scope: in.Scope, Namespace: in.Namespace, Resource: &ref, AuthorizedScope: &ScopeRef{Type: "tenant", ID: "workspace:north"}, Identity: id, ExpiresAt: now.Add(time.Minute)}
	if err := out.ValidateFor(&in, now); err != nil {
		t.Fatal(err)
	}
	if IsDelegation(AccessResource) || !IsDelegationV2(AccessResourceV2) {
		t.Fatal("direct mode leaked into legacy protocol")
	}
	out.DelegatedToken = "proof"
	if out.ValidateFor(&in, now) == nil {
		t.Fatal("direct access minted proof")
	}
	out.DelegatedToken = ""
	id.CredentialKind = caller.DelegationProof
	if out.ValidateFor(&in, now) == nil {
		t.Fatal("proof accepted as reusable access")
	}
	id.CredentialKind = caller.APIKey
	in.Purpose = GrantResource
	out.Purpose = GrantResource
	if out.ValidateFor(&in, now) == nil {
		t.Fatal("access accepted in proof operation")
	}
}

func TestImportedAccessIsExplicit(t *testing.T) {
	now := time.Now()
	ref := ResourceRef{Namespace: "workspace", ID: "one"}
	in := DelegationRequestV2{Version: 2, Token: "old_key_value", ImportedPrefix: "old_key_", Purpose: AccessResource, ProfileID: "import", Audience: "https://reports.test", Scope: "reports:read", Namespace: ref.Namespace, Resource: &ref}
	id := &caller.Identity{Version: 1, CallerKind: caller.Unknown, Assurance: caller.Legacy, CredentialKind: caller.APIKey, CredentialID: "grant", OwnerSubject: "user", EffectiveSubject: "user"}
	out := DelegationResultV2{Version: 2, Active: true, Purpose: in.Purpose, ProfileID: in.ProfileID, ProfileRevision: 1, Audience: in.Audience, Scope: in.Scope, Namespace: in.Namespace, Resource: &ref, AuthorizedScope: &ScopeRef{Type: "tenant", ID: "workspace:one"}, Identity: id, ExpiresAt: now.Add(time.Hour)}
	if err := out.ValidateFor(&in, now); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"", "wrong_", "csar_v1_", "old", "_"} {
		bad := in
		bad.ImportedPrefix = prefix
		if out.ValidateFor(&bad, now) == nil {
			t.Fatal(prefix)
		}
	}
	for _, purpose := range []string{GrantExchange, GrantResource, GrantDiscovery} {
		bad := in
		bad.Purpose = purpose
		if bad.Validate() == nil {
			t.Fatal(purpose)
		}
	}
	id.CallerID = "fake"
	if out.ValidateFor(&in, now) == nil {
		t.Fatal("synthetic caller accepted")
	}
	id.CallerKind = caller.Application
	id.Assurance = caller.Verified
	if err := out.ValidateFor(&in, now); err != nil {
		t.Fatal(err)
	}
	id.CredentialKind = caller.OAuthAccess
	if out.ValidateFor(&in, now) == nil {
		t.Fatal("accepted OAuth")
	}
}
