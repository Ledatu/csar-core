package authntokens

import (
	"net/url"
	"testing"
)

func TestOAuthRedirectSyntax(t *testing.T) {
	for _, raw := range []string{"https://app.example/callback", "http://127.0.0.1/callback", "http://127.0.0.1:49152/callback", "http://localhost/callback", "http://localhost:49152/callback", "http://[::1]:49152/callback", "https://app.example/callback?tenant=example"} {
		if !ValidOAuthRedirect(raw) {
			t.Errorf("valid callback rejected: %s", raw)
		}
	}
	for _, raw := range []string{"http://app.example/callback", "http://127.0.0.1.evil.example/callback", "http://127.0.0.2/callback", "http://2130706433/callback", "http://localhost.:49152/callback", "http://127.0.0.1:0/callback", "http://127.0.0.1:65536/callback", "http://localhost:/callback", "http://user@localhost/callback", "https://*.example/callback", "https://app.example/callback#fragment", "https://app.example/callback?code=bad", "https://app.example/callback?state=bad", "https://app.example/callback?x=a&x=b", "https://app.example/callback?x=%zz"} {
		if ValidOAuthRedirect(raw) {
			t.Errorf("unsafe callback accepted: %s", raw)
		}
	}
	if !UniqueOAuthParameters(url.Values{"a": {"1"}}) || UniqueOAuthParameters(url.Values{"a": {"1", "2"}}) || UniqueOAuthParameters(url.Values{"a": nil}) {
		t.Fatal("ambiguous parameter acceptance")
	}
}
