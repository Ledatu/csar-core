package authnconfig

import (
	"strings"
	"testing"
)

const publicOAuthDeclaration = `  public_oauth:
    version: 1
    enabled: false
    dynamic_clients: true
    authorization_endpoint: https://gateway.example.test/oauth/authorize
    token_endpoint: https://gateway.example.test/oauth/token
    registration_endpoint: https://gateway.example.test/oauth/register
    profiles:
      - profile_id: reports
        resource_aliases: [https://reports.example.test/]
`

func TestPublicOAuthPolicyIsExplicitAndReceiverGated(t *testing.T) {
	body := credentialBase + credentialDeclaration + publicOAuthDeclaration
	cfg, err := LoadFromBytes([]byte(body))
	if err != nil || cfg.Credentials.PublicOAuth == nil || cfg.Credentials.PublicOAuth.Enabled {
		t.Fatal("disabled declaration", err)
	}
	common, declaration := credentialReceiverFixture()
	active := []byte(common + declaration + strings.Replace(publicOAuthDeclaration, "enabled: false", "enabled: true", 1))
	for _, load := range []func([]byte) (*Config, error){LoadFromBytes, LoadFromBytesWithCredentialReceiver, LoadFromBytesWithManualIssuance} {
		if _, err := load(active); err == nil {
			t.Fatal("old receiver activated public OAuth")
		}
	}
	if _, err := LoadFromBytesWithPublicOAuth(active); err != nil {
		t.Fatal("new receiver rejected", err)
	}
	for name, mutate := range map[string]func(string) string{
		"unknown":           func(s string) string { return s + "    quota_namespace: new-budget\n" },
		"version":           func(s string) string { return strings.Replace(s, "version: 1", "version: 2", 1) },
		"profile":           func(s string) string { return strings.Replace(s, "profile_id: reports", "profile_id: missing", 1) },
		"profile duplicate": func(s string) string { return s + "      - profile_id: reports\n" },
		"resource duplicate": func(s string) string {
			return strings.Replace(s, "resource_aliases: [https://reports.example.test/]", "resource_aliases: [https://reports.example.test]", 1)
		},
		"resource wildcard": func(s string) string {
			return strings.Replace(s, "resource_aliases: [https://reports.example.test/]", "resource_aliases: [https://*.example.test]", 1)
		},
		"endpoint insecure": func(s string) string {
			return strings.Replace(s, "https://gateway.example.test/oauth/token", "http://gateway.example.test/oauth/token", 1)
		},
		"endpoint duplicate": func(s string) string { return strings.Replace(s, "/oauth/token", "/oauth/authorize", 1) },
		"register missing": func(s string) string {
			return strings.Replace(s, "    registration_endpoint: https://gateway.example.test/oauth/register\n", "", 1)
		},
		"register while disabled":   func(s string) string { return strings.Replace(s, "dynamic_clients: true", "dynamic_clients: false", 1) },
		"activation without issuer": func(s string) string { return strings.Replace(s, "enabled: false", "enabled: true", 1) },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadFromBytes([]byte(credentialBase + credentialDeclaration + mutate(publicOAuthDeclaration))); err == nil {
				t.Fatal("unsafe public declaration accepted")
			}
		})
	}
}
func TestPublicOAuthResourceCannotSelectAnotherProfile(t *testing.T) {
	cfg, err := LoadFromBytes([]byte(credentialBase + credentialDeclaration + publicOAuthDeclaration))
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Credentials
	second := c.Profiles[0]
	second.ID = "other"
	second.Audience = "https://other.example.test"
	c.Profiles = append(c.Profiles, second)
	c.PublicOAuth.Profiles = append(c.PublicOAuth.Profiles, CredentialOAuthProfile{ProfileID: "other"})
	if err := c.validate(""); err != nil {
		t.Fatal("two applications rejected", err)
	}
	c.PublicOAuth.Profiles[1].ResourceAliases = []string{c.Profiles[0].Audience}
	if err := c.validate(""); err == nil {
		t.Fatal("resource could select two profile authorities")
	}
}

func TestPreRegisteredOAuthPolicy(t *testing.T) {
	entry := `    pre_registered_clients:
      - client_id: https://claude.ai/oauth/mcp-oauth-client-metadata
        client_name: Claude
        redirect_uris: [https://claude.ai/api/mcp/auth_callback]
        grant_types: [authorization_code, refresh_token]
        response_types: [code]
        token_endpoint_auth_method: none
`
	body := credentialBase + credentialDeclaration + publicOAuthDeclaration + entry
	if _, err := LoadFromBytes([]byte(body)); err != nil {
		t.Fatal("disabled policy cannot be declared", err)
	}
	for name, change := range map[string]func(string) string{
		"insecure identity": func(s string) string {
			return strings.Replace(s, "https://claude.ai/oauth/", "http://claude.ai/oauth/", 1)
		},
		"query identity": func(s string) string {
			return strings.Replace(s, "mcp-oauth-client-metadata", "mcp-oauth-client-metadata?secret=value", 1)
		},
		"wildcard callback": func(s string) string {
			return strings.Replace(s, "https://claude.ai/api/", "https://*.claude.ai/api/", 1)
		},
		"secret auth": func(s string) string {
			return strings.Replace(s, "token_endpoint_auth_method: none", "token_endpoint_auth_method: client_secret_basic", 1)
		},
		"unexpected grant": func(s string) string {
			return strings.Replace(s, "authorization_code, refresh_token", "authorization_code, client_credentials", 1)
		},
		"duplicate":    func(s string) string { return s + strings.TrimPrefix(entry, "    pre_registered_clients:\n") },
		"secret field": func(s string) string { return s + "        client_secret: secret\n" },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadFromBytes([]byte(credentialBase + credentialDeclaration + publicOAuthDeclaration + change(entry))); err == nil {
				t.Fatal("unsafe policy accepted")
			}
		})
	}
}

func TestPreRegisteredNativeCodexPolicy(t *testing.T) {
	entry := `    pre_registered_clients:
      - client_id: https://chatgpt.com/oauth/codex/client.json
        client_name: Codex
        application_type: native
        redirect_uris: [http://127.0.0.1/callback, http://localhost/callback]
        grant_types: [authorization_code, refresh_token]
        response_types: [code]
        token_endpoint_auth_method: none
`
	body := credentialBase + credentialDeclaration + publicOAuthDeclaration
	if _, err := LoadFromBytes([]byte(body + entry)); err != nil {
		t.Fatal(err)
	}
	for name, changed := range map[string]string{
		"web loopback":      strings.Replace(entry, "application_type: native", "application_type: web", 1),
		"implicit loopback": strings.Replace(entry, "        application_type: native\n", "", 1),
		"unknown type":      strings.Replace(entry, "application_type: native", "application_type: desktop", 1),
		"external HTTP":     strings.Replace(entry, "http://127.0.0.1/callback", "http://attacker.example/callback", 1),
		"lookalike host":    strings.Replace(entry, "http://localhost/callback", "http://localhost.attacker.example/callback", 1),
		"reserved query":    strings.Replace(entry, "http://localhost/callback", "http://localhost/callback?code=bad", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadFromBytes([]byte(body + changed)); err == nil {
				t.Fatal("unsafe native registration accepted")
			}
		})
	}
}
