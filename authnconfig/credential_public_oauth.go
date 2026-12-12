package authnconfig

import (
	"fmt"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ledatu/csar-core/authntokens"
	"github.com/ledatu/csar-core/caller"
)

// CredentialPublicOAuth exposes the existing generic issuer to public clients.
// URLs and profile aliases are deployment data; admission counters are shared
// protected implementation identities and cannot be reset through configuration.
type CredentialPublicOAuth struct {
	Version               int                      `yaml:"version"`
	Enabled               bool                     `yaml:"enabled"`
	DynamicClients        bool                     `yaml:"dynamic_clients"`
	AuthorizationEndpoint string                   `yaml:"authorization_endpoint"`
	TokenEndpoint         string                   `yaml:"token_endpoint"`
	RegistrationEndpoint  string                   `yaml:"registration_endpoint,omitempty"`
	Profiles              []CredentialOAuthProfile `yaml:"profiles"`
	PreRegisteredClients  []CredentialOAuthClient  `yaml:"pre_registered_clients,omitempty"`
}

// CredentialOAuthClient is an operator-reviewed exact public-client registration.
// This is admission metadata, never a cabinet permission or an identity proof.
type CredentialOAuthClient struct {
	ApplicationType string   `yaml:"application_type,omitempty" json:"application_type,omitempty"`
	ClientID        string   `yaml:"client_id" json:"client_id"`
	ClientName      string   `yaml:"client_name" json:"client_name"`
	RedirectURIs    []string `yaml:"redirect_uris" json:"redirect_uris"`
	GrantTypes      []string `yaml:"grant_types" json:"grant_types"`
	ResponseTypes   []string `yaml:"response_types" json:"response_types"`
	AuthMethod      string   `yaml:"token_endpoint_auth_method" json:"token_endpoint_auth_method"`
}

type CredentialOAuthProfile struct {
	ProfileID       string   `yaml:"profile_id"`
	ResourceAliases []string `yaml:"resource_aliases,omitempty"`
}

func (c *CredentialConfig) validatePublicOAuth(profiles map[string]bool) error {
	p := c.PublicOAuth
	if p == nil {
		return nil
	}
	if p.Version != 1 || p.Enabled && !c.Enabled || !authntokens.ValidAudience(p.AuthorizationEndpoint) || !authntokens.ValidAudience(p.TokenEndpoint) || p.AuthorizationEndpoint == p.TokenEndpoint || p.DynamicClients && (!authntokens.ValidAudience(p.RegistrationEndpoint) || p.RegistrationEndpoint == p.AuthorizationEndpoint || p.RegistrationEndpoint == p.TokenEndpoint) || !p.DynamicClients && p.RegistrationEndpoint != "" || len(p.Profiles) < 1 || len(p.Profiles) > len(profiles) {
		return fmt.Errorf("credentials: invalid public OAuth policy")
	}
	if len(p.PreRegisteredClients) > 16 {
		return fmt.Errorf("credentials: too many pre-registered OAuth clients")
	}
	clients := map[string]bool{}
	for i := range p.PreRegisteredClients {
		c := &p.PreRegisteredClients[i]
		u, err := url.Parse(c.ClientID)
		if err != nil || !caller.ValidClientID(c.ClientID) || !strings.HasPrefix(c.ClientID, "https://") || u.Path == "" || u.Path == "/" || clients[c.ClientID] || !utf8.ValidString(c.ClientName) || utf8.RuneCountInString(strings.TrimSpace(c.ClientName)) < 1 || utf8.RuneCountInString(strings.TrimSpace(c.ClientName)) > 80 || strings.IndexFunc(c.ClientName, unicode.IsControl) >= 0 || len(c.RedirectURIs) == 0 || len(c.RedirectURIs) > 8 || c.AuthMethod != "none" {
			return fmt.Errorf("credentials: invalid pre-registered OAuth client")
		}
		clients[c.ClientID] = true
		if c.ApplicationType != "" && c.ApplicationType != "web" && c.ApplicationType != "native" {
			return fmt.Errorf("credentials: invalid pre-registered OAuth application type")
		}
		redirects := map[string]bool{}
		for _, value := range c.RedirectURIs {
			valid := authntokens.ValidAudience(value)
			if c.ApplicationType == "native" {
				valid = len(value) <= 2048 && authntokens.ValidOAuthRedirect(value)
			}
			if !valid || redirects[value] {
				return fmt.Errorf("credentials: invalid pre-registered OAuth redirect")
			}
			redirects[value] = true
		}
		if len(c.ResponseTypes) != 1 || c.ResponseTypes[0] != "code" || len(c.GrantTypes) < 1 || len(c.GrantTypes) > 2 {
			return fmt.Errorf("credentials: invalid pre-registered OAuth capabilities")
		}
		grants := map[string]bool{}
		for _, value := range c.GrantTypes {
			if (value != "authorization_code" && value != "refresh_token") || grants[value] {
				return fmt.Errorf("credentials: invalid pre-registered OAuth grant")
			}
			grants[value] = true
		}
		if !grants["authorization_code"] {
			return fmt.Errorf("credentials: missing pre-registered authorization code grant")
		}
	}
	seen := map[string]bool{}
	resources := map[string]bool{}
	for _, binding := range p.Profiles {
		if !profiles[binding.ProfileID] || seen[binding.ProfileID] || len(binding.ResourceAliases) > 8 {
			return fmt.Errorf("credentials: invalid public OAuth profile")
		}
		seen[binding.ProfileID] = true
		var audience string
		for i := range c.Profiles {
			profile := &c.Profiles[i]
			if profile.ID == binding.ProfileID {
				audience = profile.Audience
			}
		}
		for _, value := range append([]string{audience}, binding.ResourceAliases...) {
			if !authntokens.ValidAudience(value) || resources[value] {
				return fmt.Errorf("credentials: ambiguous public OAuth resource")
			}
			resources[value] = true
		}
	}
	return nil
}
