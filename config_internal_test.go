package oidc

import (
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/auth/social"
	"go.laravel.com/config"
)

func TestProvidersReadTheirSettingsFromVariablesNamedAfterThem(t *testing.T) {
	cfg, err := configFromEnv(config.NewEnv(map[string]string{
		"OIDC_PROVIDERS":                   "acme-id, okta",
		"OIDC_LEEWAY":                      "30",
		"ACME_ID_ISSUER":                   "https://id.example.com",
		"ACME_ID_CLIENT_ID":                "acme-client",
		"ACME_ID_CLIENT_SECRET":            "acme-secret",
		"ACME_ID_REDIRECT_URI":             "/login/acme",
		"ACME_ID_SCOPES":                   "roles, openid groups",
		"ACME_ID_POST_LOGOUT_REDIRECT_URI": "/goodbye",
		"ACME_ID_TOKEN_AUTH_METHOD":        "client_secret_post",
		"OKTA_ISSUER":                      "https://example.okta.com",
		"OKTA_USER_INFO":                   "false",
		"OKTA_SOCIAL_PROVIDER":             "false",
	}))
	if err != nil {
		t.Fatal(err)
	}

	acme := cfg.Providers["acme-id"]
	if acme.Issuer != "https://id.example.com" || acme.ClientID != "acme-client" || acme.ClientSecret != "acme-secret" ||
		acme.RedirectURI != "/login/acme" || acme.PostLogoutRedirectURI != "/goodbye" || acme.TokenAuthMethod != "client_secret_post" ||
		acme.SkipUserInfo || acme.SkipSocialProvider {
		t.Fatalf("acme-id is %+v", acme)
	}
	if got := acme.scopes(); !slices.Equal(got, []string{"openid", "email", "profile", "roles", "groups"}) {
		t.Fatalf("acme-id's scopes are %v", got)
	}
	if okta := cfg.Providers["okta"]; !okta.SkipUserInfo || !okta.SkipSocialProvider {
		t.Fatalf("okta is %+v", okta)
	}
	if cfg.Leeway != 30*time.Second || cfg.DiscoveryTTL != time.Hour || cfg.KeysRefetchInterval != 30*time.Second || cfg.LogoutTokenMaxAge != 10*time.Minute {
		t.Fatalf("the settings are %+v", cfg)
	}
}

func TestAProviderWithoutAnIssuerStopsTheApplication(t *testing.T) {
	_, err := configFromEnv(config.NewEnv(map[string]string{"OIDC_PROVIDERS": "acme"}))
	if err == nil || !strings.Contains(err.Error(), "set ACME_ISSUER") {
		t.Fatalf("the error is %v", err)
	}
	_, err = configFromEnv(config.NewEnv(map[string]string{"OIDC_PROVIDERS": "ac/me"}))
	if err == nil || !strings.Contains(err.Error(), "isn't a provider name") {
		t.Fatalf("the error is %v", err)
	}
}

func TestInvalidSettingsStopTheApplication(t *testing.T) {
	for name, test := range map[string]struct {
		name     social.Provider
		provider ProviderConfig
		reason   string
	}{
		"a name with a slash":  {"ac/me", ProviderConfig{Issuer: "https://id.test"}, "isn't a name"},
		"Laravel's name":       {social.Google, ProviderConfig{Issuer: "https://id.test"}, "is Laravel's"},
		"no issuer":            {"acme", ProviderConfig{}, "has no Issuer"},
		"another auth method":  {"acme", ProviderConfig{Issuer: "https://id.test", TokenAuthMethod: "private_key_jwt"}, "token auth method"},
		"a public key not PEM": {"acme", ProviderConfig{Issuer: "https://id.test", PublicKey: "secret"}, "public key"},
	} {
		cfg := Config{Providers: map[social.Provider]ProviderConfig{test.name: test.provider}}
		if err := cfg.validate(); err == nil || !strings.Contains(err.Error(), test.reason) {
			t.Errorf("%s: the error is %v", name, err)
		}
	}
}

func TestZeroSettingsGetDefaults(t *testing.T) {
	cfg := Config{Leeway: -time.Second}
	cfg.defaults()
	if cfg.Providers == nil || cfg.DiscoveryTTL != time.Hour || cfg.DiscoveryTimeout != 10*time.Second || cfg.LogoutTokenMaxAge != 10*time.Minute || cfg.Leeway != 0 {
		t.Fatalf("the settings are %+v", cfg)
	}
}
