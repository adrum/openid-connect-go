package oidc

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.laravel.com/auth/social"
	"go.laravel.com/config"
	"go.laravel.com/session"
)

// DefaultScopes are what every login asks for, which return the standard
// profile claims.
var DefaultScopes = []string{"openid", "email", "profile"}

// Config is the package's settings. Register reads them from the
// environment, then hands them to each function given to [New]:
//
//	oidc.New(func(cfg *oidc.Config) {
//		cfg.Providers["okta"] = oidc.ProviderConfig{
//			Issuer:   "https://example.okta.com",
//			ClientID: os.Getenv("OKTA_CLIENT_ID"),
//		}
//	})
type Config struct {
	// Providers are the OpenID Connect providers, by the name social login
	// and this package know each by. OIDC_PROVIDERS names them, separated by
	// commas, and each reads its settings from variables named after it: the
	// provider acme-id reads ACME_ID_ISSUER, ACME_ID_CLIENT_ID, and so on.
	Providers map[social.Provider]ProviderConfig

	// Leeway is how far a provider's clock may drift from the application's
	// when checking a token's iat, exp, nbf, and auth_time. OIDC_LEEWAY sets
	// it in seconds, 60 unless set.
	Leeway time.Duration
	// DiscoveryTTL is how long a discovery document is used before it's
	// fetched again, an hour unless changed. A tick also refreshes every
	// provider's document this often in server processes and queue workers.
	DiscoveryTTL time.Duration
	// KeysRefetchInterval is how soon after fetching a provider's keys a
	// token signed by a key they lack may fetch them again, 30 seconds unless
	// changed. Providers rotate their keys, but a burst of forged tokens with
	// made-up key IDs shouldn't make every request fetch them.
	KeysRefetchInterval time.Duration
	// LogoutTokenMaxAge is how old a back-channel logout token may be, by its
	// iat, ten minutes unless changed. A token's jti is remembered at least
	// this long (plus twice the leeway), so a token can't be replayed once
	// its jti is forgotten.
	LogoutTokenMaxAge time.Duration
	// DiscoveryTimeout bounds the discovery that Register runs for each
	// provider it adds to social login, 10 seconds unless changed.
	DiscoveryTimeout time.Duration

	// HTTPClient sends the requests to the providers. When nil, a client
	// with a 15-second timeout is used.
	HTTPClient *http.Client
	// SessionStore is where back-channel logout destroys sessions. When nil,
	// it's the store of the StartSession middleware in the web group when
	// the package registers, which is SESSION_DRIVER's. Set it when the
	// application replaces StartSession with one of its own.
	SessionStore session.Store
}

// ProviderConfig is one OpenID Connect provider.
type ProviderConfig struct {
	// Issuer is the issuer identifier, such as https://id.example.com.
	// Discovery reads {Issuer}/.well-known/openid-configuration, and the
	// document's issuer must equal Issuer exactly. {PROVIDER}_ISSUER sets it.
	Issuer string
	// ClientID is the client's ID at the provider. While it's empty, logins
	// fail with social.ErrNotConfigured. {PROVIDER}_CLIENT_ID sets it.
	ClientID string
	// ClientSecret is the client's secret, empty for a public client that
	// relies on PKCE alone. {PROVIDER}_CLIENT_SECRET sets it.
	ClientSecret string
	// RedirectURI is the callback URL registered with the provider. A path
	// resolves against APP_URL. When empty, it's /auth/{provider}/callback,
	// as for social login. {PROVIDER}_REDIRECT_URI sets it.
	RedirectURI string
	// Scopes are asked for on every login besides openid, email, and
	// profile, such as roles. {PROVIDER}_SCOPES sets them, separated by
	// spaces or commas.
	Scopes []string
	// SkipUserInfo leaves out the user info endpoint, so the profile holds
	// only the ID token's claims. {PROVIDER}_USER_INFO=false sets it.
	SkipUserInfo bool
	// PostLogoutRedirectURI is where the provider sends the browser after
	// [Logout], unless the logout names another place. A path resolves
	// against APP_URL, and the URL must be registered with the provider.
	// {PROVIDER}_POST_LOGOUT_REDIRECT_URI sets it.
	PostLogoutRedirectURI string
	// TokenAuthMethod is how the client authenticates at the token
	// endpoint: client_secret_basic or client_secret_post. When empty, the
	// first of those the provider advertises is used, preferring basic.
	// {PROVIDER}_TOKEN_AUTH_METHOD sets it.
	TokenAuthMethod string
	// PublicKey is a PEM public key or certificate that verifies the
	// provider's tokens instead of the keys at its jwks_uri, for providers
	// that publish none. {PROVIDER}_PUBLIC_KEY sets it; "\n" may be written
	// out.
	PublicKey string
	// SkipSocialProvider leaves the provider out of social login, so
	// social.Redirect and social.User don't know it and Register doesn't
	// discover it at startup. {PROVIDER}_SOCIAL_PROVIDER=false sets it.
	SkipSocialProvider bool
}

// scopes returns the scopes every login asks for, the defaults first.
func (p ProviderConfig) scopes() []string {
	scopes := slices.Clone(DefaultScopes)
	for _, scope := range p.Scopes {
		if scope != "" && !slices.Contains(scopes, scope) {
			scopes = append(scopes, scope)
		}
	}

	return scopes
}

// providerName is what a provider's name may hold, since it's a path
// segment and an environment variable prefix.
var providerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

// configFromEnv reads the settings from the environment.
func configFromEnv(env *config.Env) (Config, error) {
	cfg := Config{
		Providers:           map[social.Provider]ProviderConfig{},
		Leeway:              time.Duration(env.Int("OIDC_LEEWAY", 60)) * time.Second,
		DiscoveryTTL:        time.Hour,
		KeysRefetchInterval: 30 * time.Second,
		LogoutTokenMaxAge:   10 * time.Minute,
		DiscoveryTimeout:    10 * time.Second,
	}

	for _, name := range splitList(env.String("OIDC_PROVIDERS", "")) {
		if !providerName.MatchString(name) {
			return cfg, fmt.Errorf("OIDC_PROVIDERS names %q, which isn't a provider name: use letters, digits, dashes, and underscores", name)
		}
		prefix := envPrefix(name)
		issuer := env.String(prefix+"_ISSUER", "")
		if issuer == "" {
			return cfg, fmt.Errorf("set %s_ISSUER to log in with the %s OpenID Connect provider, or remove it from OIDC_PROVIDERS", prefix, name)
		}
		cfg.Providers[social.Provider(name)] = ProviderConfig{
			Issuer:                issuer,
			ClientID:              env.String(prefix+"_CLIENT_ID", ""),
			ClientSecret:          env.String(prefix+"_CLIENT_SECRET", ""),
			RedirectURI:           env.String(prefix+"_REDIRECT_URI", ""),
			Scopes:                splitList(env.String(prefix+"_SCOPES", "")),
			SkipUserInfo:          !env.Bool(prefix+"_USER_INFO", true),
			PostLogoutRedirectURI: env.String(prefix+"_POST_LOGOUT_REDIRECT_URI", ""),
			TokenAuthMethod:       env.String(prefix+"_TOKEN_AUTH_METHOD", ""),
			PublicKey:             env.String(prefix+"_PUBLIC_KEY", ""),
			SkipSocialProvider:    !env.Bool(prefix+"_SOCIAL_PROVIDER", true),
		}
	}

	return cfg, nil
}

// validate checks the settings once the application has changed them.
func (c *Config) validate() error {
	for name, provider := range c.Providers {
		switch {
		case !providerName.MatchString(string(name)):
			return fmt.Errorf("the provider name %q isn't a name: use letters, digits, dashes, and underscores", name)
		case name == social.Google || name == social.GitHub || name == social.Microsoft:
			return fmt.Errorf("the provider name %s is Laravel's: give the OpenID Connect provider a name of its own", name)
		case provider.Issuer == "":
			return fmt.Errorf("the %s provider has no Issuer: set %s_ISSUER", name, envPrefix(string(name)))
		case provider.TokenAuthMethod != "" && provider.TokenAuthMethod != "client_secret_basic" && provider.TokenAuthMethod != "client_secret_post":
			return fmt.Errorf("the %s provider's token auth method is %q: use client_secret_basic or client_secret_post", name, provider.TokenAuthMethod)
		}
		if provider.PublicKey != "" {
			if _, err := parsePublicKey(provider.PublicKey); err != nil {
				return fmt.Errorf("the %s provider's public key %v", name, err)
			}
		}
	}

	return nil
}

// envPrefix is the prefix of a provider's variables: acme-id reads
// ACME_ID_*.
func envPrefix(name string) string {
	return strings.ReplaceAll(strings.ToUpper(name), "-", "_")
}

// splitList splits a list separated by commas or spaces.
func splitList(value string) []string {
	return strings.FieldsFunc(value, func(c rune) bool { return c == ',' || c == ' ' })
}
