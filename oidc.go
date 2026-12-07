// Package oidc is an OpenID Connect client (relying party) for Laravel for
// Go's social login: discovery and verified ID tokens.
//
// Name your providers in OIDC_PROVIDERS, and give each its issuer and client
// in variables named after it:
//
//	OIDC_PROVIDERS=acme
//	ACME_ISSUER=https://id.example.com
//	ACME_CLIENT_ID=...
//	ACME_CLIENT_SECRET=...
//
// Install the package in bootstrap/app.go:
//
//	Packages: []laravel.Package{oidc.New()},
//
// Then log users in with [Redirect] and [User], which work like
// social.Redirect and social.User but also verify the provider's ID token:
// its signature against the provider's keys, its issuer, audience, lifetime,
// and nonce.
//
//	route.Get("/auth/{provider}/redirect", func(r *web.Request) *web.Response {
//		return oidc.Redirect(r, social.Provider(r.PathValue("provider")))
//	})
//	route.Get("/auth/{provider}/callback", func(r *web.Request) *web.Response {
//		profile, err := oidc.User(r, social.Provider(r.PathValue("provider")))
//		if err != nil {
//			return web.Fail(err)
//		}
//		// Find or create the user by profile.Provider and profile.ID, then
//		// sign them in with auth.Login.
//	})
package oidc

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth/social"
	"go.laravel.com/web"
)

// OpenIDConnect is the package. [New] returns it.
type OpenIDConnect struct {
	configure []func(cfg *Config)
}

// New returns the package. Each configure function changes the settings
// read from the environment.
func New(configure ...func(cfg *Config)) *OpenIDConnect {
	return &OpenIDConnect{configure: configure}
}

// From returns the OpenID Connect providers that ctx's application
// installed. It panics when the application didn't install the package.
func From(ctx context.Context) *Issuers {
	return laravel.ServicesOf[*Issuers](ctx)
}

// Register installs the package: its providers, and a tick named
// oidc:discover that refreshes discovery.
func (o *OpenIDConnect) Register(app *laravel.Registrar) error {
	cfg, err := configFromEnv(app.Env())
	if err != nil {
		return err
	}
	for _, change := range o.configure {
		change(&cfg)
	}
	cfg.defaults()
	if err := cfg.validate(); err != nil {
		return err
	}

	issuers := &Issuers{config: cfg, issuers: map[social.Provider]*Issuer{}}
	for name, provider := range cfg.Providers {
		issuers.issuers[name] = newIssuer(name, provider, &issuers.config)
	}
	app.Services(issuers)

	if len(issuers.issuers) > 0 {
		app.Ticks(laravel.Tick{
			Name:        "oidc:discover",
			Every:       cfg.DiscoveryTTL,
			Jitter:      min(5*time.Minute, cfg.DiscoveryTTL/10),
			Immediately: true,
			Run:         issuers.refresh,
		})
	}

	return nil
}

// defaults fills in the settings an application left at their zero value.
func (c *Config) defaults() {
	if c.Providers == nil {
		c.Providers = map[social.Provider]ProviderConfig{}
	}
	if c.DiscoveryTTL <= 0 {
		c.DiscoveryTTL = time.Hour
	}
	c.Leeway = max(c.Leeway, 0)
	c.KeysRefetchInterval = max(c.KeysRefetchInterval, 0)
}

// issuerOf returns the provider named name, or an HTTP 404 error.
func issuerOf(ctx context.Context, name social.Provider) (*Issuer, error) {
	issuer, ok := From(ctx).Get(name)
	if !ok {
		return nil, &web.Error{Status: http.StatusNotFound}
	}

	return issuer, nil
}

// configured returns social.ErrNotConfigured, with a warning saying what to
// set, while the provider has no client ID.
func (i *Issuer) configured(ctx context.Context) error {
	if i.config.ClientID != "" {
		return nil
	}
	slog.WarnContext(ctx, fmt.Sprintf("oidc: set %s_CLIENT_ID to log in with the %s provider", envPrefix(string(i.name)), i.name))

	return social.ErrNotConfigured
}

var _ laravel.Package = (*OpenIDConnect)(nil)
