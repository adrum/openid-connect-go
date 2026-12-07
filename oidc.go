// Package oidc is an OpenID Connect client (relying party) for Laravel for
// Go's social login: discovery, verified ID tokens, RP-initiated logout, and
// back-channel logout.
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
//
// Each provider with a client ID is also added to social login, so
// social.Redirect, social.User, and social.Fake work for it too. That path
// reads the profile from the user info endpoint and doesn't check an ID
// token, since social login doesn't hand one to its providers.
//
// [Logout] sends the browser to the provider's end session endpoint, and the
// package's POST /auth/{provider}/backchannel-logout route ends the local
// sessions of a user who logged out at the provider, then dispatches
// [BackchannelLogout].
package oidc

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth/social"
	"go.laravel.com/config"
	"go.laravel.com/middleware"
	"go.laravel.com/routing"
	"go.laravel.com/session"
	"go.laravel.com/web"
)

// OpenIDConnect is the package. [New] returns it.
type OpenIDConnect struct {
	configure []func(cfg *Config)

	// booted keeps what Register's discovery found at each issuer, since
	// Laravel may call Register more than once and each call must register
	// the same social providers without asking the issuer again.
	mu     sync.Mutex
	booted map[string]bootDiscovery
}

type bootDiscovery struct {
	metadata *Metadata
	err      error
}

// New returns the package. Each configure function changes the settings
// read from the environment.
func New(configure ...func(cfg *Config)) *OpenIDConnect {
	return &OpenIDConnect{configure: configure, booted: map[string]bootDiscovery{}}
}

// From returns the OpenID Connect providers that ctx's application
// installed. It panics when the application didn't install the package.
func From(ctx context.Context) *Issuers {
	return laravel.ServicesOf[*Issuers](ctx)
}

// Register installs the package: its providers, a social login provider for
// each that has a client ID, the [TrackSessions] middleware in the web group,
// a tick named oidc:discover that refreshes discovery, and the route
//
//	POST /auth/{provider}/backchannel-logout   bare, named oidc.backchannel-logout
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

	for _, issuer := range issuers.All() {
		o.addSocialProvider(app, issuer)
	}

	app.Middleware(func(m *laravel.Middleware) {
		store := cfg.SessionStore
		if store == nil {
			store = startSessionStore(m)
		}
		issuers.sessions.set(store)
		m.Web.Append(TrackSessions{})
	})
	app.Bare(func(route *routing.Router, _ *config.Config) {
		route.Post("/auth/{provider}/backchannel-logout", issuers.backchannelLogout).Name("oidc.backchannel-logout")
	})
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

// addSocialProvider adds issuer to social login, from a discovery made now,
// so social.Redirect and social.User accept it. Social login's providers
// have fixed endpoints, so a provider that can't be discovered at startup
// is left out of social login, with a warning, until the application
// restarts; this package's own login still discovers it when it's used.
func (o *OpenIDConnect) addSocialProvider(app *laravel.Registrar, issuer *Issuer) {
	provider := issuer.config
	if provider.SkipSocialProvider || provider.ClientID == "" {
		return
	}

	o.mu.Lock()
	found, ok := o.booted[provider.Issuer]
	if !ok {
		ctx, cancel := context.WithTimeout(context.Background(), issuer.pkg.DiscoveryTimeout)
		found.metadata, found.err = issuer.Discover(ctx)
		cancel()
		o.booted[provider.Issuer] = found
	}
	o.mu.Unlock()

	switch {
	case found.err != nil:
		slog.Warn("oidc: the provider isn't in social login, because it couldn't be discovered at startup; oidc.Redirect and oidc.User still work", "provider", issuer.name, "error", found.err)

		return
	case found.metadata.UserInfoEndpoint == "":
		slog.Warn("oidc: the provider isn't in social login, because it has no user info endpoint; use oidc.Redirect and oidc.User", "provider", issuer.name)

		return
	}
	issuer.seed(found.metadata)

	app.SocialProvider(issuer.name, social.OAuth2{
		AuthorizeURL: found.metadata.AuthorizationEndpoint,
		TokenURL:     found.metadata.TokenEndpoint,
		Scopes:       provider.scopes(),
		ClientID:     provider.ClientID,
		ClientSecret: provider.ClientSecret,
		RedirectURI:  provider.RedirectURI,
		User:         social.UserInfo(found.metadata.UserInfoEndpoint),
	})
}

// seed keeps metadata discovered before the application started, unless the
// issuer has a newer document.
func (i *Issuer) seed(metadata *Metadata) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.metadata == nil {
		i.metadata, i.discoveredAt = metadata, time.Now()
	}
}

// startSessionStore returns the store of the StartSession middleware in m,
// or nil for cookie sessions.
func startSessionStore(m *laravel.Middleware) session.Store {
	for _, mw := range slices.Concat(m.Global, m.Web) {
		switch mw := mw.(type) {
		case middleware.StartSession:
			return mw.Store
		case *middleware.StartSession:
			return mw.Store
		}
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
	if c.DiscoveryTimeout <= 0 {
		c.DiscoveryTimeout = 10 * time.Second
	}
	if c.LogoutTokenMaxAge <= 0 {
		c.LogoutTokenMaxAge = 10 * time.Minute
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
