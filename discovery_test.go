package oidc_test

import (
	"testing"
	"time"

	"go.laravel.com/laraveltest"

	oidc "github.com/adrum/openid-connect-go"
	"github.com/adrum/openid-connect-go/oidctest"
)

const discoveryPath = "/.well-known/openid-configuration"

func TestDiscoveryIsCachedBetweenLogins(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil)

	app.login().AssertOK()
	app.login().AssertOK()
	app.login().AssertOK()

	if n := provider.Requests(discoveryPath); n != 1 {
		t.Fatalf("the discovery document was fetched %d times", n)
	}
	if n := provider.Requests("/jwks"); n != 1 {
		t.Fatalf("logins fetched the keys %d times", n)
	}
}

func TestDiscoveryIsRefreshedAfterItsTTL(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, func(cfg *oidc.Config) { cfg.DiscoveryTTL = time.Nanosecond })
	before := provider.Requests(discoveryPath)

	app.login().AssertOK()
	app.login().AssertOK()

	if n := provider.Requests(discoveryPath) - before; n < 2 {
		t.Fatalf("logins fetched the discovery document %d times", n)
	}
}

func TestAFailedRefreshKeepsTheDocumentFetchedBefore(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, func(cfg *oidc.Config) { cfg.DiscoveryTTL = time.Nanosecond })
	app.login().AssertOK()

	provider.ChangeDiscovery(func(d map[string]any) { d["issuer"] = "https://evil.example.com" })
	app.login().AssertOK()
}

func TestTheTickRefreshesDiscovery(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil)
	before := provider.Requests(discoveryPath)

	if err := app.Tick("oidc:discover"); err != nil {
		t.Fatal(err)
	}
	if n := provider.Requests(discoveryPath) - before; n != 1 {
		t.Fatalf("the tick fetched the discovery document %d times", n)
	}

	provider.ChangeDiscovery(func(d map[string]any) { d["issuer"] = "https://evil.example.com" })
	if err := app.Tick("oidc:discover"); err == nil {
		t.Fatal("the tick didn't report the failed discovery")
	}
}

func TestADiscoveryDocumentForAnotherIssuerIsRefused(t *testing.T) {
	provider := oidctest.New(t)
	provider.ChangeDiscovery(func(d map[string]any) { d["issuer"] = "https://evil.example.com" })
	app := newApp(t, provider, nil)

	assertProviderError(t, app.Get("/auth/acme/redirect"), `names the issuer "https://evil.example.com"`)
	// Since it couldn't be discovered at startup, social login doesn't know it.
	app.Get("/social/acme/redirect").AssertNotFound()
}

func TestADiscoveryDocumentWithoutEndpointsIsRefused(t *testing.T) {
	provider := oidctest.New(t)
	provider.ChangeDiscovery(func(d map[string]any) { delete(d, "token_endpoint") })
	app := newApp(t, provider, nil)

	assertProviderError(t, app.Get("/auth/acme/redirect"), "no authorization or token endpoint")
}

func TestAnUnreachableIssuerFails(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, func(cfg *oidc.Config) {
		acme := cfg.Providers["acme"]
		acme.Issuer = "http://127.0.0.1:1"
		cfg.Providers["acme"] = acme
		cfg.DiscoveryTimeout = time.Second
	})

	assertProviderError(t, app.Get("/auth/acme/redirect"), "couldn't read the discovery document")
}

func TestDiscoverReturnsTheMetadata(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil)

	metadata, err := oidc.Discover(app.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	if metadata.Issuer != provider.Issuer || metadata.EndSessionEndpoint != provider.URL("/logout") || !metadata.BackchannelLogoutSupported {
		t.Fatalf("the metadata is %+v", metadata)
	}
	if _, err := oidc.Discover(app.Context(), "nope"); err == nil {
		t.Fatal("an unknown provider was discovered")
	}
	issuer, ok := oidc.From(app.Context()).Get("acme")
	if !ok || issuer.Name() != "acme" || issuer.Config().ClientID != "client-id" || len(oidc.From(app.Context()).All()) != 1 {
		t.Fatal("the issuers don't hold the provider")
	}
}

func TestRotatedKeysAreFetchedAgain(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, func(cfg *oidc.Config) { cfg.KeysRefetchInterval = 0 })
	app.login().AssertOK()

	provider.RotateKeys()
	app.login().AssertOK()

	if n := provider.Requests("/jwks"); n != 2 {
		t.Fatalf("the keys were fetched %d times", n)
	}
}

func TestUnknownKeysFetchTheKeysAtMostOncePerInterval(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, func(cfg *oidc.Config) { cfg.KeysRefetchInterval = time.Hour })
	app.login().AssertOK()

	provider.RotateKeys()
	assertProviderError(t, app.login(), "which the provider doesn't publish")
	assertProviderError(t, app.login(), "which the provider doesn't publish")

	if n := provider.Requests("/jwks"); n != 1 {
		t.Fatalf("the keys were fetched %d times", n)
	}
}

func TestMovedKeysAreFetchedFromTheirNewURL(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, func(cfg *oidc.Config) {
		cfg.KeysRefetchInterval = time.Hour
		cfg.DiscoveryTTL = time.Nanosecond
	})
	app.login().AssertOK()

	provider.ChangeDiscovery(func(d map[string]any) { d["jwks_uri"] = provider.URL("/jwks?v=2") })
	provider.RotateKeys()
	app.login().AssertOK()
}

func TestStartupDiscoveryIsSkippedWithoutSocialLogin(t *testing.T) {
	provider := oidctest.New(t)
	newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_SOCIAL_PROVIDER": "false"}))

	if n := provider.Requests(discoveryPath); n != 0 {
		t.Fatalf("startup fetched the discovery document %d times", n)
	}
}
