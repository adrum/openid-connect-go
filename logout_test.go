package oidc_test

import (
	"net/url"
	"testing"

	"go.laravel.com/laraveltest"

	oidc "github.com/adrum/openid-connect-go"
	"github.com/adrum/openid-connect-go/oidctest"
)

// endSession returns the query of the end session URL res redirects to.
func endSession(t *testing.T, provider *oidctest.Provider, location string) url.Values {
	t.Helper()

	u, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	if got := u.Scheme + "://" + u.Host + u.Path; got != provider.URL("/logout") {
		t.Fatalf("the logout redirects to %s, not the end session endpoint", location)
	}

	return u.Query()
}

func TestLogoutSendsTheSessionsIDTokenToTheEndSessionEndpoint(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil)
	idToken := jsonString(t, app.login().AssertOK().Body, "id_token")

	res := app.WithoutRedirects().Get("/logout/acme?return_to=/goodbye&state=s1").AssertFound()
	query := endSession(t, provider, res.Header.Get("Location"))
	for name, want := range map[string]string{
		"client_id":                "client-id",
		"id_token_hint":            idToken,
		"post_logout_redirect_uri": "http://example.com/goodbye",
		"state":                    "s1",
	} {
		if got := query.Get(name); got != want {
			t.Errorf("%s is %q, not %q", name, got, want)
		}
	}
	app.Get("/me").AssertUnauthorized()
}

func TestLogoutUsesTheConfiguredPostLogoutRedirectURI(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_POST_LOGOUT_REDIRECT_URI": "/bye"}))

	query := endSession(t, provider, app.WithoutRedirects().Get("/logout/acme").Header.Get("Location"))
	if got := query.Get("post_logout_redirect_uri"); got != "http://example.com/bye" {
		t.Fatalf("post_logout_redirect_uri is %q", got)
	}
	if query.Has("id_token_hint") || query.Has("state") {
		t.Fatalf("a logout without a login sent %v", query)
	}
}

func TestAGivenIDTokenHintIsSent(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil)
	app.login().AssertOK()

	query := endSession(t, provider, app.WithoutRedirects().Get("/logout/acme?hint=given").Header.Get("Location"))
	if got := query.Get("id_token_hint"); got != "given" {
		t.Fatalf("id_token_hint is %q", got)
	}
}

func TestLogoutWithoutAnEndSessionEndpointReturnsStraightAway(t *testing.T) {
	provider := oidctest.New(t)
	provider.ChangeDiscovery(func(d map[string]any) { delete(d, "end_session_endpoint") })
	app := newApp(t, provider, nil)

	app.WithoutRedirects().Get("/logout/acme?return_to=/goodbye").AssertRedirect("http://example.com/goodbye")
	app.WithoutRedirects().Get("/logout/acme").AssertRedirect("http://example.com/")
}

func TestInertiaLogoutsLeaveWithAFullPageLoad(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil)

	app.WithHeader("X-Inertia", "true").Get("/logout/acme").AssertConflict().AssertHeaderContains("X-Inertia-Location", provider.URL("/logout"))
}

func TestLogoutOfAnUnknownProviderIsNotFound(t *testing.T) {
	app := newApp(t, oidctest.New(t), nil)

	app.Get("/logout/nope").AssertNotFound()
}

func TestRevokeRevokesATokenAtTheProvider(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil)
	refresh := jsonString(t, app.login().AssertOK().Body, "refresh_token")

	if err := oidc.Revoke(app.Context(), "acme", refresh, "refresh_token"); err != nil {
		t.Fatal(err)
	}
	if revoked := provider.Revoked(); len(revoked) != 1 || revoked[0] != refresh {
		t.Fatalf("the provider revoked %v", revoked)
	}
}

func TestRevokeFailsWithoutARevocationEndpoint(t *testing.T) {
	provider := oidctest.New(t)
	provider.ChangeDiscovery(func(d map[string]any) { delete(d, "revocation_endpoint") })
	app := newApp(t, provider, nil)

	if err := oidc.Revoke(app.Context(), "acme", "token", ""); err == nil {
		t.Fatal("Revoke succeeded without an endpoint")
	}
}

func TestRevokeFailsWhenTheProviderRefuses(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_CLIENT_SECRET": "wrong"}))

	if err := oidc.Revoke(app.Context(), "acme", "token", ""); err == nil {
		t.Fatal("Revoke succeeded with the wrong secret")
	}
}
