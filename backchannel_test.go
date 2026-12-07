package oidc_test

import (
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/laraveltest"
	"go.laravel.com/webtest"

	"github.com/adrum/openid-connect-go/oidctest"
)

const backchannelPath = "/auth/acme/backchannel-logout"

func (a *app) backchannelLogout(token string) *webtest.Response {
	return a.Post(backchannelPath, url.Values{"logout_token": {token}})
}

// assertDescription asserts res's error_description says reason.
func assertDescription(t *testing.T, res *webtest.Response, reason string) {
	t.Helper()

	res.AssertJSONPathWhere("error_description", func(description string) bool {
		return strings.Contains(description, reason)
	})
}

func TestABackchannelLogoutEndsTheProviderSessionsLocalSession(t *testing.T) {
	provider := oidctest.New(t, oidctest.WithUser(oidctest.User{Subject: "user-1", SID: "sid-1"}))
	app := newApp(t, provider, nil)
	app.login().AssertOK()
	other := app.NewBrowser()
	provider.SetUser(oidctest.User{Subject: "user-1", SID: "sid-2"})
	provider.Login(other.WithoutRedirects(), "/auth/acme/redirect").AssertOK()

	app.backchannelLogout(provider.LogoutToken("user-1", "sid-1")).AssertOK().AssertHeader("Cache-Control", "no-store")

	app.Get("/me").AssertUnauthorized()
	other.Get("/me").AssertOK()
	logouts := app.logouts.list()
	if len(logouts) != 1 || logouts[0].Provider != "acme" || logouts[0].Subject != "user-1" || logouts[0].SID != "sid-1" || len(logouts[0].Sessions) != 1 {
		t.Fatalf("the logouts are %+v", logouts)
	}
}

func TestABackchannelLogoutWithoutASessionEndsAllTheUsersSessions(t *testing.T) {
	provider := oidctest.New(t, oidctest.WithUser(oidctest.User{Subject: "user-1", SID: "sid-1"}))
	app := newApp(t, provider, nil)
	app.login().AssertOK()
	phone := app.NewBrowser()
	provider.SetUser(oidctest.User{Subject: "user-1"})
	provider.Login(phone.WithoutRedirects(), "/auth/acme/redirect").AssertOK()
	someoneElse := app.NewBrowser()
	provider.SetUser(oidctest.User{Subject: "user-2"})
	provider.Login(someoneElse.WithoutRedirects(), "/auth/acme/redirect").AssertOK()

	app.backchannelLogout(provider.LogoutToken("user-1", "")).AssertOK()

	app.Get("/me").AssertUnauthorized()
	phone.Get("/me").AssertUnauthorized()
	someoneElse.Get("/me").AssertOK()
	if logouts := app.logouts.list(); len(logouts) != 1 || len(logouts[0].Sessions) != 2 || logouts[0].SID != "" {
		t.Fatalf("the logouts are %+v", logouts)
	}
}

func TestABackchannelLogoutEndsCookieSessionsOnTheirNextRequest(t *testing.T) {
	provider := oidctest.New(t, oidctest.WithUser(oidctest.User{Subject: "user-1", SID: "sid-1"}))
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"SESSION_DRIVER": "cookie"}))
	app.login().AssertOK()
	app.Get("/me").AssertOK()

	app.backchannelLogout(provider.LogoutToken("", "sid-1")).AssertOK()

	app.Get("/me").AssertUnauthorized()
	// Logging in again isn't ended by the earlier logout.
	app.Travel(2 * time.Second)
	app.login().AssertOK()
	app.Get("/me").AssertOK()
}

func TestABackchannelLogoutIsUsedOnce(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil)
	token := provider.LogoutToken("user-1", "")

	app.backchannelLogout(token).AssertOK()
	app.backchannelLogout(token).AssertBadRequest().AssertJSONPath("error_description", "The logout token was already used.")
}

func TestAFailedBackchannelLogoutMayBeSentAgain(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil)
	token := provider.LogoutToken("user-1", "")

	app.logouts.failWith(errors.New("the listener failed"))
	app.backchannelLogout(token).AssertBadRequest().AssertJSONPath("error_description", "The logout failed.")
	app.logouts.failWith(nil)
	app.backchannelLogout(token).AssertOK()
}

func TestLogoutTokensThatFailACheckAreRefused(t *testing.T) {
	for name, test := range map[string]struct {
		change func(header, claims map[string]any)
		reason string
	}{
		"another issuer":        {func(_, c map[string]any) { c["iss"] = "https://evil.example.com" }, "was issued by"},
		"another audience":      {func(_, c map[string]any) { c["aud"] = "other" }, "isn't meant for this application"},
		"an expiry in the past": {func(_, c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }, "has expired"},
		"no issue time":         {func(_, c map[string]any) { delete(c, "iat") }, "has no iat"},
		"an old issue time": {func(_, c map[string]any) {
			c["iat"], c["exp"] = time.Now().Add(-time.Hour).Unix(), time.Now().Add(time.Hour).Unix()
		}, "is too old"},
		"a future issue time": {func(_, c map[string]any) { c["iat"] = time.Now().Add(time.Hour).Unix() }, "issued in the future"},
		"no event":            {func(_, c map[string]any) { delete(c, "events") }, "has no back-channel logout event"},
		"another event":       {func(_, c map[string]any) { c["events"] = map[string]any{"urn:other": map[string]any{}} }, "has no back-channel logout event"},
		"an event that's no object": {func(_, c map[string]any) {
			c["events"] = map[string]any{oidctest.LogoutEvent: true}
		}, "has no back-channel logout event"},
		"a nonce":             {func(_, c map[string]any) { c["nonce"] = "n" }, "has a nonce"},
		"neither sub nor sid": {func(_, c map[string]any) { delete(c, "sub") }, "names neither a user nor a session"},
		"no jti":              {func(_, c map[string]any) { delete(c, "jti") }, "has no jti"},
		"another type":        {func(h, _ map[string]any) { h["typ"] = "at+jwt" }, `has the type "at+jwt"`},
		"an HMAC alg":         {func(h, _ map[string]any) { h["alg"] = "HS256" }, "isn't accepted"},
		"an unknown key":      {func(h, _ map[string]any) { h["kid"] = "unknown" }, "doesn't publish"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			provider := oidctest.New(t)
			app := newApp(t, provider, nil)
			token := provider.LogoutTokenWith(func(header, claims map[string]any) {
				claims["sub"] = "user-1"
				test.change(header, claims)
			})

			res := app.backchannelLogout(token).AssertBadRequest().
				AssertHeader("Cache-Control", "no-store").
				AssertJSONPath("error", "invalid_request")
			assertDescription(t, res, test.reason)
			if logouts := app.logouts.list(); len(logouts) != 0 {
				t.Fatalf("a refused token dispatched %+v", logouts)
			}
		})
	}
}

func TestBackchannelLogoutsWithoutATokenAreRefused(t *testing.T) {
	app := newApp(t, oidctest.New(t), nil)

	assertDescription(t, app.backchannelLogout("").AssertBadRequest(), "is missing")
	app.backchannelLogout("not.a.jwt").AssertBadRequest()
	app.Post("/auth/nope/backchannel-logout", url.Values{"logout_token": {"x"}}).AssertBadRequest()
}

func TestABackchannelLogoutSignedWithAnotherKeyIsRefused(t *testing.T) {
	provider := oidctest.New(t)
	impostor := oidctest.New(t)
	app := newApp(t, provider, nil)
	token := impostor.LogoutTokenWith(func(header, claims map[string]any) {
		claims["iss"], claims["sub"] = provider.Issuer, "user-1"
		header["kid"] = ""
	})

	assertDescription(t, app.backchannelLogout(token).AssertBadRequest(), "invalid signature")
}

func TestABackchannelLogoutNeedsNoCSRFTokenOrSession(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil)

	res := app.backchannelLogout(provider.LogoutToken("user-1", "")).AssertOK()
	if slices.ContainsFunc(res.Header.Values("Set-Cookie"), func(c string) bool { return len(c) > 0 }) {
		t.Fatalf("the back-channel logout started a session: %v", res.Header.Values("Set-Cookie"))
	}
}
