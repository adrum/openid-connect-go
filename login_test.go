package oidc_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.laravel.com/auth/social"
	"go.laravel.com/laraveltest"

	oidc "github.com/adrum/openid-connect-go"
	"github.com/adrum/openid-connect-go/oidctest"
)

func parseDuration(t *testing.T, value string) time.Duration {
	t.Helper()
	d, err := time.ParseDuration(value)
	if err != nil {
		t.Fatal(err)
	}

	return d
}

func TestLoggingInReturnsTheVerifiedProfile(t *testing.T) {
	provider := oidctest.New(t, oidctest.WithUser(oidctest.User{
		Subject: "user-42", SID: "session-1", Name: "Taylor Otwell", Email: "taylor@example.com", EmailVerified: true,
		PreferredUsername: "taylor", Picture: "https://example.com/t.png", Claims: map[string]any{"roles": []any{"admin"}},
	}))
	provider.ChangeUserInfo(func(claims map[string]any) {
		claims["department"] = "engineering"
		claims["name"] = "Taylor O."
		claims["iss"] = "https://evil.example.com"
	})
	app := newApp(t, provider, nil)

	res := app.login().AssertOK().
		AssertJSONPath("id", "user-42").
		AssertJSONPath("provider", "acme").
		AssertJSONPath("name", "Taylor O.").
		AssertJSONPath("nickname", "taylor").
		AssertJSONPath("email", "taylor@example.com").
		AssertJSONPath("email_verified", true).
		AssertJSONPath("avatar", "https://example.com/t.png").
		AssertJSONPath("raw.roles", []any{"admin"}).
		AssertJSONPath("raw.department", "engineering").
		AssertJSONPath("raw.sid", "session-1").
		AssertJSONPath("raw.iss", provider.Issuer).
		AssertJSONPath("claims.name", "Taylor Otwell").
		AssertJSONMissingPath("claims.department").
		AssertJSONPath("sid", "session-1").
		AssertJSONPath("expires", true).
		AssertJSONPath("scopes", []any{"openid", "email", "profile"})
	if !strings.HasPrefix(jsonString(t, res.Body, "id_token"), "eyJ") {
		t.Fatalf("the login has no ID token: %s", res.Body)
	}
	app.Get("/me").AssertOK().AssertSee("user-42")
}

func jsonString(t *testing.T, body, name string) string {
	t.Helper()
	var values map[string]any
	if err := json.Unmarshal([]byte(body), &values); err != nil {
		t.Fatal(err)
	}
	value, _ := values[name].(string)

	return value
}

func TestTheRedirectAsksForACodeWithPKCEAndANonce(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, func(cfg *oidc.Config) {
		acme := cfg.Providers["acme"]
		acme.Scopes = []string{"roles", "openid"}
		cfg.Providers["acme"] = acme
	})

	query := app.redirect("/auth/acme/redirect?scope=offline_access&max_age=5m")
	for name, want := range map[string]string{
		"client_id":             "client-id",
		"redirect_uri":          "http://example.com/auth/acme/callback",
		"response_type":         "code",
		"scope":                 "openid email profile roles offline_access",
		"code_challenge_method": "S256",
		"max_age":               "300",
	} {
		if got := query.Get(name); got != want {
			t.Errorf("%s is %q, not %q", name, got, want)
		}
	}
	for _, name := range []string{"state", "nonce", "code_challenge"} {
		if query.Get(name) == "" {
			t.Errorf("the redirect has no %s", name)
		}
	}
	if again := app.redirect("/auth/acme/redirect"); again.Get("nonce") == query.Get("nonce") || again.Get("state") == query.Get("state") {
		t.Error("two logins share a nonce or state")
	}
}

func TestAConfiguredRedirectURIIsUsed(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_REDIRECT_URI": "/login/acme/done"}))

	if got := app.redirect("/auth/acme/redirect").Get("redirect_uri"); got != "http://example.com/login/acme/done" {
		t.Fatalf("redirect_uri is %q", got)
	}
}

func TestInertiaVisitsLeaveWithAFullPageLoad(t *testing.T) {
	app := newApp(t, oidctest.New(t), nil)

	app.WithoutRedirects().WithHeader("X-Inertia", "true").Get("/auth/acme/redirect").
		AssertConflict().
		AssertHeaderContains("X-Inertia-Location", "/authorize?")
}

func TestEverySigningAlgorithmIsVerified(t *testing.T) {
	for _, alg := range []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"} {
		t.Run(alg, func(t *testing.T) {
			t.Parallel()
			app := newApp(t, oidctest.New(t, oidctest.WithAlgorithm(alg)), nil)

			app.login().AssertOK().AssertJSONPath("id", "user-1")
		})
	}
}

func TestIDTokensThatFailACheckAreRefused(t *testing.T) {
	past := time.Now().Add(-2 * time.Hour).Unix()
	future := time.Now().Add(2 * time.Hour).Unix()

	for name, test := range map[string]struct {
		claims func(claims map[string]any)
		header func(header map[string]any)
		token  func(token string) string
		reason string
	}{
		"another issuer":                  {claims: func(c map[string]any) { c["iss"] = "https://evil.example.com" }, reason: "was issued by"},
		"an issuer with a trailing slash": {claims: func(c map[string]any) { c["iss"] = c["iss"].(string) + "/" }, reason: "was issued by"},
		"another audience":                {claims: func(c map[string]any) { c["aud"] = "someone-else" }, reason: "isn't meant for this application"},
		"no audience":                     {claims: func(c map[string]any) { delete(c, "aud") }, reason: "isn't meant for this application"},
		"several audiences and no azp":    {claims: func(c map[string]any) { c["aud"] = []any{"client-id", "other"} }, reason: "authorized for another party"},
		"another authorized party": {claims: func(c map[string]any) {
			c["aud"], c["azp"] = []any{"client-id", "other"}, "other"
		}, reason: "authorized for another party"},
		"an expiry in the past":       {claims: func(c map[string]any) { c["exp"] = past }, reason: "has expired"},
		"no expiry":                   {claims: func(c map[string]any) { delete(c, "exp") }, reason: "has no exp"},
		"a non-numeric expiry":        {claims: func(c map[string]any) { c["exp"] = "tomorrow" }, reason: "has no exp"},
		"no issue time":               {claims: func(c map[string]any) { delete(c, "iat") }, reason: "has no iat"},
		"an issue time in the future": {claims: func(c map[string]any) { c["iat"] = future }, reason: "issued in the future"},
		"a not-before in the future":  {claims: func(c map[string]any) { c["nbf"] = future }, reason: "isn't valid yet"},
		"no subject":                  {claims: func(c map[string]any) { delete(c, "sub") }, reason: "has no sub"},
		"another nonce":               {claims: func(c map[string]any) { c["nonce"] = "replayed" }, reason: "another nonce"},
		"no nonce":                    {claims: func(c map[string]any) { delete(c, "nonce") }, reason: "another nonce"},
		"another access token's hash": {claims: func(c map[string]any) { c["at_hash"] = "AAAAAAAAAAAAAAAAAAAAAA" }, reason: "at_hash"},
		"the alg none":                {header: func(h map[string]any) { h["alg"] = "none" }, reason: `"none", which isn't accepted`},
		"an HMAC alg":                 {header: func(h map[string]any) { h["alg"] = "HS256" }, reason: `"HS256", which isn't accepted`},
		"an alg its key can't verify": {header: func(h map[string]any) { h["alg"] = "ES256" }, reason: "doesn't publish"},
		"an unknown key":              {header: func(h map[string]any) { h["kid"] = "unknown" }, reason: `the key "unknown", which the provider doesn't publish`},
		"a critical extension":        {header: func(h map[string]any) { h["crit"] = []any{"exp"} }, reason: "extensions"},
		"a corrupted signature": {token: func(token string) string {
			return token[:len(token)-4] + flip(token[len(token)-4:])
		}, reason: "invalid signature"},
		"a forged payload": {token: func(token string) string {
			parts := strings.Split(token, ".")
			payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
			forged := strings.Replace(string(payload), `"sub":"user-1"`, `"sub":"admin"`, 1)

			return parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(forged)) + "." + parts[2]
		}, reason: "invalid signature"},
		"no signature": {token: func(token string) string {
			return token[:strings.LastIndex(token, ".")]
		}, reason: "isn't a signed JWT"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			provider := oidctest.New(t)
			if test.claims != nil {
				provider.ChangeIDTokens(test.claims)
			}
			if test.header != nil {
				provider.ChangeIDTokenHeaders(test.header)
			}
			if test.token != nil {
				provider.ReplaceIDTokens(test.token)
			}
			app := newApp(t, provider, func(cfg *oidc.Config) { cfg.KeysRefetchInterval = 0 })

			res := app.login()
			assertProviderError(t, res, "the ID token ")
			assertProviderError(t, res, test.reason)
			app.Get("/me").AssertUnauthorized()
		})
	}
}

func flip(s string) string {
	if s == "AAAA" {
		return "BBBB"
	}

	return "AAAA"
}

func TestTheClockMayDriftByTheLeeway(t *testing.T) {
	provider := oidctest.New(t)
	provider.ChangeIDTokens(func(c map[string]any) {
		c["iat"] = time.Now().Add(30 * time.Second).Unix()
		c["nbf"] = time.Now().Add(30 * time.Second).Unix()
	})
	app := newApp(t, provider, nil)
	app.login().AssertOK()

	strict := newApp(t, provider, func(cfg *oidc.Config) { cfg.Leeway = 0 })
	assertProviderError(t, strict.login(), "issued in the future")
}

func TestAnExpiredTokenIsRefusedOnTheApplicationsClock(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil)

	app.Travel(2 * time.Hour)
	assertProviderError(t, app.login(), "has expired")
}

func TestMaxAgeChecksTheAuthenticationTime(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil)
	app.provider.Login(app.WithoutRedirects(), "/auth/acme/redirect?max_age=5m").AssertOK()

	provider.ChangeIDTokens(func(c map[string]any) { c["auth_time"] = time.Now().Add(-time.Hour).Unix() })
	assertProviderError(t, app.provider.Login(app.WithoutRedirects(), "/auth/acme/redirect?max_age=5m"), "older than the login's max_age")
	// Without max_age, an old authentication is fine.
	app.login().AssertOK()

	provider.ChangeIDTokens(func(c map[string]any) { delete(c, "auth_time") })
	assertProviderError(t, app.provider.Login(app.WithoutRedirects(), "/auth/acme/redirect?max_age=5m"), "has no auth_time")
}

func TestEmailIsVerifiedOnlyWhenTheProviderSaysSo(t *testing.T) {
	for name, test := range map[string]struct {
		verified any
		want     bool
	}{
		"true":         {true, true},
		"false":        {false, false},
		"the string":   {"true", true},
		"missing":      {nil, false},
		"another type": {1.0, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			provider := oidctest.New(t)
			change := func(c map[string]any) {
				delete(c, "email_verified")
				if test.verified != nil {
					c["email_verified"] = test.verified
				}
			}
			provider.ChangeIDTokens(change)
			provider.ChangeUserInfo(change)
			app := newApp(t, provider, nil)

			app.login().AssertOK().AssertJSONPath("email_verified", test.want)
		})
	}
}

func TestTheNameFallsBackToGivenAndFamilyNames(t *testing.T) {
	provider := oidctest.New(t, oidctest.WithUser(oidctest.User{Subject: "1", Claims: map[string]any{"given_name": "Taylor", "family_name": "Otwell"}}))
	app := newApp(t, provider, nil)

	app.login().AssertOK().AssertJSONPath("name", "Taylor Otwell")
}

func TestUserInfoForAnotherUserIsRefused(t *testing.T) {
	provider := oidctest.New(t)
	provider.ChangeUserInfo(func(c map[string]any) { c["sub"] = "someone-else" })
	app := newApp(t, provider, nil)

	assertProviderError(t, app.login(), "the user info is for another user")
}

func TestUserInfoWithoutASubIsRefused(t *testing.T) {
	provider := oidctest.New(t)
	provider.ChangeUserInfo(func(c map[string]any) { delete(c, "sub") })
	app := newApp(t, provider, nil)

	assertProviderError(t, app.login(), "the user info has no sub")
}

func TestSignedUserInfoIsVerified(t *testing.T) {
	provider := oidctest.New(t, oidctest.WithAlgorithm("ES256"))
	provider.SignUserInfo(true)
	provider.ChangeUserInfo(func(c map[string]any) { c["department"] = "engineering" })
	app := newApp(t, provider, nil)
	app.login().AssertOK().AssertJSONPath("raw.department", "engineering")

	provider.ChangeUserInfo(func(c map[string]any) { c["aud"] = "other" })
	assertProviderError(t, app.login(), "the user info isn't meant for this application")
}

func TestUserInfoCanBeLeftOut(t *testing.T) {
	provider := oidctest.New(t)
	provider.ChangeUserInfo(func(c map[string]any) { c["department"] = "engineering" })
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_USER_INFO": "false"}))

	app.login().AssertOK().AssertJSONMissingPath("raw.department")
	if n := provider.Requests("/userinfo"); n != 0 {
		t.Fatalf("the user info endpoint had %d requests", n)
	}
}

func TestACancelledLoginIsDenied(t *testing.T) {
	app := newApp(t, oidctest.New(t), nil)

	app.provider.LoginDenied(app.WithoutRedirects(), "/auth/acme/redirect").AssertForbidden().AssertError(social.ErrDenied)
}

func TestACallbackWithoutAPendingLoginIsRefused(t *testing.T) {
	app := newApp(t, oidctest.New(t), nil)

	app.Get("/auth/acme/callback?code=abc&state=xyz").AssertForbidden().AssertError(social.ErrInvalidState)
}

func TestACallbackIsUsedOnce(t *testing.T) {
	app := newApp(t, oidctest.New(t), nil)
	browser := app.WithoutRedirects()
	location := browser.Get("/auth/acme/redirect").Header.Get("Location")
	callback, err := app.provider.Authorize(location)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(callback)

	browser.Get(u.RequestURI()).AssertOK()
	browser.Get(u.RequestURI()).AssertForbidden().AssertError(social.ErrInvalidState)
}

func TestACallbackWithAnotherStateIsRefused(t *testing.T) {
	app := newApp(t, oidctest.New(t), nil)
	browser := app.WithoutRedirects()
	location := browser.Get("/auth/acme/redirect").Header.Get("Location")
	callback, _ := app.provider.Authorize(location)
	u, _ := url.Parse(callback)
	query := u.Query()
	query.Set("state", "forged")
	u.RawQuery = query.Encode()

	browser.Get(u.RequestURI()).AssertForbidden().AssertError(social.ErrInvalidState)
}

func TestACallbackFromAnotherIssuerIsRefused(t *testing.T) {
	app := newApp(t, oidctest.New(t), nil)
	browser := app.WithoutRedirects()
	callback := func(change func(query url.Values)) string {
		location := browser.Get("/auth/acme/redirect").Header.Get("Location")
		callback, _ := app.provider.Authorize(location)
		u, _ := url.Parse(callback)
		query := u.Query()
		change(query)
		u.RawQuery = query.Encode()

		return u.RequestURI()
	}

	assertProviderError(t, browser.Get(callback(func(q url.Values) { q.Set("iss", "https://evil.example.com") })), "names the issuer")
	// The provider says it sends iss, so a callback without one is refused.
	assertProviderError(t, browser.Get(callback(func(q url.Values) { q.Del("iss") })), "names no issuer")
}

func TestAProviderErrorAtTheCallbackFails(t *testing.T) {
	app := newApp(t, oidctest.New(t), nil)
	browser := app.WithoutRedirects()
	location := browser.Get("/auth/acme/redirect").Header.Get("Location")
	callback, _ := app.provider.Deny(location)
	u, _ := url.Parse(callback)
	query := u.Query()
	query.Set("error", "server_error")
	query.Set("error_description", "Try again later.")
	u.RawQuery = query.Encode()

	assertProviderError(t, browser.Get(u.RequestURI()), "server_error: Try again later.")
}

func TestATokenExchangeTheProviderRefusesFails(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_CLIENT_SECRET": "wrong"}))

	assertProviderError(t, app.login(), "invalid_client")
}

func TestTheClientAuthenticatesAsConfigured(t *testing.T) {
	for _, method := range []string{"", "client_secret_basic", "client_secret_post"} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			provider := oidctest.New(t, oidctest.WithClient("client id:é", "s3cret&+/="))
			app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_TOKEN_AUTH_METHOD": method}))

			app.login().AssertOK()
		})
	}
}

func TestOnlyBasicIsUsedWhenItsTheOnlyMethodAdvertised(t *testing.T) {
	provider := oidctest.New(t)
	provider.ChangeDiscovery(func(d map[string]any) { d["token_endpoint_auth_methods_supported"] = []string{"client_secret_post"} })
	app := newApp(t, provider, nil)

	app.login().AssertOK()
}

func TestAPublicClientUsesPKCEAlone(t *testing.T) {
	provider := oidctest.New(t, oidctest.WithClient("spa", ""))
	app := newApp(t, provider, nil)

	app.login().AssertOK().AssertJSONPath("id", "user-1")
}

func TestAConfiguredPublicKeyVerifiesTokensWithoutAJWKS(t *testing.T) {
	provider := oidctest.New(t, oidctest.WithAlgorithm("ES384"))
	provider.ChangeDiscovery(func(d map[string]any) { delete(d, "jwks_uri") })
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_PUBLIC_KEY": strings.ReplaceAll(provider.PublicKeyPEM(), "\n", `\n`)}))

	app.login().AssertOK()
	if n := provider.Requests("/jwks"); n != 0 {
		t.Fatalf("the JWKS had %d requests", n)
	}

	provider.RotateKeys()
	assertProviderError(t, app.login(), "invalid signature")
}

func TestAProviderWithoutAClientIDIsNotConfigured(t *testing.T) {
	app := newApp(t, oidctest.New(t), nil, laraveltest.Env(map[string]string{"ACME_CLIENT_ID": ""}))

	app.Get("/auth/acme/redirect").AssertNotFound().AssertError(social.ErrNotConfigured)
	app.Get("/auth/acme/callback?state=x&code=y").AssertNotFound().AssertError(social.ErrNotConfigured)
}

func TestAnUnknownProviderIsNotFound(t *testing.T) {
	app := newApp(t, oidctest.New(t), nil)

	app.Get("/auth/nope/redirect").AssertNotFound()
	app.Get("/auth/nope/callback?state=x&code=y").AssertNotFound()
}

func TestReservedParametersPanic(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("RedirectWith didn't panic")
		}
	}()
	oidc.RedirectWith(nil, "acme", oidc.Options{Params: url.Values{"nonce": {"mine"}}})
}

func TestTokensFromTheTokenEndpointFillTheProfile(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil)

	res := app.login().AssertOK()
	access := jsonString(t, res.Body, "access_token")
	if access == "" || jsonString(t, res.Body, "refresh_token") == "" {
		t.Fatalf("the profile has no tokens: %s", res.Body)
	}

	// The access token works at the provider.
	req, _ := http.NewRequest(http.MethodGet, provider.URL("/userinfo"), nil)
	req.Header.Set("Authorization", "Bearer "+access)
	got, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got.Body.Close()
	if got.StatusCode != http.StatusOK {
		t.Fatalf("the user info endpoint answered %d", got.StatusCode)
	}
}
