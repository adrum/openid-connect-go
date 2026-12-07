# OpenID Connect for Laravel for Go

An OpenID Connect client (relying party) for [Laravel for Go](https://go.laravel.com)'s social login. Each provider you name is configured from its issuer's discovery document, and its logins are checked the way OpenID Connect asks:

- Discovery from `{issuer}/.well-known/openid-configuration`, cached and refreshed hourly
- The authorization code flow with `state`, PKCE (`S256`) and a `nonce`, all kept in the session
- ID tokens verified against the provider's JWKS: RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512 and EdDSA, with keys fetched again when the provider rotates them
- ID token checks: `iss`, `aud`, `azp`, `exp`, `iat`, `nbf` (with leeway), `nonce`, `at_hash`, and `auth_time` when you ask for a `max_age`
- User info claims merged into the profile when their `sub` matches the ID token's, signed (`application/jwt`) or not
- RP-initiated logout through the provider's end session endpoint, with the login's ID token as `id_token_hint`
- Back-channel logout with signed logout tokens, checked for replays, that ends the matching local sessions
- Token revocation (RFC 7009)
- `oidctest`, a fake provider for your tests

It's the Go sibling of [laravel-openid-connect](https://github.com/adrum/openid-connect-rust) for Laravel for Rust, and uses the same variables.

## Install

```shell
go get github.com/adrum/openid-connect-go
```

In `bootstrap/app.go`, install the package:

```go
import oidc "github.com/adrum/openid-connect-go"

Packages: []laravel.Package{
	oidc.New(),
},
```

## Configuration

Name your providers in `OIDC_PROVIDERS`. Each reads its settings from variables named after it, the way social login reads its clients (`acme-id` reads `ACME_ID_*`):

```ini
OIDC_PROVIDERS=acme

ACME_ISSUER=https://id.example.com
ACME_CLIENT_ID=
ACME_CLIENT_SECRET=
```

| Variable | Default | |
| --- | --- | --- |
| `OIDC_PROVIDERS` | none | Provider names, separated by commas |
| `OIDC_LEEWAY` | `60` | Seconds a provider's clock may drift from yours |
| `{PROVIDER}_ISSUER` | required | Must equal the discovery document's `issuer` exactly |
| `{PROVIDER}_CLIENT_ID`, `{PROVIDER}_CLIENT_SECRET` | none | Without a client ID, logins fail with `social.ErrNotConfigured`. Without a secret, the client is public and relies on PKCE. |
| `{PROVIDER}_REDIRECT_URI` | `/auth/{provider}/callback` | A path resolves against `APP_URL` |
| `{PROVIDER}_SCOPES` | none | Added to `openid`, `email` and `profile`, separated by spaces or commas |
| `{PROVIDER}_USER_INFO` | `true` | Merge the user info endpoint's claims into the profile |
| `{PROVIDER}_POST_LOGOUT_REDIRECT_URI` | none | Where the provider sends users after logout |
| `{PROVIDER}_TOKEN_AUTH_METHOD` | what the provider advertises, preferring basic | `client_secret_basic` or `client_secret_post` |
| `{PROVIDER}_PUBLIC_KEY` | none | A PEM public key or certificate that verifies tokens instead of the provider's JWKS. `\n` may be written out. |
| `{PROVIDER}_SOCIAL_PROVIDER` | `true` | Add the provider to social login (see below) |

Register `https://your-app.test/auth/acme/callback` as the client's redirect URI with the provider. A provider without an issuer stops the application from starting.

You can also add or change providers in code:

```go
oidc.New(func(cfg *oidc.Config) {
	cfg.Providers["okta"] = oidc.ProviderConfig{
		Issuer:       "https://example.okta.com",
		ClientID:     os.Getenv("OKTA_CLIENT_ID"),
		ClientSecret: os.Getenv("OKTA_CLIENT_SECRET"),
	}
	cfg.KeysRefetchInterval = time.Minute
})
```

`Config` also holds the discovery TTL (an hour), how soon an unknown key may fetch the keys again (30 seconds), how old a logout token may be (ten minutes), the HTTP client, and the session store back-channel logout destroys sessions in.

## Usage

`oidc.Redirect` and `oidc.User` work like `social.Redirect` and `social.User`, and return the same `*social.Profile`:

```go
route.Get("/auth/{provider}/redirect", func(r *web.Request) *web.Response {
	return oidc.Redirect(r, social.Provider(r.PathValue("provider")))
})

route.Get("/auth/{provider}/callback", func(r *web.Request) *web.Response {
	profile, err := oidc.User(r, social.Provider(r.PathValue("provider")))
	if err != nil {
		return web.Fail(err)
	}
	// Find or create the user by profile.Provider and profile.ID, then sign
	// them in with auth.Login.
})
```

Both routes need the web middleware group, since the login's `state`, PKCE verifier and `nonce` are kept in the session. The profile has:

- `ID`: the user's `sub`
- `Name`, `Nickname` (`preferred_username`) and `Avatar` (`picture`)
- `Email`, with `EmailVerified` only when the provider sends `email_verified: true`
- `Raw`: the ID token's claims together with the user info claims, such as `sid` or a custom `roles` claim. The user info endpoint never replaces the ID token's own claims (`iss`, `sub`, `aud`, `exp`, `nonce`, `sid` and so on).
- `Token`: the access and refresh tokens

Look users up by `Provider` and `ID`, and link existing accounts only through `profile.VerifiedEmail()`.

`oidc.Callback` returns the profile together with the verified ID token, its claims alone, and its `sid`:

```go
login, err := oidc.Callback(r, "acme")
// login.Profile, login.IDToken, login.Claims, login.SID
```

`oidc.RedirectWith` asks for more scopes or adds parameters, and `MaxAge` makes the login check the ID token's `auth_time`:

```go
return oidc.RedirectWith(r, "acme", oidc.Options{
	Scopes: []string{"offline_access"},
	Params: url.Values{"prompt": {"login"}},
	MaxAge: 5 * time.Minute,
})
```

`User` returns `social.ErrDenied` when the user cancels at the provider, `social.ErrInvalidState` for a callback that doesn't match a pending login, and a `*social.ProviderError` (HTTP 502) when the provider fails or anything it returns fails a check. `oidc.Discover(ctx, "acme")` returns the provider's discovery document.

### Social login

Each provider with a client ID is also added to social login under its name, so `social.Redirect`, `social.User` and `client.FakeSocial` work for it unchanged. That path reads the profile from the provider's user info endpoint with the access token, and **checks no ID token**: no signature, `nonce`, `aud` or lifetime. It's fine when sign-in is all you need and the provider is reached over TLS, but use `oidc.Redirect` and `oidc.User` to have logins checked, and for logout with an `id_token_hint` or back-channel logout.

Social login's providers have fixed endpoints, so the package discovers each provider when the application starts. A provider that can't be discovered then, or has no user info endpoint, is left out of social login with a warning until the application restarts; `oidc.Redirect` and `oidc.User` still work, since they discover the provider when they need it. Set `{PROVIDER}_SOCIAL_PROVIDER=false` to skip both. Social login sends the client secret in the form (`client_secret_post`).

## Logout

After a login through `oidc.User`, the session keeps the ID token. `oidc.Logout` sends the browser to the provider's end session endpoint with it as `id_token_hint`, along with `client_id` and `{PROVIDER}_POST_LOGOUT_REDIRECT_URI`. Build the response before logging the user out of your application, which empties the session:

```go
func Destroy(r *web.Request) *web.Response {
	res := oidc.Logout(r, "acme")
	if err := auth.Logout(r); err != nil {
		return web.Fail(err)
	}

	return res
}
```

`oidc.LogoutWith` takes a `ReturnTo`, a `State`, an explicit `IDTokenHint` and extra `Params`. A provider without an end session endpoint sends the browser straight to `ReturnTo`, or `/`. Inertia visits get a `409` with `X-Inertia-Location`, so the browser leaves with a full page load.

To revoke a refresh token at the provider, such as when the user logs out:

```go
err := oidc.Revoke(r, "acme", user.RefreshToken, "refresh_token")
```

## Back-channel logout

The package registers `POST /auth/{provider}/backchannel-logout`, without sessions or CSRF tokens. Register `https://your-app.test/auth/acme/backchannel-logout` with the provider as the client's back-channel logout URI, and turn on its session requirement so logout tokens carry a `sid`.

A logout token is refused with a `400` unless it's signed by the provider, is for this client, was issued in the last ten minutes, carries the back-channel logout event, names a `sub` or a `sid`, has no `nonce`, and its `jti` hasn't been used. Each `jti` is remembered in the cache, so use a shared store such as Redis or the database when you run more than one process.

The package then ends the local sessions that logged in with that `sid`, or all the user's sessions when the token names only a `sub`. It finds them through the `oidc.TrackSessions` middleware, which it adds to the web group: after each request of a session that logged in through `oidc.User`, it remembers the session's ID in the cache under the login's `sid` and `sub`, and again when the ID changes, as `auth.Login` changes it.

- With a session store (`SESSION_DRIVER` of `database`, `redis`, `file` or `memory`), the sessions are destroyed in the store, the one of the `StartSession` middleware in the web group. Set `Config.SessionStore` if you replace that middleware.
- Cookie sessions live only in the browser, so the package remembers that the login ended, and `oidc.TrackSessions` ends the session on its next request, before the handler runs.

Then it dispatches `oidc.BackchannelLogout`, with the provider, `Subject`, `SID`, the IDs of the destroyed `Sessions` and the token's `Claims`. Listen for it to do more, such as rotating the user's remember token (a remember cookie would otherwise sign them in again) or revoking a refresh token you stored:

```go
laravel.Listen(func(ctx context.Context, logout oidc.BackchannelLogout) error {
	// Find the user by logout.Provider and logout.Subject...
	return nil
})
```

If ending the sessions or a listener fails, the endpoint answers `400` and forgets the `jti`, so the provider may send the token again.

## Testing

`oidctest` is a fake provider on an `httptest` server, with discovery, JWKS, authorization, token, user info, end session and revocation endpoints. Point the application at it with its `Env`, and log in through your routes with `Login`:

```go
import "github.com/adrum/openid-connect-go/oidctest"

func TestPeopleCanLogInWithAcme(t *testing.T) {
	provider := oidctest.New(t, oidctest.WithUser(oidctest.User{
		Subject:       "user-42",
		Email:         "taylor@example.com",
		EmailVerified: true,
	}))
	client := tests.New(t, laraveltest.Env(provider.Env("acme")))

	provider.Login(client.WithoutRedirects(), "/auth/acme/redirect").AssertRedirect("/dashboard")
	client.Get("/dashboard").AssertOK()
}
```

The provider checks the client, the redirect URI and PKCE like a real one. `ChangeIDTokens`, `ChangeIDTokenHeaders`, `ChangeUserInfo` and `ChangeDiscovery` change what it sends, `RotateKeys` rotates its key, `LoginDenied` cancels at the provider, `LogoutToken` makes a signed back-channel logout token for your back-channel route, and `Requests`, `EndSessions` and `Revoked` say what the application asked of it. It signs with RS256 unless you pass `oidctest.WithAlgorithm`.

For routes that use `social.User`, `client.FakeSocial` works as for any provider.

## Compared with socialiteproviders/openidconnect

This package started from a [fork](https://github.com/adrum/socialite-provider-oidc) of the Socialite provider, and keeps its checks:

- Discovery, PKCE and `nonce` are always on. ID token signatures are always verified, against the JWKS or `{PROVIDER}_PUBLIC_KEY`; there's no `verify_jwt` switch.
- Several providers, each named, instead of one `openidconnect` driver.
- RS*, PS*, ES* and EdDSA, but never `none` or HMAC, and the algorithm comes from the token's header only when the key fits it.
- `azp`, `at_hash`, `auth_time` with `max_age`, the RFC 9207 `iss` callback parameter, and signed user info are checked too.
- Back-channel logout is built in: the route, the token checks, replay protection, and the `sid` to session mapping that the fork's README asks you to build with a table.
- Logout sends the login's ID token as `id_token_hint` without you storing it.
- Not ported: the `issuer` override and the HTTP timeouts as separate settings (set `Config.HTTPClient`).

## Why not social.SocialProvider alone

Social login hands an `social.OAuth2` provider's `User` function only the access token, refresh token, expiry and scopes, never the token endpoint's `id_token`, and its `RedirectWith` manages `state` and PKCE but sends no `nonce`. A provider registered with `app.SocialProvider` therefore can't verify an ID token, check that it was issued for this login, or learn the `sid` that back-channel logout needs. So this package runs the login itself in `oidc.Redirect` and `oidc.User`, and also registers each provider with social login for applications that only need sign-in. Should social login one day pass the ID token to its providers and manage a `nonce`, the provider it registers could do the same checks.

## License

MIT
