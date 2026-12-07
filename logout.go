package oidc

import (
	"cmp"
	"context"
	"maps"
	"net/url"

	"go.laravel.com/auth/social"
	"go.laravel.com/inertia"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// LogoutOptions customizes the logout that [LogoutWith] starts at the
// provider.
type LogoutOptions struct {
	// ReturnTo is where the provider sends the browser afterward, instead of
	// [ProviderConfig.PostLogoutRedirectURI]. A path resolves against
	// APP_URL, and the URL must be registered with the provider.
	ReturnTo string
	// IDTokenHint is the ID token the provider issued at login, which proves
	// to it which client and user the logout is for. When empty, it's the ID
	// token of the session's login with the provider, if any. Without one, a
	// provider may ask the user to confirm and ignore ReturnTo.
	IDTokenHint string
	// State is passed back to the ReturnTo URL.
	State string
	// Params adds query parameters to the end session URL, such as
	// logout_hint or ui_locales.
	Params url.Values
}

// Logout sends the browser to the provider's end session endpoint
// (OpenID Connect RP-Initiated Logout), or straight to the post logout
// redirect URI, or /, when the provider has none. It sends the session's ID
// token as id_token_hint, so build the response before logging the user out
// of the application, which empties the session:
//
//	func Destroy(r *web.Request) *web.Response {
//		res := oidc.Logout(r, "acme")
//		if err := auth.Logout(r); err != nil {
//			return web.Fail(err)
//		}
//
//		return res
//	}
//
// An Inertia visit gets HTTP 409 with X-Inertia-Location, so the browser
// leaves with a full page load. Logout fails with HTTP 404 for an unknown
// provider and a [*social.ProviderError] when the provider can't be
// discovered.
func Logout(r *web.Request, provider social.Provider) *web.Response {
	return LogoutWith(r, provider, LogoutOptions{})
}

// LogoutWith starts a logout at the provider like [Logout], with options.
func LogoutWith(r *web.Request, provider social.Provider, options LogoutOptions) *web.Response {
	issuer, err := issuerOf(r, provider)
	if err != nil {
		return web.Fail(err)
	}
	metadata, err := issuer.Metadata(r)
	if err != nil {
		return web.Fail(err)
	}

	returnTo := cmp.Or(options.ReturnTo, issuer.config.PostLogoutRedirectURI)
	if returnTo != "" {
		returnTo = urls.To(r, returnTo)
	}
	hint := options.IDTokenHint
	if r.HasSession() {
		if login, ok := r.Session().Value[sessionLogin](loginKey); ok && login.Provider == provider {
			hint = cmp.Or(hint, login.IDToken)
			r.Session().Forget(loginKey)
		}
	}

	if metadata.EndSessionEndpoint == "" {
		return inertia.Location(cmp.Or(returnTo, urls.To(r, "/")))
	}
	end, err := url.Parse(metadata.EndSessionEndpoint)
	if err != nil {
		return web.Fail(issuer.error("the end session endpoint is invalid: %v", err))
	}
	query := end.Query()
	maps.Copy(query, options.Params)
	for name, value := range map[string]string{
		"client_id":                issuer.config.ClientID,
		"id_token_hint":            hint,
		"post_logout_redirect_uri": returnTo,
		"state":                    options.State,
	} {
		if value != "" {
			query.Set(name, value)
		}
	}
	end.RawQuery = query.Encode()

	return inertia.Location(end.String())
}

// Revoke revokes an access or refresh token at the provider's revocation
// endpoint (RFC 7009), such as the refresh token in a [social.Token] when the
// user logs out. hint is access_token, refresh_token, or "".
//
// Revoke returns a [*social.ProviderError] when the provider has no
// revocation endpoint or refuses, and an HTTP 404 error for an unknown
// provider.
func Revoke(ctx context.Context, provider social.Provider, token, hint string) error {
	issuer, err := issuerOf(ctx, provider)
	if err != nil {
		return err
	}
	metadata, err := issuer.Metadata(ctx)
	if err != nil {
		return err
	}
	if metadata.RevocationEndpoint == "" {
		return issuer.error("the provider has no revocation endpoint")
	}

	form := url.Values{"token": {token}}
	if hint != "" {
		form.Set("token_type_hint", hint)
	}
	status, body, err := issuer.postForm(ctx, metadata, metadata.RevocationEndpoint, form)
	if err != nil {
		return issuer.error("couldn't reach the revocation endpoint: %v", err)
	}
	if status < 200 || status > 299 {
		return issuer.error("the provider refused to revoke the token with HTTP %d: %s", status, cmp.Or(oauthError(body), truncate(body)))
	}

	return nil
}
