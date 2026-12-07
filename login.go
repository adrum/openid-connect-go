package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/auth/social"
	"go.laravel.com/date"
	"go.laravel.com/inertia"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// Options customizes the authorization redirect sent by [RedirectWith].
type Options struct {
	// Scopes are asked for besides the provider's, such as offline_access
	// for a refresh token.
	Scopes []string
	// Params adds query parameters to the authorization URL, such as prompt,
	// login_hint, or acr_values. [RedirectWith] panics if Params sets one the
	// login manages: client_id, redirect_uri, response_type, scope, state,
	// code_challenge, code_challenge_method, nonce, or max_age.
	Params url.Values
	// MaxAge asks the provider to authenticate the user again if they last
	// did so longer ago, and the login then checks the ID token's auth_time.
	// It's rounded to seconds, and zero doesn't send max_age; to always
	// authenticate again, set Params' prompt to login.
	MaxAge time.Duration
}

// reserved are the parameters the login sets on the authorization URL.
var reserved = []string{"client_id", "redirect_uri", "response_type", "scope", "state", "code_challenge", "code_challenge_method", "nonce", "max_age"}

// A pendingLogin is a login waiting for its callback, kept in the session.
type pendingLogin struct {
	State       string `json:"state"`
	Verifier    string `json:"verifier"`
	Nonce       string `json:"nonce"`
	CallbackURL string `json:"callback_url"`
	// MaxAge is Options.MaxAge in seconds, or 0.
	MaxAge int64 `json:"max_age,omitempty"`
}

func pendingKey(provider social.Provider) string {
	return "_oidc.pending." + string(provider)
}

// Redirect sends the user to the provider to log in, asking for openid,
// email, profile, and the provider's configured scopes. It keeps the
// login's state, PKCE verifier, and nonce in the session for [User]. On
// Inertia visits it responds with HTTP 409 and X-Inertia-Location, so the
// browser performs a full page visit to the provider.
//
// Redirect fails with HTTP 404 for an unknown provider,
// social.ErrNotConfigured while the provider has no client ID, and a
// [*social.ProviderError] when the provider can't be discovered. It panics
// if r has no session.
func Redirect(r *web.Request, provider social.Provider) *web.Response {
	return RedirectWith(r, provider, Options{})
}

// RedirectWith starts a login like [Redirect], adding the scopes and
// parameters in options:
//
//	return oidc.RedirectWith(r, "acme", oidc.Options{Params: url.Values{"prompt": {"login"}}})
//
// It panics if [Options.Params] sets a reserved parameter or if r has no
// session.
func RedirectWith(r *web.Request, provider social.Provider, options Options) *web.Response {
	for name := range options.Params {
		if slices.Contains(reserved, name) {
			panic(fmt.Sprintf("oidc: the login sets the %s parameter itself", name))
		}
	}
	issuer, err := issuerOf(r, provider)
	if err != nil {
		return web.Fail(err)
	}
	if err := issuer.configured(r); err != nil {
		return web.Fail(err)
	}
	metadata, err := issuer.Metadata(r)
	if err != nil {
		return web.Fail(err)
	}

	login := pendingLogin{
		State:       rand.Text(),
		Verifier:    rand.Text() + rand.Text(),
		Nonce:       rand.Text(),
		CallbackURL: callbackURL(r, provider, issuer.config.RedirectURI),
		MaxAge:      int64(options.MaxAge.Round(time.Second) / time.Second),
	}
	authorize, err := url.Parse(metadata.AuthorizationEndpoint)
	if err != nil {
		return web.Fail(issuer.error("the authorization endpoint is invalid: %v", err))
	}
	scopes := issuer.config.scopes()
	for _, scope := range options.Scopes {
		if !slices.Contains(scopes, scope) {
			scopes = append(scopes, scope)
		}
	}
	challenge := sha256.Sum256([]byte(login.Verifier))

	// The endpoint may carry parameters of its own, which the login's join.
	query := authorize.Query()
	maps.Copy(query, options.Params)
	for name, value := range map[string]string{
		"client_id":             issuer.config.ClientID,
		"redirect_uri":          login.CallbackURL,
		"response_type":         "code",
		"scope":                 strings.Join(scopes, " "),
		"state":                 login.State,
		"code_challenge":        base64.RawURLEncoding.EncodeToString(challenge[:]),
		"code_challenge_method": "S256",
		"nonce":                 login.Nonce,
	} {
		query.Set(name, value)
	}
	if login.MaxAge > 0 {
		query.Set("max_age", strconv.FormatInt(login.MaxAge, 10))
	}
	authorize.RawQuery = query.Encode()

	r.Session().Put(pendingKey(provider), login)

	return inertia.Location(authorize.String())
}

func callbackURL(r *web.Request, provider social.Provider, configured string) string {
	if configured != "" {
		return urls.To(r, configured)
	}

	return urls.To(r, "/auth/"+string(provider)+"/callback")
}

// Login is a completed login: the user's profile, and the verified ID token
// it came with.
type Login struct {
	// Profile is the user, as [User] returns it.
	Profile *social.Profile
	// IDToken is the ID token as the provider issued it, a signed JWT. Send
	// it back as the id_token_hint of a [LogoutWith] that runs in another
	// session than the login's, such as from a queued job.
	IDToken string
	// Claims are the ID token's claims alone, all verified, while
	// Profile.Raw also holds the user info endpoint's.
	Claims map[string]any
	// SID is the provider's session ID, the ID token's sid claim, which a
	// back-channel logout names. It's empty when the provider sends none.
	SID string
}

// User completes the login that [Redirect] started and returns the user's
// profile, as social.User does:
//
//   - ID is the user's sub, and Provider the provider's name.
//   - Name, Email, Nickname (preferred_username), and Avatar (picture) come
//     from the ID token's claims, updated with the user info endpoint's when
//     its sub matches.
//   - EmailVerified is true only when the provider sends email_verified: true.
//   - Raw holds every claim, such as sid or a custom roles claim.
//   - Token holds the access and refresh tokens.
//
// Before it returns, User checks the callback's state against the session,
// exchanges the code with the PKCE verifier, and verifies the ID token: its
// signature against the provider's keys, its iss, aud, azp, exp, iat, nbf,
// nonce, at_hash, and, when [Options.MaxAge] was set, auth_time.
//
// User returns social.ErrDenied if the user cancelled at the provider,
// social.ErrInvalidState if the callback doesn't match a pending login in
// the session, social.ErrNotConfigured while the provider has no client ID,
// a [*social.ProviderError] if the provider fails or anything it returned
// fails a check, or an HTTP 404 error for an unknown provider. It panics if
// r has no session.
func User(r *web.Request, provider social.Provider) (*social.Profile, error) {
	login, err := Callback(r, provider)
	if err != nil {
		return nil, err
	}

	return login.Profile, nil
}

// Callback completes a login like [User], and also returns the verified ID
// token.
func Callback(r *web.Request, provider social.Provider) (*Login, error) {
	issuer, err := issuerOf(r, provider)
	if err != nil {
		return nil, err
	}
	if err := issuer.configured(r); err != nil {
		return nil, err
	}
	metadata, err := issuer.Metadata(r)
	if err != nil {
		return nil, err
	}
	pending, code, err := issuer.callback(r, metadata)
	if err != nil {
		return nil, err
	}

	issued, err := issuer.exchange(r, metadata, pending, code)
	if err != nil {
		return nil, err
	}
	claims, err := issuer.verifyIDToken(r, metadata, issued, pending)
	if err != nil {
		return nil, err
	}

	all := maps.Clone(claims)
	if !issuer.config.SkipUserInfo && metadata.UserInfoEndpoint != "" {
		info, err := issuer.userInfo(r, metadata, issued.AccessToken)
		if err != nil {
			return nil, err
		}
		if text(info, "sub") != text(claims, "sub") {
			return nil, issuer.error("the user info is for another user than the ID token")
		}
		mergeUserInfo(all, info)
	}

	now := date.Now(r)
	profile := profileOf(all)
	profile.Provider, profile.Token = provider, issued.token(now)
	login := &Login{Profile: profile, IDToken: issued.IDToken, Claims: claims, SID: text(claims, "sid")}

	r.Session().Put(loginKey, sessionLogin{
		Provider: provider,
		Subject:  profile.ID,
		SID:      login.SID,
		IDToken:  login.IDToken,
		At:       now.Unix(),
	})

	return login, nil
}

// callback checks the callback's state against the session's pending login,
// consumes the pending login once its state matches, and returns it with
// the callback's code.
func (i *Issuer) callback(r *web.Request, metadata *Metadata) (pendingLogin, string, error) {
	s := r.Session()
	login, ok := s.Value[pendingLogin](pendingKey(i.name))
	query := r.URL.Query()
	if !ok || subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(login.State)) != 1 {
		return pendingLogin{}, "", social.ErrInvalidState
	}
	s.Forget(pendingKey(i.name))

	// RFC 9207: a callback naming another issuer came from a provider the
	// user was sent to by mistake, or by an attacker mixing providers up.
	switch iss, sent := query.Get("iss"), query.Has("iss"); {
	case sent && iss != metadata.Issuer:
		return pendingLogin{}, "", i.error("the callback names the issuer %q, not %q", iss, metadata.Issuer)
	case !sent && metadata.AuthorizationResponseIssParameterSupported:
		return pendingLogin{}, "", i.error("the callback names no issuer, which the provider says it sends")
	}

	if reason := query.Get("error"); reason != "" {
		if reason == "access_denied" {
			return pendingLogin{}, "", social.ErrDenied
		}
		if description := query.Get("error_description"); description != "" {
			reason += ": " + description
		}

		return pendingLogin{}, "", i.error("the provider returned %s to the callback", reason)
	}
	code := query.Get("code")
	if code == "" {
		return pendingLogin{}, "", social.ErrInvalidState
	}

	return login, code, nil
}

// tokens is the token endpoint's response.
type tokens struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    any    `json:"expires_in"`
	Scope        string `json:"scope"`
	IDToken      string `json:"id_token"`
}

func (t *tokens) token(now time.Time) social.Token {
	token := social.Token{
		Access:  t.AccessToken,
		Refresh: t.RefreshToken,
		Scopes:  splitList(t.Scope),
	}
	var seconds int64
	switch expires := t.ExpiresIn.(type) {
	case float64:
		seconds = int64(expires)
	case string:
		// Some providers send a number in a string.
		seconds, _ = strconv.ParseInt(expires, 10, 64)
	}
	if seconds > 0 {
		token.ExpiresAt = now.Add(time.Duration(seconds) * time.Second)
	}

	return token
}

// exchange trades the callback's code for the provider's tokens.
func (i *Issuer) exchange(ctx context.Context, metadata *Metadata, login pendingLogin, code string) (*tokens, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {login.CallbackURL},
		"code_verifier": {login.Verifier},
	}
	status, body, err := i.postForm(ctx, metadata, metadata.TokenEndpoint, form)
	if err != nil {
		return nil, i.error("couldn't reach the token endpoint: %v", err)
	}
	if refusal := oauthError(body); refusal != "" {
		return nil, i.error("the provider refused the token exchange with HTTP %d and %s", status, refusal)
	}
	if status < 200 || status > 299 {
		return nil, i.error("the provider refused the token exchange with HTTP %d: %s", status, truncate(body))
	}

	var issued tokens
	if err := json.Unmarshal(body, &issued); err != nil || issued.AccessToken == "" {
		return nil, i.error("the token response is invalid: %s", truncate(body))
	}
	if issued.IDToken == "" {
		return nil, i.error("the token response has no ID token: ask for the openid scope")
	}

	return &issued, nil
}

// postForm posts form to endpoint with the client's credentials, as
// [ProviderConfig.TokenAuthMethod] or the provider's metadata says.
func (i *Issuer) postForm(ctx context.Context, metadata *Metadata, endpoint string, form url.Values) (int, []byte, error) {
	method := i.authMethod(metadata)
	switch method {
	case "client_secret_post":
		form.Set("client_id", i.config.ClientID)
		form.Set("client_secret", i.config.ClientSecret)
	case "none":
		form.Set("client_id", i.config.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if method == "client_secret_basic" {
		// RFC 6749 2.3.1: the ID and secret are form-encoded before they're
		// joined.
		req.SetBasicAuth(url.QueryEscape(i.config.ClientID), url.QueryEscape(i.config.ClientSecret))
	}
	status, _, body, err := i.send(req)

	return status, body, err
}

// authMethod returns how the client authenticates at the token endpoint.
func (i *Issuer) authMethod(metadata *Metadata) string {
	switch {
	case i.config.ClientSecret == "":
		return "none"
	case i.config.TokenAuthMethod != "":
		return i.config.TokenAuthMethod
	case len(metadata.TokenEndpointAuthMethodsSupported) == 0,
		slices.Contains(metadata.TokenEndpointAuthMethodsSupported, "client_secret_basic"):
		// Basic is the default when the provider names none (Discovery 3).
		return "client_secret_basic"
	case slices.Contains(metadata.TokenEndpointAuthMethodsSupported, "client_secret_post"):
		return "client_secret_post"
	}

	return "client_secret_basic"
}

// oauthError returns an OAuth error response's error and description, or ""
// when body isn't one.
func oauthError(body []byte) string {
	var refused struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if json.Unmarshal(body, &refused) != nil || refused.Error == "" {
		return ""
	}
	if refused.Description != "" {
		return refused.Error + ": " + refused.Description
	}

	return refused.Error
}

// verifyIDToken checks the ID token as OpenID Connect Core 3.1.3.7 requires,
// and returns its claims.
func (i *Issuer) verifyIDToken(ctx context.Context, metadata *Metadata, issued *tokens, login pendingLogin) (map[string]any, error) {
	invalid := func(err error) error { return i.error("the ID token %v", err) }

	token, err := i.verify(ctx, issued.IDToken)
	if err != nil {
		return nil, invalid(err)
	}
	claims := token.claims
	now := date.Now(ctx)
	check := claimsCheck{issuer: metadata.Issuer, clientID: i.config.ClientID, now: now, leeway: i.pkg.Leeway, requireExp: true}
	if err := check.check(claims); err != nil {
		return nil, invalid(err)
	}
	if text(claims, "sub") == "" {
		return nil, invalid(errors.New("has no sub"))
	}
	if subtle.ConstantTimeCompare([]byte(text(claims, "nonce")), []byte(login.Nonce)) != 1 {
		return nil, invalid(errors.New("has another nonce than the login's"))
	}
	if login.MaxAge > 0 {
		authTime, ok := numericDate(claims, "auth_time")
		if !ok {
			return nil, invalid(errors.New("has no auth_time, though the login set a max_age"))
		}
		if authTime.Add(time.Duration(login.MaxAge)*time.Second + i.pkg.Leeway).Before(now) {
			return nil, invalid(errors.New("is for an authentication older than the login's max_age"))
		}
	}
	if err := checkTokenHash(claims, token.header.Alg, issued.AccessToken); err != nil {
		return nil, invalid(err)
	}

	return claims, nil
}

// userInfo fetches the user info endpoint's claims with the access token. A
// signed response (application/jwt) is verified like an ID token's
// signature, and its iss and aud checked when present (Core 5.3.2).
func (i *Issuer) userInfo(ctx context.Context, metadata *Metadata, accessToken string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metadata.UserInfoEndpoint, nil)
	if err != nil {
		return nil, i.error("the user info endpoint is invalid: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json, application/jwt")
	status, header, body, err := i.send(req)
	if err != nil {
		return nil, i.error("couldn't reach the user info endpoint: %v", err)
	}
	if status < 200 || status > 299 {
		return nil, i.error("the user info endpoint answered with HTTP %d: %s", status, truncate(body))
	}

	var claims map[string]any
	if mediaType, _, _ := mime.ParseMediaType(header.Get("Content-Type")); mediaType == "application/jwt" {
		token, err := i.verify(ctx, strings.TrimSpace(string(body)))
		if err != nil {
			return nil, i.error("the user info %v", err)
		}
		claims = token.claims
		if iss, ok := claims["iss"]; ok && iss != metadata.Issuer {
			return nil, i.error("the user info was issued by %v, not %q", iss, metadata.Issuer)
		}
		if _, ok := claims["aud"]; ok && !slices.Contains(audiences(claims), i.config.ClientID) {
			return nil, i.error("the user info isn't meant for this application")
		}
	} else if err := json.Unmarshal(body, &claims); err != nil || claims == nil {
		return nil, i.error("the user info is invalid: %s", truncate(body))
	}
	if text(claims, "sub") == "" {
		return nil, i.error("the user info has no sub")
	}

	return claims, nil
}

// tokenClaims describe the ID token rather than the user. The user info
// endpoint never replaces them, since only the ID token's are verified.
var tokenClaims = []string{"iss", "sub", "aud", "azp", "exp", "iat", "nbf", "nonce", "auth_time", "sid", "at_hash", "c_hash", "acr", "amr", "jti"}

// mergeUserInfo adds the user info's claims to the ID token's, where
// they're fresher, keeping the token's own.
func mergeUserInfo(claims, info map[string]any) {
	for name, value := range info {
		if !slices.Contains(tokenClaims, name) {
			claims[name] = value
		}
	}
}

// profileOf maps the standard claims to a profile.
func profileOf(claims map[string]any) *social.Profile {
	email := text(claims, "email")
	verified := claims["email_verified"] == true || claims["email_verified"] == "true"
	name := text(claims, "name")
	if name == "" {
		name = strings.TrimSpace(text(claims, "given_name") + " " + text(claims, "family_name"))
	}

	return &social.Profile{
		ID:            text(claims, "sub"),
		Name:          name,
		Nickname:      text(claims, "preferred_username"),
		Email:         email,
		EmailVerified: verified && email != "",
		Avatar:        text(claims, "picture"),
		Raw:           claims,
	}
}
