// Package oidctest is a fake OpenID Connect provider for tests: discovery,
// JWKS, authorization with PKCE, token, user info, end session, and
// revocation endpoints on an httptest server, with signed ID tokens and
// back-channel logout tokens whose claims a test can change.
//
// Start one, and point the application's provider at it:
//
//	provider := oidctest.New(t)
//	client := laraveltest.New(t, options, laraveltest.Env(provider.Env("acme")))
//
//	provider.Login(client.WithoutRedirects(), "/auth/acme/redirect").AssertRedirect("/dashboard")
//
// [Provider.Login] follows the application's redirect to the provider, signs
// in as [Provider.User], and returns the application's response to the
// callback.
package oidctest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.laravel.com/webtest"
)

// LogoutEvent is the event a back-channel logout token carries.
const LogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// User is who signs in at the provider.
type User struct {
	// Subject is the sub claim, the user's ID at the provider.
	Subject string
	// SID is the provider's session ID, sent as the ID token's sid claim
	// when set.
	SID               string
	Name              string
	Email             string
	EmailVerified     bool
	PreferredUsername string
	Picture           string
	// Claims are added to the ID token's and user info's claims.
	Claims map[string]any
}

// claims returns the user's standard claims and Claims.
func (u User) claims() map[string]any {
	claims := map[string]any{"sub": u.Subject}
	for name, value := range map[string]string{"name": u.Name, "email": u.Email, "preferred_username": u.PreferredUsername, "picture": u.Picture} {
		if value != "" {
			claims[name] = value
		}
	}
	if u.Email != "" {
		claims["email_verified"] = u.EmailVerified
	}
	maps.Copy(claims, u.Claims)

	return claims
}

// Provider is a fake OpenID Connect provider. Its methods are safe for
// concurrent use.
type Provider struct {
	// Issuer is the issuer identifier, the URL of the provider's server.
	Issuer string
	// ClientID and ClientSecret are the client the provider accepts.
	ClientID     string
	ClientSecret string

	t      testing.TB
	server *httptest.Server

	mu       sync.Mutex
	alg      string
	keys     []*signingKey
	user     User
	now      func() time.Time
	grants   map[string]*grant
	access   map[string]User
	requests map[string]int
	ended    []url.Values
	revoked  []string

	idTokenHooks   []func(claims map[string]any)
	headerHooks    []func(header map[string]any)
	replaceHooks   []func(token string) string
	userInfoHooks  []func(claims map[string]any)
	discoveryHooks []func(document map[string]any)
	userInfoJWT    bool
}

// A grant is an authorization code waiting for the token endpoint.
type grant struct {
	clientID    string
	redirectURI string
	challenge   string
	nonce       string
	scope       string
	user        User
	authTime    time.Time
}

// Option configures a [Provider].
type Option func(p *Provider)

// WithAlgorithm signs tokens with alg: RS256 (the default), RS384, RS512,
// PS256, PS384, PS512, ES256, ES384, ES512, or EdDSA.
func WithAlgorithm(alg string) Option {
	return func(p *Provider) { p.alg = alg }
}

// WithClient sets the client the provider accepts, client-id and
// client-secret unless set. An empty secret makes it a public client.
func WithClient(id, secret string) Option {
	return func(p *Provider) { p.ClientID, p.ClientSecret = id, secret }
}

// WithUser sets who signs in, as [Provider.SetUser] does.
func WithUser(user User) Option {
	return func(p *Provider) { p.user = user }
}

// New starts a provider, which stops when the test ends. Unless changed,
// its client is client-id with the secret client-secret, it signs with
// RS256, and the user who signs in is user-1, Taylor Otwell, with the
// verified email address taylor@example.com.
func New(t testing.TB, options ...Option) *Provider {
	t.Helper()

	p := &Provider{
		ClientID:     "client-id",
		ClientSecret: "client-secret",
		t:            t,
		alg:          "RS256",
		user: User{
			Subject:           "user-1",
			Name:              "Taylor Otwell",
			Email:             "taylor@example.com",
			EmailVerified:     true,
			PreferredUsername: "taylor",
			Picture:           "https://example.com/taylor.png",
		},
		now:      time.Now,
		grants:   map[string]*grant{},
		access:   map[string]User{},
		requests: map[string]int{},
	}
	for _, option := range options {
		option(p)
	}
	key, err := newSigningKey(p.alg)
	if err != nil {
		t.Fatalf("oidctest: %v", err)
	}
	p.keys = []*signingKey{key}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET /jwks", p.jwks)
	mux.HandleFunc("GET /authorize", p.authorizeEndpoint)
	mux.HandleFunc("POST /token", p.token)
	mux.HandleFunc("/userinfo", p.userInfo)
	mux.HandleFunc("GET /logout", p.endSession)
	mux.HandleFunc("POST /revoke", p.revoke)
	p.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.requests[r.URL.Path]++
		p.mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	p.Issuer = p.server.URL
	t.Cleanup(p.server.Close)

	return p
}

// Env returns the variables that configure the provider as name in an
// application, for laraveltest.Env.
func (p *Provider) Env(name string) map[string]string {
	prefix := strings.ReplaceAll(strings.ToUpper(name), "-", "_")

	return map[string]string{
		"OIDC_PROVIDERS":          name,
		prefix + "_ISSUER":        p.Issuer,
		prefix + "_CLIENT_ID":     p.ClientID,
		prefix + "_CLIENT_SECRET": p.ClientSecret,
	}
}

// URL returns the URL of path on the provider's server, such as /token.
func (p *Provider) URL(path string) string {
	return p.Issuer + path
}

// SetUser sets who signs in from now on.
func (p *Provider) SetUser(user User) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.user = user
}

// User returns who signs in.
func (p *Provider) User() User {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.user
}

// SetClock sets the provider's clock, which the iat, exp, and auth_time of
// its tokens come from.
func (p *Provider) SetClock(now func() time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.now = now
}

// ChangeIDTokens changes the claims of every ID token issued from now on,
// after the provider fills them in, such as to test a wrong aud. Changes add
// up, and nil removes them.
func (p *Provider) ChangeIDTokens(change func(claims map[string]any)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if change == nil {
		p.idTokenHooks = nil

		return
	}
	p.idTokenHooks = append(p.idTokenHooks, change)
}

// ChangeIDTokenHeaders changes the header of every ID token issued from
// now on, such as to name another alg or kid, like [Provider.ChangeIDTokens].
// The token is still signed with the provider's key.
func (p *Provider) ChangeIDTokenHeaders(change func(header map[string]any)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if change == nil {
		p.headerHooks = nil

		return
	}
	p.headerHooks = append(p.headerHooks, change)
}

// ReplaceIDTokens replaces every ID token issued from now on with what
// replace returns for it, such as the token with a corrupted signature, like
// [Provider.ChangeIDTokens].
func (p *Provider) ReplaceIDTokens(replace func(token string) string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if replace == nil {
		p.replaceHooks = nil

		return
	}
	p.replaceHooks = append(p.replaceHooks, replace)
}

// ChangeUserInfo changes the claims the user info endpoint returns, like
// [Provider.ChangeIDTokens].
func (p *Provider) ChangeUserInfo(change func(claims map[string]any)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if change == nil {
		p.userInfoHooks = nil

		return
	}
	p.userInfoHooks = append(p.userInfoHooks, change)
}

// ChangeDiscovery changes the discovery document, like
// [Provider.ChangeIDTokens], such as to remove its end_session_endpoint.
func (p *Provider) ChangeDiscovery(change func(document map[string]any)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if change == nil {
		p.discoveryHooks = nil

		return
	}
	p.discoveryHooks = append(p.discoveryHooks, change)
}

// SignUserInfo makes the user info endpoint answer with a signed JWT
// (application/jwt) instead of JSON.
func (p *Provider) SignUserInfo(signed bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.userInfoJWT = signed
}

// RotateKeys replaces the provider's signing key with a new one, as a
// provider rotating its keys does, so tokens signed from now on name a key
// ID the application hasn't seen.
func (p *Provider) RotateKeys() {
	p.mu.Lock()
	defer p.mu.Unlock()
	key, err := newSigningKey(p.alg)
	if err != nil {
		p.t.Fatalf("oidctest: %v", err)
	}
	p.keys = []*signingKey{key}
}

// PublicKeyPEM returns the current signing key's public key in PEM, for an
// application that verifies the provider's tokens with a configured key.
func (p *Provider) PublicKeyPEM() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	der, err := x509.MarshalPKIXPublicKey(p.keys[0].signer.Public())
	if err != nil {
		p.t.Fatalf("oidctest: %v", err)
	}

	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// Requests returns how many requests the provider's server has had for
// path, such as /.well-known/openid-configuration or /jwks.
func (p *Provider) Requests(path string) int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.requests[path]
}

// EndSessions returns the query of each request to the end session
// endpoint, oldest first.
func (p *Provider) EndSessions() []url.Values {
	p.mu.Lock()
	defer p.mu.Unlock()

	return slices.Clone(p.ended)
}

// Revoked returns the tokens revoked at the revocation endpoint.
func (p *Provider) Revoked() []string {
	p.mu.Lock()
	defer p.mu.Unlock()

	return slices.Clone(p.revoked)
}

// Browser is a test client that doesn't follow redirects, such as
// laraveltest's client.WithoutRedirects().
type Browser interface {
	Get(path string) *webtest.Response
}

// Login logs in through the application: it gets redirectPath, a route that
// redirects to the provider, signs in as [Provider.User], and returns the
// application's response to the callback. It fails the test when the route
// doesn't redirect to the provider or the provider refuses the request.
func (p *Provider) Login(browser Browser, redirectPath string) *webtest.Response {
	p.t.Helper()

	callback := p.callbackFrom(browser, redirectPath, p.Authorize)

	return browser.Get(callback)
}

// LoginDenied is [Provider.Login] for a user who cancels at the provider.
func (p *Provider) LoginDenied(browser Browser, redirectPath string) *webtest.Response {
	p.t.Helper()

	callback := p.callbackFrom(browser, redirectPath, p.Deny)

	return browser.Get(callback)
}

func (p *Provider) callbackFrom(browser Browser, redirectPath string, answer func(string) (string, error)) string {
	p.t.Helper()

	res := browser.Get(redirectPath)
	location := res.Header.Get("X-Inertia-Location")
	if location == "" {
		location = res.Header.Get("Location")
	}
	if location == "" {
		p.t.Fatalf("oidctest: %s answered with HTTP %d, not a redirect to the provider: %s", redirectPath, res.Status, res.Body)
	}
	callback, err := answer(location)
	if err != nil {
		p.t.Fatalf("oidctest: %v", err)
	}
	u, err := url.Parse(callback)
	if err != nil {
		p.t.Fatalf("oidctest: %v", err)
	}

	return u.RequestURI()
}

// Authorize answers an authorization request as the provider does when
// [Provider.User] approves it, and returns the callback URL with the code.
// It returns an error for a request the provider would refuse: another
// client, no redirect_uri or openid scope, or no S256 code challenge.
func (p *Provider) Authorize(authorizeURL string) (string, error) {
	query, err := p.authorizationRequest(authorizeURL)
	if err != nil {
		return "", err
	}

	p.mu.Lock()
	code := rand.Text()
	p.grants[code] = &grant{
		clientID:    query.Get("client_id"),
		redirectURI: query.Get("redirect_uri"),
		challenge:   query.Get("code_challenge"),
		nonce:       query.Get("nonce"),
		scope:       query.Get("scope"),
		user:        p.user,
		authTime:    p.now(),
	}
	p.mu.Unlock()

	return callback(query, url.Values{"code": {code}, "iss": {p.Issuer}}), nil
}

// Deny answers an authorization request as the provider does when the user
// cancels, and returns the callback URL with error=access_denied.
func (p *Provider) Deny(authorizeURL string) (string, error) {
	query, err := p.authorizationRequest(authorizeURL)
	if err != nil {
		return "", err
	}

	return callback(query, url.Values{"error": {"access_denied"}, "iss": {p.Issuer}}), nil
}

func (p *Provider) authorizationRequest(authorizeURL string) (url.Values, error) {
	u, err := url.Parse(authorizeURL)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(authorizeURL, p.Issuer+"/authorize") {
		return nil, fmt.Errorf("%s isn't the provider's authorization endpoint", authorizeURL)
	}
	query := u.Query()
	switch {
	case query.Get("client_id") != p.ClientID:
		return nil, fmt.Errorf("the authorization request is for the client %q, not %q", query.Get("client_id"), p.ClientID)
	case query.Get("redirect_uri") == "":
		return nil, errors.New("the authorization request has no redirect_uri")
	case query.Get("response_type") != "code":
		return nil, errors.New("the authorization request's response_type isn't code")
	case !slices.Contains(strings.Fields(query.Get("scope")), "openid"):
		return nil, errors.New("the authorization request doesn't ask for the openid scope")
	case query.Get("code_challenge") == "" || query.Get("code_challenge_method") != "S256":
		return nil, errors.New("the authorization request has no S256 code challenge")
	}

	return query, nil
}

func callback(query url.Values, params url.Values) string {
	redirect, _ := url.Parse(query.Get("redirect_uri"))
	values := redirect.Query()
	maps.Copy(values, params)
	if state := query.Get("state"); state != "" {
		values.Set("state", state)
	}
	redirect.RawQuery = values.Encode()

	return redirect.String()
}

// Sign signs claims as the provider's current key, with the header typ JWT.
func (p *Provider) Sign(claims map[string]any) string {
	return p.SignWithHeader(map[string]any{"typ": "JWT"}, claims)
}

// SignWithHeader signs claims as the provider's current key, with header's
// fields added to alg and kid, or replacing them.
func (p *Provider) SignWithHeader(header, claims map[string]any) string {
	p.mu.Lock()
	key := p.keys[0]
	p.mu.Unlock()

	token, err := key.sign(header, claims)
	if err != nil {
		p.t.Fatalf("oidctest: %v", err)
	}

	return token
}

// LogoutToken returns a back-channel logout token for subject and sid, an
// empty one leaving its claim out.
func (p *Provider) LogoutToken(subject, sid string) string {
	return p.LogoutTokenWith(func(_, claims map[string]any) {
		if subject != "" {
			claims["sub"] = subject
		}
		if sid != "" {
			claims["sid"] = sid
		}
	})
}

// LogoutTokenWith returns a back-channel logout token after change changes
// its header and claims. They start as a valid token for the provider's
// client, with typ logout+jwt, a fresh jti, the logout event, and no sub or
// sid.
func (p *Provider) LogoutTokenWith(change func(header, claims map[string]any)) string {
	p.mu.Lock()
	now := p.now()
	p.mu.Unlock()

	header := map[string]any{"typ": "logout+jwt"}
	claims := map[string]any{
		"iss":    p.Issuer,
		"aud":    p.ClientID,
		"iat":    now.Unix(),
		"exp":    now.Add(2 * time.Minute).Unix(),
		"jti":    rand.Text(),
		"events": map[string]any{LogoutEvent: map[string]any{}},
	}
	change(header, claims)

	return p.SignWithHeader(header, claims)
}

func (p *Provider) discovery(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()

	document := map[string]any{
		"issuer":                                         p.Issuer,
		"authorization_endpoint":                         p.Issuer + "/authorize",
		"token_endpoint":                                 p.Issuer + "/token",
		"userinfo_endpoint":                              p.Issuer + "/userinfo",
		"jwks_uri":                                       p.Issuer + "/jwks",
		"end_session_endpoint":                           p.Issuer + "/logout",
		"revocation_endpoint":                            p.Issuer + "/revoke",
		"response_types_supported":                       []string{"code"},
		"subject_types_supported":                        []string{"public"},
		"id_token_signing_alg_values_supported":          []string{p.alg},
		"scopes_supported":                               []string{"openid", "email", "profile", "offline_access"},
		"token_endpoint_auth_methods_supported":          []string{"client_secret_basic", "client_secret_post"},
		"code_challenge_methods_supported":               []string{"S256"},
		"backchannel_logout_supported":                   true,
		"backchannel_logout_session_supported":           true,
		"authorization_response_iss_parameter_supported": true,
	}
	for _, change := range p.discoveryHooks {
		change(document)
	}
	writeJSON(w, http.StatusOK, document)
}

func (p *Provider) jwks(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()

	keys := []map[string]any{}
	for _, key := range p.keys {
		keys = append(keys, key.jwk())
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

// authorizeEndpoint approves an authorization request for a browser that
// reaches the provider over HTTP, redirecting to the callback.
func (p *Provider) authorizeEndpoint(w http.ResponseWriter, r *http.Request) {
	location, err := p.Authorize(p.Issuer + r.URL.RequestURI())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)

		return
	}
	http.Redirect(w, r, location, http.StatusFound)
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", err.Error())

		return
	}
	if !p.authenticated(r) {
		oauthError(w, http.StatusUnauthorized, "invalid_client", "The client couldn't be authenticated.")

		return
	}
	if r.PostForm.Get("grant_type") != "authorization_code" {
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "")

		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	code := r.PostForm.Get("code")
	issued, ok := p.grants[code]
	delete(p.grants, code)
	challenge := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	switch {
	case !ok:
		oauthError(w, http.StatusBadRequest, "invalid_grant", "The code is invalid or was already used.")

		return
	case issued.redirectURI != r.PostForm.Get("redirect_uri"):
		oauthError(w, http.StatusBadRequest, "invalid_grant", "The redirect_uri doesn't match.")

		return
	case base64.RawURLEncoding.EncodeToString(challenge[:]) != issued.challenge:
		oauthError(w, http.StatusBadRequest, "invalid_grant", "The code_verifier doesn't match.")

		return
	}

	accessToken := rand.Text()
	p.access[accessToken] = issued.user
	now := p.now()
	claims := issued.user.claims()
	maps.Copy(claims, map[string]any{
		"iss":       p.Issuer,
		"aud":       p.ClientID,
		"iat":       now.Unix(),
		"exp":       now.Add(time.Hour).Unix(),
		"auth_time": issued.authTime.Unix(),
		"at_hash":   tokenHash(p.alg, accessToken),
	})
	if issued.nonce != "" {
		claims["nonce"] = issued.nonce
	}
	if issued.user.SID != "" {
		claims["sid"] = issued.user.SID
	}
	for _, change := range p.idTokenHooks {
		change(claims)
	}
	header := map[string]any{"typ": "JWT"}
	for _, change := range p.headerHooks {
		change(header)
	}
	idToken, err := p.keys[0].sign(header, claims)
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error", err.Error())

		return
	}
	for _, replace := range p.replaceHooks {
		idToken = replace(idToken)
	}

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  accessToken,
		"token_type":    "Bearer",
		"expires_in":    3600,
		"refresh_token": rand.Text(),
		"scope":         issued.scope,
		"id_token":      idToken,
	})
}

// authenticated checks the client's credentials, in the Authorization header
// or the form.
func (p *Provider) authenticated(r *http.Request) bool {
	id, secret, basic := r.BasicAuth()
	if basic {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}

	return id == p.ClientID && subtle.ConstantTimeCompare([]byte(secret), []byte(p.ClientSecret)) == 1
}

func (p *Provider) userInfo(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()

	user, ok := p.access[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		w.WriteHeader(http.StatusUnauthorized)

		return
	}
	claims := user.claims()
	if p.userInfoJWT {
		claims["iss"], claims["aud"] = p.Issuer, p.ClientID
	}
	for _, change := range p.userInfoHooks {
		change(claims)
	}
	if !p.userInfoJWT {
		writeJSON(w, http.StatusOK, claims)

		return
	}
	signed, err := p.keys[0].sign(map[string]any{"typ": "JWT"}, claims)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)

		return
	}
	w.Header().Set("Content-Type", "application/jwt")
	_, _ = w.Write([]byte(signed))
}

func (p *Provider) endSession(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	p.mu.Lock()
	p.ended = append(p.ended, query)
	p.mu.Unlock()

	redirect := query.Get("post_logout_redirect_uri")
	if redirect == "" {
		_, _ = w.Write([]byte("You have been logged out."))

		return
	}
	u, err := url.Parse(redirect)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)

		return
	}
	if state := query.Get("state"); state != "" {
		values := u.Query()
		values.Set("state", state)
		u.RawQuery = values.Encode()
	}
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (p *Provider) revoke(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || !p.authenticated(r) {
		oauthError(w, http.StatusUnauthorized, "invalid_client", "")

		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	token := r.PostForm.Get("token")
	p.revoked = append(p.revoked, token)
	delete(p.access, token)
	w.WriteHeader(http.StatusOK)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func oauthError(w http.ResponseWriter, status int, code, description string) {
	body := map[string]string{"error": code}
	if description != "" {
		body["error_description"] = description
	}
	writeJSON(w, status, body)
}

// tokenHash is an at_hash: the left half of the token's hash with alg's hash
// function.
func tokenHash(alg, token string) string {
	var sum []byte
	switch {
	case strings.HasSuffix(alg, "384"):
		h := sha512.Sum384([]byte(token))
		sum = h[:]
	case strings.HasSuffix(alg, "512"), alg == "EdDSA":
		h := sha512.Sum512([]byte(token))
		sum = h[:]
	default:
		h := sha256.Sum256([]byte(token))
		sum = h[:]
	}

	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
}

// A signingKey is one of the provider's private keys.
type signingKey struct {
	kid    string
	alg    string
	signer crypto.Signer
}

// rsaKeys are RSA keys made once per test binary, since making one takes a
// while and each provider and rotation needs one.
var rsaKeys struct {
	sync.Mutex
	keys []*rsa.PrivateKey
	next int
}

const rsaPoolSize = 4

func rsaKey() (*rsa.PrivateKey, error) {
	rsaKeys.Lock()
	defer rsaKeys.Unlock()
	i := rsaKeys.next % rsaPoolSize
	rsaKeys.next++
	if i < len(rsaKeys.keys) {
		return rsaKeys.keys[i], nil
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	rsaKeys.keys = append(rsaKeys.keys, key)

	return key, nil
}

func newSigningKey(alg string) (*signingKey, error) {
	key := &signingKey{kid: strings.ToLower(rand.Text()[:12]), alg: alg}
	var err error
	switch alg {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		key.signer, err = rsaKey()
	case "ES256":
		key.signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ES384":
		key.signer, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "ES512":
		key.signer, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case "EdDSA":
		_, key.signer, err = ed25519.GenerateKey(rand.Reader)
	default:
		return nil, fmt.Errorf("the algorithm %q isn't supported", alg)
	}

	return key, err
}

func (k *signingKey) hash() crypto.Hash {
	switch {
	case strings.HasSuffix(k.alg, "384"):
		return crypto.SHA384
	case strings.HasSuffix(k.alg, "512"):
		return crypto.SHA512
	}

	return crypto.SHA256
}

// sign returns a compact JWS of claims, with header's fields added to alg
// and kid.
func (k *signingKey) sign(header, claims map[string]any) (string, error) {
	fields := map[string]any{"alg": k.alg, "kid": k.kid}
	maps.Copy(fields, header)
	encodedHeader, err := json.Marshal(fields)
	if err != nil {
		return "", err
	}
	encodedClaims, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(encodedHeader) + "." + base64.RawURLEncoding.EncodeToString(encodedClaims)

	var signature []byte
	switch signer := k.signer.(type) {
	case ed25519.PrivateKey:
		signature = ed25519.Sign(signer, []byte(input))
	case *ecdsa.PrivateKey:
		digest := digest(k.hash(), input)
		r, s, err := ecdsa.Sign(rand.Reader, signer, digest)
		if err != nil {
			return "", err
		}
		size := (signer.Curve.Params().BitSize + 7) / 8
		signature = append(r.FillBytes(make([]byte, size)), s.FillBytes(make([]byte, size))...)
	case *rsa.PrivateKey:
		digest := digest(k.hash(), input)
		if strings.HasPrefix(k.alg, "PS") {
			signature, err = rsa.SignPSS(rand.Reader, signer, k.hash(), digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		} else {
			signature, err = rsa.SignPKCS1v15(rand.Reader, signer, k.hash(), digest)
		}
		if err != nil {
			return "", err
		}
	}

	return input + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func digest(hash crypto.Hash, input string) []byte {
	h := hash.New()
	h.Write([]byte(input))

	return h.Sum(nil)
}

// jwk returns the public key as a JSON Web Key.
func (k *signingKey) jwk() map[string]any {
	encode := base64.RawURLEncoding.EncodeToString
	key := map[string]any{"kid": k.kid, "alg": k.alg, "use": "sig"}
	switch public := k.signer.Public().(type) {
	case *rsa.PublicKey:
		key["kty"], key["n"], key["e"] = "RSA", encode(public.N.Bytes()), encode(big.NewInt(int64(public.E)).Bytes())
	case *ecdsa.PublicKey:
		size := (public.Curve.Params().BitSize + 7) / 8
		point, _ := public.Bytes()
		key["kty"], key["crv"] = "EC", public.Curve.Params().Name
		key["x"], key["y"] = encode(point[1:1+size]), encode(point[1+size:])
	case ed25519.PublicKey:
		key["kty"], key["crv"], key["x"] = "OKP", "Ed25519", encode(public)
	}

	return key
}
