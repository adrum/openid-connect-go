package oidc

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"go.laravel.com/auth/social"
	"go.laravel.com/session"
)

// maxResponse bounds what a provider's response may hold.
const maxResponse = 1 << 20

// Metadata is what a provider's discovery document says about it (OpenID
// Connect Discovery 3, Back-Channel Logout 2.1, RP-Initiated Logout 2.1).
type Metadata struct {
	Issuer                                     string   `json:"issuer"`
	AuthorizationEndpoint                      string   `json:"authorization_endpoint"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	UserInfoEndpoint                           string   `json:"userinfo_endpoint,omitempty"`
	JWKSURI                                    string   `json:"jwks_uri,omitempty"`
	EndSessionEndpoint                         string   `json:"end_session_endpoint,omitempty"`
	RevocationEndpoint                         string   `json:"revocation_endpoint,omitempty"`
	ScopesSupported                            []string `json:"scopes_supported,omitempty"`
	IDTokenSigningAlgValuesSupported           []string `json:"id_token_signing_alg_values_supported,omitempty"`
	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported,omitempty"`
	BackchannelLogoutSupported                 bool     `json:"backchannel_logout_supported,omitempty"`
	BackchannelLogoutSessionSupported          bool     `json:"backchannel_logout_session_supported,omitempty"`
	AuthorizationResponseIssParameterSupported bool     `json:"authorization_response_iss_parameter_supported,omitempty"`
}

// Issuers are the OpenID Connect providers the application installed, by
// name. [From] returns them.
type Issuers struct {
	config   Config
	issuers  map[social.Provider]*Issuer
	sessions sessionStore
}

// sessionStore is where back-channel logout destroys sessions, found once
// the application's middleware is known.
type sessionStore struct {
	mu    sync.RWMutex
	store session.Store
}

func (s *sessionStore) get() session.Store {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.store
}

func (s *sessionStore) set(store session.Store) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store = store
}

// Get returns the provider named name, or false when no OpenID Connect
// provider has that name.
func (i *Issuers) Get(name social.Provider) (*Issuer, bool) {
	issuer, ok := i.issuers[name]

	return issuer, ok
}

// All returns every provider, sorted by name.
func (i *Issuers) All() []*Issuer {
	all := make([]*Issuer, 0, len(i.issuers))
	for _, issuer := range i.issuers {
		all = append(all, issuer)
	}
	slices.SortFunc(all, func(a, b *Issuer) int { return strings.Compare(string(a.name), string(b.name)) })

	return all
}

// Config returns the package's settings.
func (i *Issuers) Config() Config {
	return i.config
}

// refresh discovers every provider again, as the oidc:discover tick does.
// One provider failing doesn't stop the others.
func (i *Issuers) refresh(ctx context.Context) error {
	var errs []error
	for _, issuer := range i.All() {
		if _, err := issuer.Discover(ctx); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

// Issuer is one OpenID Connect provider, with what discovery last found at
// its issuer and the keys it signs with.
type Issuer struct {
	name   social.Provider
	config ProviderConfig
	pkg    *Config
	// publicKey is ProviderConfig.PublicKey, parsed.
	publicKey *signingKey

	mu           sync.RWMutex
	metadata     *Metadata
	discoveredAt time.Time
	keys         []*signingKey
	keysURI      string
	keysAt       time.Time

	// discovering and fetching let one request at a time fetch the document
	// or the keys while the others wait for its result.
	discovering sync.Mutex
	fetching    sync.Mutex
}

func newIssuer(name social.Provider, provider ProviderConfig, pkg *Config) *Issuer {
	issuer := &Issuer{name: name, config: provider, pkg: pkg}
	if provider.PublicKey != "" {
		// Config.validate has checked that it parses.
		issuer.publicKey, _ = parsePublicKey(provider.PublicKey)
	}

	return issuer
}

// Name returns the provider's name.
func (i *Issuer) Name() social.Provider {
	return i.name
}

// Config returns the provider's settings.
func (i *Issuer) Config() ProviderConfig {
	return i.config
}

// Metadata returns the provider's discovery document, fetching it when it
// hasn't been fetched yet or is older than [Config.DiscoveryTTL]. When a
// refresh fails, the document fetched before is used until a refresh
// succeeds.
func (i *Issuer) Metadata(ctx context.Context) (*Metadata, error) {
	i.mu.RLock()
	metadata, age := i.metadata, time.Since(i.discoveredAt)
	i.mu.RUnlock()
	if metadata != nil && age < i.pkg.DiscoveryTTL {
		return metadata, nil
	}

	fresh, err := i.Discover(ctx)
	if err != nil && metadata != nil {
		slog.WarnContext(ctx, "oidc: couldn't refresh the discovery document; using the one fetched before", "provider", i.name, "error", err)

		return metadata, nil
	}

	return fresh, err
}

// Discover fetches the discovery document from
// {issuer}/.well-known/openid-configuration and keeps it, replacing what an
// earlier discovery found.
//
// It returns a [*social.ProviderError] when the issuer can't be reached, its
// document can't be read or lacks a required endpoint, or the document names
// another issuer (OpenID Connect Discovery 4.3).
func (i *Issuer) Discover(ctx context.Context) (*Metadata, error) {
	asked := time.Now()
	i.discovering.Lock()
	defer i.discovering.Unlock()

	// Another request may have discovered the provider while this one
	// waited.
	i.mu.RLock()
	metadata, at := i.metadata, i.discoveredAt
	i.mu.RUnlock()
	if metadata != nil && at.After(asked) {
		return metadata, nil
	}

	url := strings.TrimRight(i.config.Issuer, "/") + "/.well-known/openid-configuration"
	var found Metadata
	if err := i.getJSON(ctx, url, &found); err != nil {
		return nil, i.error("couldn't read the discovery document at %s: %v", url, err)
	}
	switch {
	case found.Issuer != i.config.Issuer:
		return nil, i.error("the discovery document names the issuer %q, not %q", found.Issuer, i.config.Issuer)
	case found.AuthorizationEndpoint == "" || found.TokenEndpoint == "":
		return nil, i.error("the discovery document has no authorization or token endpoint")
	case found.JWKSURI == "" && i.publicKey == nil:
		return nil, i.error("the discovery document has no jwks_uri: set the provider's public key")
	}

	i.mu.Lock()
	defer i.mu.Unlock()
	i.metadata, i.discoveredAt = &found, time.Now()
	if i.keysURI != found.JWKSURI {
		// The provider moved its keys, so those fetched before are stale.
		i.keys, i.keysURI, i.keysAt = nil, "", time.Time{}
	}

	return &found, nil
}

// key returns the key that signed a token with kid and alg. A key the cached
// set lacks fetches the set again, at most once per
// [Config.KeysRefetchInterval], since providers rotate their keys.
func (i *Issuer) key(ctx context.Context, kid, alg string) (*signingKey, error) {
	if i.publicKey != nil {
		if !i.publicKey.fits(alg) {
			return nil, fmt.Errorf("is signed with %q, which the configured public key can't verify", alg)
		}

		return i.publicKey, nil
	}

	i.mu.RLock()
	keys, at := i.keys, i.keysAt
	i.mu.RUnlock()
	if key := findKey(keys, kid, alg); key != nil {
		return key, nil
	}
	if !at.IsZero() && time.Since(at) < i.pkg.KeysRefetchInterval {
		return nil, unknownKey(kid)
	}

	i.fetching.Lock()
	defer i.fetching.Unlock()
	// Another request may have fetched the keys while this one waited.
	i.mu.RLock()
	keys, fetchedAt := i.keys, i.keysAt
	i.mu.RUnlock()
	if fetchedAt.After(at) {
		if key := findKey(keys, kid, alg); key != nil {
			return key, nil
		}
		if time.Since(fetchedAt) < i.pkg.KeysRefetchInterval {
			return nil, unknownKey(kid)
		}
	}

	keys, err := i.fetchKeys(ctx)
	if err != nil {
		return nil, err
	}
	if key := findKey(keys, kid, alg); key != nil {
		return key, nil
	}

	return nil, unknownKey(kid)
}

func unknownKey(kid string) error {
	if kid == "" {
		return errors.New("names no key, and the provider has no single key for its algorithm")
	}

	return fmt.Errorf("is signed by the key %q, which the provider doesn't publish", kid)
}

func (i *Issuer) fetchKeys(ctx context.Context) ([]*signingKey, error) {
	metadata, err := i.Metadata(ctx)
	if err != nil {
		return nil, err
	}
	body, err := i.get(ctx, metadata.JWKSURI, nil)
	if err != nil {
		return nil, fmt.Errorf("couldn't be checked: couldn't read the keys at %s: %v", metadata.JWKSURI, err)
	}
	keys, err := parseJWKS(body)
	if err != nil {
		return nil, fmt.Errorf("couldn't be checked: the keys at %s are invalid: %v", metadata.JWKSURI, err)
	}

	i.mu.Lock()
	defer i.mu.Unlock()
	i.keys, i.keysURI, i.keysAt = keys, metadata.JWKSURI, time.Now()

	return keys, nil
}

// verify decodes a compact JWS from the provider and checks its signature.
func (i *Issuer) verify(ctx context.Context, token string) (*jws, error) {
	decoded, err := decodeJWS(token)
	if err != nil {
		return nil, err
	}
	if _, ok := algorithmsByName[decoded.header.Alg]; !ok {
		return nil, fmt.Errorf("is signed with %q, which isn't accepted", decoded.header.Alg)
	}
	key, err := i.key(ctx, decoded.header.Kid, decoded.header.Alg)
	if err != nil {
		return nil, err
	}
	if err := decoded.verify(key); err != nil {
		return nil, err
	}

	return decoded, nil
}

// client returns the HTTP client that calls the provider.
func (i *Issuer) client() *http.Client {
	if i.pkg.HTTPClient != nil {
		return i.pkg.HTTPClient
	}

	return defaultClient
}

var defaultClient = &http.Client{Timeout: 15 * time.Second}

// get fetches url and returns its body, failing on a status other than 2xx.
func (i *Issuer) get(ctx context.Context, url string, header http.Header) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	for name, values := range header {
		req.Header[name] = values
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "application/json")
	}
	status, _, body, err := i.send(req)
	if err != nil {
		return nil, err
	}
	if status < 200 || status > 299 {
		return nil, fmt.Errorf("HTTP %d: %s", status, truncate(body))
	}

	return body, nil
}

func (i *Issuer) getJSON(ctx context.Context, url string, into any) error {
	body, err := i.get(ctx, url, nil)
	if err != nil {
		return err
	}

	return json.Unmarshal(body, into)
}

// send sends req and returns its status, headers, and up to maxResponse
// bytes of its body.
func (i *Issuer) send(req *http.Request) (int, http.Header, []byte, error) {
	res, err := i.client().Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer res.Body.Close()

	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponse))

	return res.StatusCode, res.Header, body, err
}

// error returns a provider error, which responds with HTTP 502.
func (i *Issuer) error(format string, args ...any) error {
	return &social.ProviderError{Provider: i.name, Reason: fmt.Sprintf("%s: ", i.name) + fmt.Sprintf(format, args...)}
}

func truncate(body []byte) string {
	if len(body) > 200 {
		return string(body[:200]) + "..."
	}

	return string(body)
}

// Discover returns the discovery document of the provider named name, as
// [Issuer.Metadata] does. It returns an HTTP 404 [*web.Error] when no OpenID
// Connect provider has that name.
func Discover(ctx context.Context, name social.Provider) (*Metadata, error) {
	issuer, err := issuerOf(ctx, name)
	if err != nil {
		return nil, err
	}

	return issuer.Metadata(ctx)
}
