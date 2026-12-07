package oidctest_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/adrum/openid-connect-go/oidctest"
)

const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

func authorizeURL(p *oidctest.Provider, change func(q url.Values)) string {
	challenge := sha256.Sum256([]byte(verifier))
	query := url.Values{
		"client_id":             {p.ClientID},
		"redirect_uri":          {"https://app.test/callback"},
		"response_type":         {"code"},
		"scope":                 {"openid email"},
		"state":                 {"st"},
		"nonce":                 {"n"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}
	if change != nil {
		change(query)
	}

	return p.URL("/authorize") + "?" + query.Encode()
}

func exchange(t *testing.T, p *oidctest.Provider, form url.Values) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, p.URL("/token"), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(p.ClientID, p.ClientSecret)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(res.Body).Decode(&body)

	return res.StatusCode, body
}

func codeFrom(t *testing.T, callback string) string {
	t.Helper()
	u, err := url.Parse(callback)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("state") != "st" {
		t.Fatalf("the callback %s doesn't carry the state", callback)
	}

	return u.Query().Get("code")
}

func TestTheProviderIssuesTokensForAnApprovedCode(t *testing.T) {
	p := oidctest.New(t)
	callback, err := p.Authorize(authorizeURL(p, nil))
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {codeFrom(t, callback)}, "redirect_uri": {"https://app.test/callback"}, "code_verifier": {verifier}}

	status, body := exchange(t, p, form)
	if status != http.StatusOK || body["id_token"] == nil || body["access_token"] == nil {
		t.Fatalf("the token endpoint answered %d: %v", status, body)
	}
	if status, _ := exchange(t, p, form); status != http.StatusBadRequest {
		t.Fatalf("a used code answered %d", status)
	}
}

func TestTheProviderRefusesAWrongVerifierOrRedirectURI(t *testing.T) {
	p := oidctest.New(t)
	for name, change := range map[string]func(url.Values){
		"verifier":     func(f url.Values) { f.Set("code_verifier", "wrong") },
		"redirect URI": func(f url.Values) { f.Set("redirect_uri", "https://evil.test/callback") },
		"grant type":   func(f url.Values) { f.Set("grant_type", "password") },
	} {
		callback, _ := p.Authorize(authorizeURL(p, nil))
		form := url.Values{"grant_type": {"authorization_code"}, "code": {codeFrom(t, callback)}, "redirect_uri": {"https://app.test/callback"}, "code_verifier": {verifier}}
		change(form)
		if status, _ := exchange(t, p, form); status != http.StatusBadRequest {
			t.Errorf("a wrong %s answered %d", name, status)
		}
	}
}

func TestTheProviderRefusesBadAuthorizationRequests(t *testing.T) {
	p := oidctest.New(t)
	for name, change := range map[string]func(url.Values){
		"another client":  func(q url.Values) { q.Set("client_id", "other") },
		"no redirect URI": func(q url.Values) { q.Del("redirect_uri") },
		"no openid scope": func(q url.Values) { q.Set("scope", "email") },
		"plain PKCE":      func(q url.Values) { q.Set("code_challenge_method", "plain") },
		"another flow":    func(q url.Values) { q.Set("response_type", "token") },
	} {
		if _, err := p.Authorize(authorizeURL(p, change)); err == nil {
			t.Errorf("%s was authorized", name)
		}
	}
	if _, err := p.Authorize("https://elsewhere.test/authorize"); err == nil {
		t.Error("another provider's URL was authorized")
	}
	denied, err := p.Deny(authorizeURL(p, nil))
	if err != nil || !strings.Contains(denied, "error=access_denied") {
		t.Fatalf("Deny returned %s, %v", denied, err)
	}
}

func TestTheProviderServesDiscoveryAndKeys(t *testing.T) {
	p := oidctest.New(t, oidctest.WithAlgorithm("EdDSA"))
	p.ChangeDiscovery(func(d map[string]any) { d["custom"] = true })

	var document map[string]any
	getJSON(t, p.URL("/.well-known/openid-configuration"), &document)
	if document["issuer"] != p.Issuer || document["custom"] != true {
		t.Fatalf("the document is %v", document)
	}
	var keys struct{ Keys []map[string]any }
	getJSON(t, p.URL("/jwks"), &keys)
	if len(keys.Keys) != 1 || keys.Keys[0]["kty"] != "OKP" || keys.Keys[0]["alg"] != "EdDSA" {
		t.Fatalf("the keys are %v", keys)
	}
	if p.Requests("/jwks") != 1 {
		t.Fatalf("the requests weren't counted")
	}
}

func getJSON(t *testing.T, url string, into any) {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if err := json.NewDecoder(res.Body).Decode(into); err != nil {
		t.Fatal(err)
	}
}

func TestTheEndSessionEndpointReturnsWithTheState(t *testing.T) {
	p := oidctest.New(t)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	res, err := client.Get(p.URL("/logout?post_logout_redirect_uri=https%3A%2F%2Fapp.test%2Fbye&state=s1&id_token_hint=h"))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if got := res.Header.Get("Location"); got != "https://app.test/bye?state=s1" {
		t.Fatalf("the end session endpoint redirected to %q", got)
	}
	res, _ = client.Get(p.URL("/logout"))
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(body), "logged out") {
		t.Fatalf("the end session endpoint answered %s", body)
	}
	if ended := p.EndSessions(); len(ended) != 2 || ended[0].Get("id_token_hint") != "h" {
		t.Fatalf("the end sessions are %v", ended)
	}
}

func TestLogoutTokensCarryTheLogoutEvent(t *testing.T) {
	p := oidctest.New(t)
	token := p.LogoutToken("user-1", "sid-1")
	parts := strings.Split(token, ".")
	header, _ := base64.RawURLEncoding.DecodeString(parts[0])
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	_ = json.Unmarshal(payload, &claims)

	if !strings.Contains(string(header), `"typ":"logout+jwt"`) {
		t.Fatalf("the header is %s", header)
	}
	events, _ := claims["events"].(map[string]any)
	if claims["sub"] != "user-1" || claims["sid"] != "sid-1" || claims["jti"] == nil || events[oidctest.LogoutEvent] == nil {
		t.Fatalf("the claims are %v", claims)
	}
}
