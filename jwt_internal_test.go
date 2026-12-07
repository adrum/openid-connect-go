package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

var b64 = base64.RawURLEncoding.EncodeToString

func rsaJWK(t *testing.T, bits int, fields map[string]any) (map[string]any, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	jwk := map[string]any{"kty": "RSA", "n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())}
	for name, value := range fields {
		jwk[name] = value
	}

	return jwk, key
}

func ecJWK(t *testing.T, curve elliptic.Curve, name string) (map[string]any, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, _ := key.PublicKey.Bytes()
	size := (curve.Params().BitSize + 7) / 8

	return map[string]any{"kty": "EC", "crv": name, "x": b64(point[1 : 1+size]), "y": b64(point[1+size:])}, key
}

func jwks(t *testing.T, keys ...map[string]any) []*signingKey {
	t.Helper()
	data, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseJWKS(data)
	if err != nil {
		t.Fatal(err)
	}

	return parsed
}

func TestJWKSKeepsUsableKeysAndSkipsTheRest(t *testing.T) {
	good, _ := rsaJWK(t, 2048, map[string]any{"kid": "good"})
	weak, _ := rsaJWK(t, 1024, map[string]any{"kid": "weak"})
	ec, _ := ecJWK(t, elliptic.P256(), "P-256")
	ec["kid"] = "ec"
	badCurve, _ := ecJWK(t, elliptic.P224(), "P-224")
	short := map[string]any{"kty": "EC", "crv": "P-256", "x": b64([]byte{1, 2}), "y": b64([]byte{3, 4}), "kid": "short"}
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	okp := map[string]any{"kty": "OKP", "crv": "Ed25519", "x": b64(public), "kid": "okp"}
	symmetric := map[string]any{"kty": "oct", "k": b64([]byte("secret")), "kid": "hmac"}
	evenExponent := map[string]any{"kty": "RSA", "n": good["n"], "e": b64([]byte{2}), "kid": "even"}

	keys := jwks(t, good, weak, ec, badCurve, short, okp, symmetric, evenExponent, map[string]any{"kty": 7})

	var kids []string
	for _, key := range keys {
		kids = append(kids, key.kid)
	}
	if strings.Join(kids, ",") != "good,ec,okp" {
		t.Fatalf("the usable keys are %v", kids)
	}
	if _, err := parseJWKS([]byte("not json")); err == nil {
		t.Fatal("an invalid JWKS parsed")
	}
}

func TestFindKeyMatchesKidAndAlgorithm(t *testing.T) {
	one, _ := rsaJWK(t, 2048, map[string]any{"kid": "one", "alg": "RS256"})
	two, _ := rsaJWK(t, 2048, map[string]any{"kid": "two"})
	encrypting, _ := rsaJWK(t, 2048, map[string]any{"kid": "enc", "use": "enc"})
	wrapping, _ := rsaJWK(t, 2048, map[string]any{"kid": "wrap", "key_ops": []any{"wrapKey"}})
	ec, _ := ecJWK(t, elliptic.P256(), "P-256")
	ec["kid"] = "ec"
	keys := jwks(t, one, two, encrypting, wrapping, ec)

	for _, test := range []struct{ kid, alg, want string }{
		{"one", "RS256", "one"},
		{"one", "PS256", ""},
		{"two", "PS384", "two"},
		{"enc", "RS256", ""},
		{"wrap", "RS256", ""},
		{"ec", "ES256", "ec"},
		{"ec", "ES384", ""},
		{"ec", "RS256", ""},
		{"missing", "RS256", ""},
		// Without a kid, only a key that's alone in fitting the alg is used.
		{"", "ES256", "ec"},
		{"", "RS512", "two"},
		{"", "RS256", ""},
	} {
		got := ""
		if key := findKey(keys, test.kid, test.alg); key != nil {
			got = key.kid
		}
		if got != test.want {
			t.Errorf("findKey(%q, %q) is %q, not %q", test.kid, test.alg, got, test.want)
		}
	}
}

func TestSignaturesAreVerifiedForEachKeyType(t *testing.T) {
	message := []byte("header.payload")
	sign := func(alg string, signer crypto.Signer) []byte {
		spec := algorithmsByName[alg]
		var digest []byte
		if spec.kty != "OKP" {
			h := spec.hash.New()
			h.Write(message)
			digest = h.Sum(nil)
		}
		switch key := signer.(type) {
		case *rsa.PrivateKey:
			if spec.pss {
				sig, _ := rsa.SignPSS(rand.Reader, key, spec.hash, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
				return sig
			}
			sig, _ := rsa.SignPKCS1v15(rand.Reader, key, spec.hash, digest)
			return sig
		case *ecdsa.PrivateKey:
			r, s, _ := ecdsa.Sign(rand.Reader, key, digest)
			size := (key.Curve.Params().BitSize + 7) / 8
			return append(r.FillBytes(make([]byte, size)), s.FillBytes(make([]byte, size))...)
		case ed25519.PrivateKey:
			return ed25519.Sign(key, message)
		}
		return nil
	}

	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	for alg, signer := range map[string]crypto.Signer{"RS256": rsaKey, "PS512": rsaKey, "ES256": p256, "ES512": p521, "EdDSA": edKey} {
		signature := sign(alg, signer)
		if !verifySignature(algorithmsByName[alg], signer.Public(), message, signature) {
			t.Errorf("a valid %s signature failed", alg)
		}
		if verifySignature(algorithmsByName[alg], signer.Public(), []byte("header.forged"), signature) {
			t.Errorf("a %s signature verified another message", alg)
		}
	}
	// An ECDSA signature in ASN.1, as some libraries make by mistake, isn't
	// R and S.
	asn1, _ := ecdsa.SignASN1(rand.Reader, p256, make([]byte, 32))
	if verifySignature(algorithmsByName["ES256"], p256.Public(), message, asn1) {
		t.Error("an ASN.1 ECDSA signature verified")
	}
}

func TestConfiguredPublicKeysParse(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pkix := func(key crypto.PublicKey) string {
		der, _ := x509.MarshalPKIXPublicKey(key)
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkixName(), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	cert, _ := x509.CreateCertificate(rand.Reader, template, template, ecKey.Public(), ecKey)

	for name, test := range map[string]struct {
		pem string
		ok  bool
	}{
		"PKIX RSA":                 {pkix(rsaKey.Public()), true},
		"PKIX EC with escaped \\n": {strings.ReplaceAll(pkix(ecKey.Public()), "\n", `\n`), true},
		"PKCS #1":                  {string(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey)})), true},
		"certificate":              {string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})), true},
		"weak RSA":                 {pkix(weak.Public()), false},
		"not PEM":                  {"secret", false},
		"garbage":                  {string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("x")})), false},
	} {
		if _, err := parsePublicKey(test.pem); (err == nil) != test.ok {
			t.Errorf("%s: parsePublicKey returned %v", name, err)
		}
	}
}

func pkixName() pkix.Name {
	return pkix.Name{CommonName: "id.example.com"}
}

func TestDecodeJWSRefusesMalformedTokens(t *testing.T) {
	header := b64([]byte(`{"alg":"RS256"}`))
	claims := b64([]byte(`{"sub":"1"}`))
	for name, token := range map[string]string{
		"two parts":               header + "." + claims,
		"four parts":              header + "." + claims + ".sig.extra",
		"a header that's no JSON": b64([]byte("x")) + "." + claims + ".sig",
		"no alg":                  b64([]byte(`{}`)) + "." + claims + ".sig",
		"claims that are a list":  header + "." + b64([]byte(`[1]`)) + ".sig",
		"a padded signature":      header + "." + claims + ".c2ln==",
		"duplicate claims":        header + "." + b64([]byte(`{"sub":"1","sub":"2"}`)) + ".sig",
		"too large":               header + "." + strings.Repeat("a", maxTokenSize) + ".sig",
	} {
		if _, err := decodeJWS(token); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
}

func TestClaimsChecksApplyTheLeeway(t *testing.T) {
	now := time.Unix(10_000, 0)
	check := claimsCheck{issuer: "https://id.test", clientID: "client", now: now, leeway: time.Minute, requireExp: true}
	claims := func(changes map[string]any) map[string]any {
		c := map[string]any{"iss": "https://id.test", "aud": "client", "iat": 9_000.0, "exp": 10_100.0}
		for name, value := range changes {
			c[name] = value
		}
		return c
	}

	for name, test := range map[string]struct {
		claims map[string]any
		ok     bool
	}{
		"valid":                                {claims(nil), true},
		"expired within the leeway":            {claims(map[string]any{"exp": 9_950.0}), true},
		"expired beyond the leeway":            {claims(map[string]any{"exp": 9_940.0}), false},
		"issued ahead within the leeway":       {claims(map[string]any{"iat": 10_050.0}), true},
		"issued ahead beyond the leeway":       {claims(map[string]any{"iat": 10_061.0}), false},
		"azp alone is the client":              {claims(map[string]any{"azp": "client"}), true},
		"several audiences with azp":           {claims(map[string]any{"aud": []any{"client", "api"}, "azp": "client"}), true},
		"an audience list holding non-strings": {claims(map[string]any{"aud": []any{1.0, "client"}, "azp": "client"}), true},
		"a non-string audience":                {claims(map[string]any{"aud": 1.0}), false},
		"a nbf that's no number":               {claims(map[string]any{"nbf": "soon"}), false},
	} {
		if err := check.check(test.claims); (err == nil) != test.ok {
			t.Errorf("%s: check returned %v", name, err)
		}
	}

	logout := check
	logout.requireExp = false
	if err := logout.check(map[string]any{"iss": "https://id.test", "aud": "client", "iat": 9_000.0}); err != nil {
		t.Errorf("a logout token without exp failed: %v", err)
	}
}

func TestTokenHashesUseTheAlgorithmsHash(t *testing.T) {
	for _, test := range []struct{ alg, hash string }{
		// From OpenID Connect Core A.3, for the access token
		// jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y.
		{"RS256", "77QmUPtjPfzWtF2AnpK9RQ"},
	} {
		claims := map[string]any{"at_hash": test.hash}
		if err := checkTokenHash(claims, test.alg, "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y"); err != nil {
			t.Errorf("%s: %v", test.alg, err)
		}
	}
	if err := checkTokenHash(map[string]any{"at_hash": "77QmUPtjPfzWtF2AnpK9RQ"}, "ES384", "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y"); err == nil {
		t.Error("an SHA-256 hash passed for ES384")
	}
	if err := checkTokenHash(map[string]any{}, "RS256", "anything"); err != nil {
		t.Error("a token without at_hash failed")
	}
}
