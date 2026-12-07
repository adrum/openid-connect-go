package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"
)

// maxTokenSize bounds a compact JWS this package decodes.
const maxTokenSize = 64 << 10

// minRSABits is the smallest RSA modulus a signing key may have.
const minRSABits = 2048

// An algorithm is how one JWS alg signs.
type algorithm struct {
	kty   string
	hash  crypto.Hash
	curve elliptic.Curve
	pss   bool
}

// algorithmsByName are the JWS algorithms a signed ID token, logout token, or
// user info response may use. "none" and the HMAC algorithms are never
// accepted: the first proves nothing, and the second would make the client
// secret a signing key that anyone holding it could forge tokens with.
var algorithmsByName = map[string]algorithm{
	"RS256": {kty: "RSA", hash: crypto.SHA256},
	"RS384": {kty: "RSA", hash: crypto.SHA384},
	"RS512": {kty: "RSA", hash: crypto.SHA512},
	"PS256": {kty: "RSA", hash: crypto.SHA256, pss: true},
	"PS384": {kty: "RSA", hash: crypto.SHA384, pss: true},
	"PS512": {kty: "RSA", hash: crypto.SHA512, pss: true},
	"ES256": {kty: "EC", hash: crypto.SHA256, curve: elliptic.P256()},
	"ES384": {kty: "EC", hash: crypto.SHA384, curve: elliptic.P384()},
	"ES512": {kty: "EC", hash: crypto.SHA512, curve: elliptic.P521()},
	// EdDSA signs the message itself; SHA-512 is only what at_hash uses.
	"EdDSA": {kty: "OKP", hash: crypto.SHA512},
}

// A jws is a signed JWT in compact serialization, decoded but not verified.
type jws struct {
	header       jwsHeader
	claims       map[string]any
	signingInput string
	signature    []byte
}

type jwsHeader struct {
	Alg  string   `json:"alg"`
	Kid  string   `json:"kid"`
	Typ  string   `json:"typ"`
	Crit []string `json:"crit"`
}

// decodeJWS splits and decodes token without checking its signature.
func decodeJWS(token string) (*jws, error) {
	if len(token) > maxTokenSize {
		return nil, errors.New("is too large")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("isn't a signed JWT")
	}
	var header jwsHeader
	if err := decodeSegment(parts[0], &header); err != nil || header.Alg == "" {
		return nil, errors.New("has an unreadable header")
	}
	// RFC 7515 4.1.11: a token whose critical extensions aren't understood
	// must be refused, and this package understands none.
	if len(header.Crit) > 0 {
		return nil, fmt.Errorf("needs the extensions %v, which aren't supported", header.Crit)
	}
	var claims map[string]any
	if err := decodeSegment(parts[1], &claims); err != nil || claims == nil {
		return nil, errors.New("has unreadable claims")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("has an unreadable signature")
	}

	return &jws{
		header:       header,
		claims:       claims,
		signingInput: parts[0] + "." + parts[1],
		signature:    signature,
	}, nil
}

func decodeSegment(segment string, into any) error {
	data, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return err
	}

	return json.Unmarshal(data, into)
}

// verify checks the token's signature with key.
func (t *jws) verify(key *signingKey) error {
	alg, ok := algorithmsByName[t.header.Alg]
	if !ok {
		return fmt.Errorf("is signed with %q, which isn't accepted", t.header.Alg)
	}
	if !key.fits(t.header.Alg) {
		return fmt.Errorf("is signed with %q, which its key can't verify", t.header.Alg)
	}
	if !verifySignature(alg, key.public, []byte(t.signingInput), t.signature) {
		return errors.New("has an invalid signature")
	}

	return nil
}

func verifySignature(alg algorithm, public crypto.PublicKey, message, signature []byte) bool {
	digest := func() []byte {
		h := alg.hash.New()
		h.Write(message)

		return h.Sum(nil)
	}

	switch key := public.(type) {
	case *rsa.PublicKey:
		if alg.pss {
			options := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: alg.hash}

			return rsa.VerifyPSS(key, alg.hash, digest(), signature, options) == nil
		}

		return rsa.VerifyPKCS1v15(key, alg.hash, digest(), signature) == nil
	case *ecdsa.PublicKey:
		// JWS ECDSA signatures are R and S, each padded to the curve's size
		// (RFC 7518 3.4), not ASN.1.
		size := (key.Curve.Params().BitSize + 7) / 8
		if len(signature) != 2*size {
			return false
		}
		r := new(big.Int).SetBytes(signature[:size])
		s := new(big.Int).SetBytes(signature[size:])

		return ecdsa.Verify(key, digest(), r, s)
	case ed25519.PublicKey:
		return ed25519.Verify(key, message, signature)
	}

	return false
}

// A signingKey is a provider's public key, from its JWKS or configured.
type signingKey struct {
	kid    string
	alg    string
	use    string
	ops    []string
	public crypto.PublicKey
}

// fits reports whether the key may verify a signature made with alg.
func (k *signingKey) fits(alg string) bool {
	spec, ok := algorithmsByName[alg]
	if !ok {
		return false
	}
	if k.alg != "" && k.alg != alg && !(alg == "EdDSA" && k.alg == "Ed25519") {
		return false
	}
	if k.use != "" && k.use != "sig" {
		return false
	}
	if len(k.ops) > 0 && !slices.Contains(k.ops, "verify") {
		return false
	}

	switch key := k.public.(type) {
	case *rsa.PublicKey:
		return spec.kty == "RSA"
	case *ecdsa.PublicKey:
		return spec.kty == "EC" && key.Curve == spec.curve
	case ed25519.PublicKey:
		return spec.kty == "OKP"
	}

	return false
}

// A jwk is one JSON Web Key as a JWKS lists it.
type jwk struct {
	Kty    string   `json:"kty"`
	Kid    string   `json:"kid"`
	Alg    string   `json:"alg"`
	Use    string   `json:"use"`
	KeyOps []string `json:"key_ops"`
	N      string   `json:"n"`
	E      string   `json:"e"`
	Crv    string   `json:"crv"`
	X      string   `json:"x"`
	Y      string   `json:"y"`
}

// parseJWKS returns the usable signing keys in a JWKS document. Keys of other
// types, or that don't parse, are skipped so one odd key doesn't lose the
// rest.
func parseJWKS(data []byte) ([]*signingKey, error) {
	var set struct {
		Keys []jsontext.Value `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, err
	}

	var keys []*signingKey
	for _, raw := range set.Keys {
		var key jwk
		if json.Unmarshal(raw, &key) != nil {
			continue
		}
		if parsed, err := key.parse(); err == nil {
			keys = append(keys, parsed)
		}
	}

	return keys, nil
}

func (k jwk) parse() (*signingKey, error) {
	key := &signingKey{kid: k.Kid, alg: k.Alg, use: k.Use, ops: k.KeyOps}

	switch k.Kty {
	case "RSA":
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(n) == 0 || len(e) == 0 || len(e) > 4 {
			return nil, errors.New("invalid RSA key")
		}
		exponent := int(new(big.Int).SetBytes(e).Int64())
		public := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exponent}
		if public.N.BitLen() < minRSABits || exponent < 3 || exponent%2 == 0 {
			return nil, errors.New("weak RSA key")
		}
		key.public = public
	case "EC":
		curve := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()}[k.Crv]
		if curve == nil {
			return nil, fmt.Errorf("unsupported curve %q", k.Crv)
		}
		size := (curve.Params().BitSize + 7) / 8
		x, err1 := base64.RawURLEncoding.DecodeString(k.X)
		y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
		if err1 != nil || err2 != nil || len(x) != size || len(y) != size {
			return nil, errors.New("invalid EC key")
		}
		public, err := ecdsa.ParseUncompressedPublicKey(curve, slices.Concat([]byte{4}, x, y))
		if err != nil {
			return nil, err
		}
		key.public = public
	case "OKP":
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if k.Crv != "Ed25519" || err != nil || len(x) != ed25519.PublicKeySize {
			return nil, errors.New("invalid OKP key")
		}
		key.public = ed25519.PublicKey(x)
	default:
		return nil, fmt.Errorf("unsupported key type %q", k.Kty)
	}

	return key, nil
}

// parsePublicKey reads a PEM public key (PKIX, or an X.509 certificate)
// configured in place of the provider's JWKS.
func parsePublicKey(text string) (*signingKey, error) {
	// Environment variables often carry the PEM with its line breaks written
	// out.
	text = strings.ReplaceAll(text, `\n`, "\n")
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, errors.New("isn't a PEM public key")
	}

	var public any
	switch block.Type {
	case "CERTIFICATE":
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		public = cert.PublicKey
	case "RSA PUBLIC KEY":
		key, err := x509.ParsePKCS1PublicKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		public = key
	default:
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		public = key
	}

	switch key := public.(type) {
	case *rsa.PublicKey:
		if key.N.BitLen() < minRSABits {
			return nil, fmt.Errorf("is a %d-bit RSA key, shorter than %d bits", key.N.BitLen(), minRSABits)
		}
	case *ecdsa.PublicKey, ed25519.PublicKey:
	default:
		return nil, fmt.Errorf("is a %T, which can't verify signatures", public)
	}

	return &signingKey{public: public}, nil
}

// findKey returns the key that signed a token with kid and alg. Without a
// kid, it returns the only key that fits alg, since guessing among several
// would let any of them sign.
func findKey(keys []*signingKey, kid, alg string) *signingKey {
	var found *signingKey
	for _, key := range keys {
		if !key.fits(alg) {
			continue
		}
		if kid != "" {
			if key.kid == kid {
				return key
			}
			continue
		}
		if found != nil {
			return nil
		}
		found = key
	}

	return found
}

// claimsCheck is what every token from a provider must satisfy: who issued
// it, who it's for, and when it's valid (OpenID Connect Core 3.1.3.7 and
// Back-Channel Logout 2.6).
type claimsCheck struct {
	issuer   string
	clientID string
	now      time.Time
	leeway   time.Duration
	// requireExp refuses a token without exp, as ID tokens must have one.
	requireExp bool
}

func (c claimsCheck) check(claims map[string]any) error {
	if iss := text(claims, "iss"); iss != c.issuer {
		return fmt.Errorf("was issued by %q, not %q", iss, c.issuer)
	}

	audiences := audiences(claims)
	if !slices.Contains(audiences, c.clientID) {
		return errors.New("isn't meant for this application")
	}
	azp, hasAZP := claims["azp"]
	if hasAZP && azp != c.clientID || len(audiences) > 1 && !hasAZP {
		return errors.New("was authorized for another party")
	}

	issuedAt, ok := numericDate(claims, "iat")
	if !ok {
		return errors.New("has no iat")
	}
	if issuedAt.After(c.now.Add(c.leeway)) {
		return errors.New("was issued in the future")
	}
	expires, ok := numericDate(claims, "exp")
	switch {
	case !ok && (c.requireExp || claims["exp"] != nil):
		return errors.New("has no exp")
	case ok && !expires.Add(c.leeway).After(c.now):
		return errors.New("has expired")
	}
	if _, present := claims["nbf"]; present {
		notBefore, ok := numericDate(claims, "nbf")
		if !ok || notBefore.After(c.now.Add(c.leeway)) {
			return errors.New("isn't valid yet")
		}
	}

	return nil
}

// audiences returns the token's aud, a string or a list of them.
func audiences(claims map[string]any) []string {
	switch aud := claims["aud"].(type) {
	case string:
		return []string{aud}
	case []any:
		var all []string
		for _, value := range aud {
			if audience, ok := value.(string); ok {
				all = append(all, audience)
			}
		}

		return all
	}

	return nil
}

// numericDate reads a NumericDate claim, seconds since the epoch.
func numericDate(claims map[string]any, name string) (time.Time, bool) {
	seconds, ok := claims[name].(float64)
	if !ok {
		return time.Time{}, false
	}

	return time.Unix(int64(seconds), 0), true
}

// checkTokenHash checks an at_hash claim against the access token: the left
// half of the token's hash with the ID token's algorithm (Core 3.1.3.8).
func checkTokenHash(claims map[string]any, alg, accessToken string) error {
	expected := text(claims, "at_hash")
	if expected == "" {
		return nil
	}
	var sum []byte
	switch algorithmsByName[alg].hash {
	case crypto.SHA256:
		h := sha256.Sum256([]byte(accessToken))
		sum = h[:]
	case crypto.SHA384:
		h := sha512.Sum384([]byte(accessToken))
		sum = h[:]
	default:
		h := sha512.Sum512([]byte(accessToken))
		sum = h[:]
	}
	actual := base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return errors.New("has an at_hash that doesn't match the access token")
	}

	return nil
}

// text returns the string claim name, or "".
func text(claims map[string]any, name string) string {
	value, _ := claims[name].(string)

	return value
}
