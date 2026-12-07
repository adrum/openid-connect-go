package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"go.laravel.com/auth/social"
	"go.laravel.com/cache"
	"go.laravel.com/date"
	"go.laravel.com/event"
	"go.laravel.com/web"
)

// logoutEvent is the event a logout token must carry (Back-Channel Logout
// 2.4).
const logoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// BackchannelLogout is dispatched when a provider tells the application,
// with a verified logout token, that a user's session there ended (OpenID
// Connect Back-Channel Logout). By then, the package has ended the local
// sessions that logged in with that provider session, or with that user when
// the token names no session. Listen for it to do more, such as rotating the
// user's remember token or revoking their stored refresh token:
//
//	laravel.Listen(func(ctx context.Context, logout oidc.BackchannelLogout) error {
//		// Find the user by logout.Provider and logout.Subject...
//	})
type BackchannelLogout struct {
	// Provider is the provider that sent the logout token.
	Provider social.Provider `json:"provider"`
	// Subject is the user's sub, the profile's ID at login, or "" when the
	// token names only a session.
	Subject string `json:"subject,omitempty"`
	// SID is the provider's session that ended, the sid claim of the ID
	// token at login, or "" when the token names only a user, in which case
	// every session of the user ended.
	SID string `json:"sid,omitempty"`
	// Sessions are the IDs of the local sessions the package destroyed. It's
	// empty with cookie sessions, which end on their next request instead.
	Sessions []string `json:"sessions,omitempty"`
	// Claims are the logout token's verified claims.
	Claims map[string]any `json:"claims,omitempty"`
}

// backchannelLogout answers POST /auth/{provider}/backchannel-logout: it
// verifies the logout token, ends the matching sessions, and dispatches
// BackchannelLogout. It answers 400 to a token it refuses, as Back-Channel
// Logout 2.8 requires.
func (i *Issuers) backchannelLogout(r *web.Request) *web.Response {
	name := social.Provider(r.PathValue("provider"))
	issuer, ok := i.Get(name)
	if !ok {
		return refuse("The provider is unknown.")
	}
	logout, replayKey, err := issuer.verifyLogoutToken(r, r.PostFormValue("logout_token"))
	if err != nil {
		slog.WarnContext(r, "oidc: refused a back-channel logout", "provider", name, "error", "the logout token "+err.Error())

		return refuse("The logout token " + err.Error() + ".")
	}

	err = i.endSessions(r, logout)
	if err == nil {
		err = event.Dispatch(r, *logout)
	}
	if err != nil {
		r.Report(fmt.Errorf("oidc: the %s back-channel logout failed: %w", name, err))
		// The provider may send the token again.
		if err := cache.Forget(r, replayKey); err != nil {
			r.Report(err)
		}

		return refuse("The logout failed.")
	}

	return web.Text("").WithHeader("Cache-Control", "no-store")
}

func refuse(description string) *web.Response {
	return web.JSON(map[string]string{"error": "invalid_request", "error_description": description}).
		WithStatus(http.StatusBadRequest).
		WithHeader("Cache-Control", "no-store")
}

// verifyLogoutToken checks a logout token as Back-Channel Logout 2.6
// requires, and returns the logout it asks for with the cache key that
// remembers its jti.
func (i *Issuer) verifyLogoutToken(ctx context.Context, token string) (*BackchannelLogout, string, error) {
	if token == "" {
		return nil, "", errors.New("is missing")
	}
	if i.config.ClientID == "" {
		return nil, "", errors.New("is for a provider without a client ID")
	}
	metadata, err := i.Metadata(ctx)
	if err != nil {
		return nil, "", errors.New("couldn't be checked: the provider couldn't be discovered")
	}

	verified, err := i.verify(ctx, token)
	if err != nil {
		return nil, "", err
	}
	switch typ := strings.ToLower(verified.header.Typ); typ {
	case "", "jwt", "logout+jwt", "application/logout+jwt":
	default:
		return nil, "", fmt.Errorf("has the type %q, not logout+jwt", verified.header.Typ)
	}

	claims, now, leeway := verified.claims, date.Now(ctx), i.pkg.Leeway
	check := claimsCheck{issuer: metadata.Issuer, clientID: i.config.ClientID, now: now, leeway: leeway}
	if err := check.check(claims); err != nil {
		return nil, "", err
	}
	// The jti is remembered only so long, so an older token could be
	// replayed once it's forgotten.
	if issuedAt, _ := numericDate(claims, "iat"); issuedAt.Add(i.pkg.LogoutTokenMaxAge + leeway).Before(now) {
		return nil, "", errors.New("is too old")
	}
	events, _ := claims["events"].(map[string]any)
	if _, ok := events[logoutEvent].(map[string]any); !ok {
		return nil, "", errors.New("has no back-channel logout event")
	}
	if _, ok := claims["nonce"]; ok {
		return nil, "", errors.New("has a nonce, so it isn't a logout token")
	}
	logout := &BackchannelLogout{Provider: i.name, Subject: text(claims, "sub"), SID: text(claims, "sid"), Claims: claims}
	if logout.Subject == "" && logout.SID == "" {
		return nil, "", errors.New("names neither a user nor a session")
	}
	jti := text(claims, "jti")
	if jti == "" {
		return nil, "", errors.New("has no jti")
	}

	key := "oidc:jti:" + string(i.name) + ":" + digest(jti)
	first, err := cache.Add(ctx, key, true, i.pkg.LogoutTokenMaxAge+2*leeway)
	if err != nil {
		return nil, "", fmt.Errorf("couldn't be checked for replays: %v", err)
	}
	if !first {
		return nil, "", errors.New("was already used")
	}

	return logout, key, nil
}

// digest shortens a value the provider chose into a cache key.
func digest(value string) string {
	sum := sha256.Sum256([]byte(value))

	return hex.EncodeToString(sum[:16])
}

// endSessions ends the sessions the logout names: those that logged in with
// its sid, or else all the user's. With a session store, it destroys them
// and records their IDs in logout. With cookie sessions, which only the
// browser holds, it remembers that they ended, and [TrackSessions] ends each
// on its next request.
func (i *Issuers) endSessions(ctx context.Context, logout *BackchannelLogout) error {
	key := sessionsKey(logout.Provider, "sub", logout.Subject)
	if logout.SID != "" {
		key = sessionsKey(logout.Provider, "sid", logout.SID)
	}
	lifetime := sessionLifetime(ctx)

	store := i.sessions.get()
	if store == nil {
		return cache.Put(ctx, "oidc:ended:"+key, date.Now(ctx).Unix(), lifetime)
	}

	ids, _, err := cache.Get[[]string](ctx, key)
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		if err := store.Destroy(ctx, id); err != nil {
			errs = append(errs, err)
			continue
		}
		logout.Sessions = append(logout.Sessions, id)
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}

	return cache.Forget(ctx, key)
}

func sessionsKey(provider social.Provider, claim, value string) string {
	return "oidc:sessions:" + string(provider) + ":" + claim + ":" + digest(value)
}

// maxSessions bounds how many sessions of one user or provider session are
// remembered.
const maxSessions = 50

// remember records that the session id logged in as login, under its sid
// and its sub, so a back-channel logout can find it.
func remember(ctx context.Context, login sessionLogin, id string) error {
	lifetime := sessionLifetime(ctx)
	keys := []string{sessionsKey(login.Provider, "sub", login.Subject)}
	if login.SID != "" {
		keys = append(keys, sessionsKey(login.Provider, "sid", login.SID))
	}

	var errs []error
	for _, key := range keys {
		err := cache.Lock("oidc:lock:"+key, 5*time.Second).BlockRun(ctx, 2*time.Second, func(ctx context.Context) error {
			ids, _, err := cache.Get[[]string](ctx, key)
			if err != nil {
				return err
			}
			kept := []string{}
			for _, other := range ids {
				if other != id {
					kept = append(kept, other)
				}
			}
			kept = append(kept, id)
			if len(kept) > maxSessions {
				kept = kept[len(kept)-maxSessions:]
			}

			return cache.Put(ctx, key, kept, lifetime)
		})
		errs = append(errs, err)
	}

	return errors.Join(errs...)
}

// ended reports whether a back-channel logout ended login's session after
// it logged in, for cookie sessions.
func ended(ctx context.Context, login sessionLogin) (bool, error) {
	keys := []string{"oidc:ended:" + sessionsKey(login.Provider, "sub", login.Subject)}
	if login.SID != "" {
		keys = append(keys, "oidc:ended:"+sessionsKey(login.Provider, "sid", login.SID))
	}
	found, err := cache.Many[int64](ctx, keys...)
	if err != nil {
		return false, err
	}
	for _, at := range found {
		if at >= login.At {
			return true, nil
		}
	}

	return false, nil
}
