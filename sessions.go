package oidc

import (
	"context"
	"time"

	"go.laravel.com/auth/social"
	"go.laravel.com/config"
	"go.laravel.com/date"
	"go.laravel.com/web"
)

// loginKey is the session key of the session's login with a provider.
const loginKey = "_oidc.login"

// A sessionLogin is the session's login with a provider, which [Logout]
// sends back as the id_token_hint and back-channel logout finds the session
// by.
type sessionLogin struct {
	Provider social.Provider `json:"provider"`
	Subject  string          `json:"sub"`
	SID      string          `json:"sid,omitempty"`
	IDToken  string          `json:"id_token,omitempty"`
	// At is when the user logged in, in Unix seconds.
	At int64 `json:"at"`
	// Recorded is the session ID last remembered for back-channel logout,
	// and RecordedAt when, in Unix seconds.
	Recorded   string `json:"recorded,omitempty"`
	RecordedAt int64  `json:"recorded_at,omitempty"`
}

// TrackSessions keeps back-channel logout able to find the sessions that
// logged in with an OpenID Connect provider. The package adds it to the web
// group.
//
// After each request whose session logged in with a provider, it remembers
// the session's ID under the login's sid and sub, again whenever the ID
// changes (as auth.Login changes it) and every half session lifetime, since
// the cache forgets it after a lifetime. With cookie sessions, which a
// back-channel logout can't destroy, it instead ends a session whose login a
// back-channel logout has ended, before the request's handler runs.
type TrackSessions struct{}

// Handle runs the request, then remembers its session's login.
func (TrackSessions) Handle(r *web.Request, next web.Next) *web.Response {
	if !r.HasSession() {
		return next(r)
	}
	s := r.Session()
	server := From(r).sessions.get() != nil

	if login, ok := s.Value[sessionLogin](loginKey); ok && !server {
		switch over, err := ended(r, login); {
		case err != nil:
			r.Report(err)
		case over:
			s.Invalidate()
		}
	}

	res := next(r)

	login, ok := s.Value[sessionLogin](loginKey)
	if !ok || !server {
		return res
	}
	now := date.Now(r)
	if login.Recorded == s.ID() && now.Sub(time.Unix(login.RecordedAt, 0)) < sessionLifetime(r)/2 {
		return res
	}
	if err := remember(r, login, s.ID()); err != nil {
		r.Report(err)

		return res
	}
	login.Recorded, login.RecordedAt = s.ID(), now.Unix()
	s.Put(loginKey, login)

	return res
}

// sessionLifetime is how long an idle session lasts.
func sessionLifetime(ctx context.Context) time.Duration {
	return max(config.From(ctx).Session.Lifetime, time.Minute)
}
