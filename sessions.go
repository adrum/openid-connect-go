package oidc

import "go.laravel.com/auth/social"

// loginKey is the session key of the session's login with a provider.
const loginKey = "_oidc.login"

// A sessionLogin is the session's login with a provider, which [Logout]
// sends back as the id_token_hint.
type sessionLogin struct {
	Provider social.Provider `json:"provider"`
	Subject  string          `json:"sub"`
	SID      string          `json:"sid,omitempty"`
	IDToken  string          `json:"id_token,omitempty"`
	// At is when the user logged in, in Unix seconds.
	At int64 `json:"at"`
}
