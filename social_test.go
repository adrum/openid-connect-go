package oidc_test

import (
	"testing"

	"go.laravel.com/auth/social"
	"go.laravel.com/laraveltest"

	"github.com/adrum/openid-connect-go/oidctest"
)

func TestProvidersWorkWithSocialLogin(t *testing.T) {
	provider := oidctest.New(t)
	provider.ChangeUserInfo(func(c map[string]any) { c["department"] = "engineering" })
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_REDIRECT_URI": "/social/acme/callback"}))

	provider.Login(app.WithoutRedirects(), "/social/acme/redirect").AssertOK().
		AssertJSONPath("id", "user-1").
		AssertJSONPath("email", "taylor@example.com").
		AssertJSONPath("email_verified", true).
		AssertJSONPath("raw.department", "engineering")
}

func TestSocialFakesWorkForProviders(t *testing.T) {
	app := newApp(t, oidctest.New(t), nil)

	app.FakeSocial("acme", &social.Profile{ID: "fake-1"}).Get("/social/acme/callback").AssertOK().AssertJSONPath("id", "fake-1")
}

func TestProvidersCanBeLeftOutOfSocialLogin(t *testing.T) {
	provider := oidctest.New(t)
	app := newApp(t, provider, nil, laraveltest.Env(map[string]string{"ACME_SOCIAL_PROVIDER": "false"}))

	app.Get("/social/acme/redirect").AssertNotFound()
	app.login().AssertOK()
}

func TestProvidersWithoutUserInfoAreLeftOutOfSocialLogin(t *testing.T) {
	provider := oidctest.New(t)
	provider.ChangeDiscovery(func(d map[string]any) { delete(d, "userinfo_endpoint") })
	app := newApp(t, provider, nil)

	app.Get("/social/acme/redirect").AssertNotFound()
	app.login().AssertOK()
}
