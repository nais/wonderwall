package handler_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nais/wonderwall/pkg/config"
	"github.com/nais/wonderwall/pkg/cookie"
	"github.com/nais/wonderwall/pkg/handler"
	"github.com/nais/wonderwall/pkg/mock"
	"github.com/nais/wonderwall/pkg/router"
)

// In SSO server mode, the legacy cookie is scoped to the SSO domain, but
// per-attempt cookies stay host-only since the callback returns to the login host.
func TestLoginAttempts_SSOServer(t *testing.T) {
	idp := newSSOServerIDP(t)
	client := idp.RelyingPartyClient()

	// The cookie jar does not expose Domain, so inspect the Set-Cookie header.
	loginResp := getNavigational(t, client, idp.RelyingPartyServer.URL+"/oauth2/login")
	require.Equal(t, http.StatusFound, loginResp.StatusCode)
	attempt := findSetCookie(t, loginResp.Headers, cookie.LoginAttemptName(loginResp.Location.Query().Get("state")))
	assert.Empty(t, attempt.Domain, "per-attempt cookies must be host-only")
	assert.Equal(t, "/oauth2", attempt.Path)

	authorizeA := beginLogin(t, client, idp, "http://127.0.0.1/app-a")
	authorizeB := beginLogin(t, client, idp, "http://127.0.0.1/app-b")

	for _, tt := range []struct {
		authorizeResp response
		want          string
	}{
		{authorizeA, "/app-a"},
		{authorizeB, "/app-b"},
	} {
		resp := getNavigational(t, client, tt.authorizeResp.Location.String())
		require.Equal(t, http.StatusFound, resp.StatusCode)
		require.NotNil(t, resp.Location)
		assert.Equal(t, tt.want, resp.Location.Path)
	}
}

// A callback that matches the legacy cookie in SSO server mode must clear it
// with the SSO domain it was written with, or the browser keeps it.
// TODO: remove with the legacy login cookie fallback.
func TestLegacyLoginCookie_SSOServerClearsWithDomain(t *testing.T) {
	idp := newSSOServerIDP(t)
	client := idp.RelyingPartyClient()

	authorizeResp := beginLogin(t, client, idp, "http://127.0.0.1/app")
	replaceWithLegacyCookie(t, client, idp, authorizeResp)

	resp := getNavigational(t, client, authorizeResp.Location.String())
	require.Equal(t, http.StatusFound, resp.StatusCode)
	cleared := findSetCookie(t, resp.Headers, cookie.Login)
	assert.Equal(t, idp.Cfg.SSO.Domain, cleared.Domain)
	assert.Equal(t, "/", cleared.Path)
	assert.Negative(t, cleared.MaxAge)
}

func newSSOServerIDP(t *testing.T) *mock.IdentityProvider {
	t.Helper()
	cfg := mock.Config()
	cfg.SSO.Enabled = true
	cfg.SSO.Mode = config.SSOModeServer
	cfg.SSO.Domain = "127.0.0.1"
	cfg.SSO.ServerDefaultRedirectURL = "http://127.0.0.1/default"
	cfg.Cookie.Secure = false
	idp := mock.NewIdentityProvider(cfg)
	t.Cleanup(idp.Close)

	sso, err := handler.NewSSOServer(cfg, idp.RelyingPartyHandler)
	require.NoError(t, err)
	idp.RelyingPartyServer.Config.Handler = router.New(sso, cfg)
	return idp
}
