package handler_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nais/wonderwall/pkg/config"
	"github.com/nais/wonderwall/pkg/cookie"
	"github.com/nais/wonderwall/pkg/mock"
)

func TestLoginRateLimit(t *testing.T) {
	const limit = 10
	for _, tc := range []struct {
		name         string
		login        bool
		inactive     bool
		wantLastCode int
	}{
		{"no session", false, false, http.StatusFound},
		{"inactive session", true, true, http.StatusFound},
		{"valid session", true, false, http.StatusTooManyRequests},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := mock.Config()
			cfg.RateLimit = config.RateLimit{Enabled: true, Logins: limit, Window: time.Minute}
			cfg.Session.Inactivity = tc.inactive
			// With a zero inactivity timeout, the session is inactive as soon as it is created.
			cfg.Session.InactivityTimeout = 0
			idp := mock.NewIdentityProvider(cfg)
			t.Cleanup(idp.Close)
			browser := idp.RelyingPartyClient()
			if tc.login {
				login(t, browser, idp)
			}

			// Start logins from the same browser without completing any callbacks.
			loginURL := jarURL(t, idp, "/oauth2/login")
			for range limit {
				resp := getNavigational(t, browser, loginURL.String())
				require.Equal(t, http.StatusFound, resp.StatusCode)
			}
			resp := getNavigational(t, browser, loginURL.String())
			require.Equal(t, tc.wantLastCode, resp.StatusCode)
			if tc.wantLastCode == http.StatusFound {
				require.Nil(t, getCookieFromJar(cookie.LoginCount, browser.Jar.Cookies(loginURL)))
			}
		})
	}
}
