package client_test

import (
	"encoding/base64"
	neturl "net/url"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/nais/wonderwall/pkg/config"
	"github.com/nais/wonderwall/pkg/mock"
	"github.com/nais/wonderwall/pkg/openid"
	"github.com/nais/wonderwall/pkg/openid/client"
	"github.com/nais/wonderwall/pkg/url"
)

func TestLogoutCallback_PostLogoutRedirectURI(t *testing.T) {
	const defaultRedirectURI = "http://some-fancy-logout-page"
	const cookieRedirectURI = "http://wonderwall/some/path"
	defaultState := base64.RawURLEncoding.EncodeToString(make([]byte, openid.StateBytes))
	otherState := "B" + defaultState[1:]

	for _, tt := range []struct {
		name            string
		emptyDefaultURI bool
		cookie          *openid.LogoutCookie
		query           neturl.Values
		expected        string
	}{
		{
			name:     "happy path",
			expected: defaultRedirectURI,
		},
		{
			name:            "empty default uri",
			emptyDefaultURI: true,
			expected:        mock.Ingress,
		},
		{
			name: "state mismatch",
			cookie: &openid.LogoutCookie{
				State: otherState,
			},
			expected: defaultRedirectURI,
		},
		{
			name: "happy path, redirect in cookie",
			cookie: &openid.LogoutCookie{
				State:      defaultState,
				RedirectTo: cookieRedirectURI,
			},
			expected: cookieRedirectURI,
		},
		{
			name: "empty redirect in cookie",
			cookie: &openid.LogoutCookie{
				State:      defaultState,
				RedirectTo: "",
			},
			expected: defaultRedirectURI,
		},
		{
			name: "state mismatch, with redirect in cookie",
			cookie: &openid.LogoutCookie{
				State:      otherState,
				RedirectTo: cookieRedirectURI,
			},
			expected: defaultRedirectURI,
		},
		{
			name:     "missing state, with redirect in cookie",
			cookie:   &openid.LogoutCookie{State: defaultState, RedirectTo: cookieRedirectURI},
			query:    neturl.Values{},
			expected: defaultRedirectURI,
		},
		{
			name:     "repeated state, with first state matching cookie",
			cookie:   &openid.LogoutCookie{State: defaultState, RedirectTo: cookieRedirectURI},
			query:    neturl.Values{"state": {defaultState, otherState}},
			expected: defaultRedirectURI,
		},
		{
			name:     "malformed state, even when it matches cookie",
			cookie:   &openid.LogoutCookie{State: "malformed!", RedirectTo: cookieRedirectURI},
			query:    neturl.Values{"state": {"malformed!"}},
			expected: defaultRedirectURI,
		},
		{
			name: "invalid redirect in cookie",
			cookie: &openid.LogoutCookie{
				State:      defaultState,
				RedirectTo: "http://not-wonderwall/some/path",
			},
			expected: defaultRedirectURI,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := mock.Config()
			cfg.OpenID.PostLogoutRedirectURI = defaultRedirectURI

			if tt.emptyDefaultURI {
				cfg.OpenID.PostLogoutRedirectURI = ""
			}

			query := tt.query
			if query == nil {
				query = neturl.Values{"state": {defaultState}}
			}
			lc := newLogoutCallback(t, cfg, query, tt.cookie)

			uri := lc.PostLogoutRedirectURI()
			assert.NotEmpty(t, uri)
			assert.Equal(t, tt.expected, uri)
		})
	}
}

func newLogoutCallback(t *testing.T, cfg *config.Config, query neturl.Values, cookie *openid.LogoutCookie) *client.LogoutCallback {
	t.Helper()
	openidCfg := mock.NewTestConfiguration(cfg)
	ingresses := mock.Ingresses(cfg)
	validator := url.NewAbsoluteValidator(ingresses.Hosts())
	req := mock.NewGetRequest(mock.Ingress+"/oauth2/logout/callback?"+query.Encode(), ingresses)
	return newTestClientWithConfig(t, openidCfg).LogoutCallback(req, cookie, validator)
}
