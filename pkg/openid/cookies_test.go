package openid_test

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nais/wonderwall/internal/crypto"
	"github.com/nais/wonderwall/pkg/cookie"
	"github.com/nais/wonderwall/pkg/openid"
)

func TestGetLoginCookie(t *testing.T) {
	state, err := crypto.Text(openid.StateBytes)
	require.NoError(t, err)
	key := make([]byte, crypto.KeySize)
	_, err = rand.Read(key)
	require.NoError(t, err)
	crypter := crypto.NewCrypter(key)

	encrypt := func(name string, login openid.LoginCookie) *http.Cookie {
		t.Helper()
		payload, err := json.Marshal(login)
		require.NoError(t, err)
		c, err := cookie.Make(name, string(payload), cookie.DefaultOptions()).Encrypt(crypter)
		require.NoError(t, err)
		return c.Cookie
	}

	now := time.Now()
	validQuery := "state=" + state
	legacy := encrypt(cookie.Login, openid.LoginCookie{State: state})

	for _, tt := range []struct {
		name    string
		query   string
		cookies []*http.Cookie
		// wantErr is matched exactly when set; otherwise any error is accepted.
		wantErr string
	}{
		{
			name:    "expired attempt",
			query:   validQuery,
			cookies: []*http.Cookie{encrypt(cookie.LoginAttemptName(state), openid.LoginCookie{State: state, ExpiresAtMillis: now.Add(-time.Minute).UnixMilli()})},
			wantErr: "login attempt expired",
		},
		{
			name:    "attempt under legacy name",
			query:   validQuery,
			cookies: []*http.Cookie{encrypt(cookie.Login, openid.LoginCookie{State: state, ExpiresAtMillis: now.Add(time.Minute).UnixMilli()})},
			wantErr: "unexpected login cookie format",
		},
		{
			name:    "legacy cookie under attempt name",
			query:   validQuery,
			cookies: []*http.Cookie{encrypt(cookie.LoginAttemptName(state), openid.LoginCookie{State: state})},
			wantErr: "unexpected login cookie format",
		},
		{
			name:    "repeated state",
			query:   "state=" + state + "&state=" + state,
			cookies: []*http.Cookie{legacy},
		},
		{
			name:    "state is not base64url",
			query:   "state=" + strings.Repeat("!", 43),
			cookies: []*http.Cookie{legacy},
		},
		{
			// A broken attempt cookie must not fall back to a valid legacy cookie.
			name:    "undecryptable attempt cookie",
			query:   validQuery,
			cookies: []*http.Cookie{{Name: cookie.LoginAttemptName(state), Value: "invalid"}, legacy},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/oauth2/callback?"+tt.query, nil)
			for _, c := range tt.cookies {
				req.AddCookie(c)
			}

			login, err := openid.GetLoginCookie(req, crypter)
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
			} else {
				require.Error(t, err)
			}
			require.Nil(t, login)
		})
	}

	t.Run("legacy cookie state mismatch", func(t *testing.T) {
		receivedState, err := crypto.Text(openid.StateBytes)
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodGet, "/oauth2/callback?state="+receivedState, nil)
		req.AddCookie(legacy)

		login, err := openid.GetLoginCookie(req, crypter)
		require.ErrorIs(t, err, openid.ErrLoginCookieStateMismatch)
		assert.Nil(t, login)
		assert.ErrorContains(t, err, cookie.LoginAttemptID(state))
		assert.ErrorContains(t, err, cookie.LoginAttemptID(receivedState))
		assert.NotContains(t, err.Error(), state)
		assert.NotContains(t, err.Error(), receivedState)
	})
}
