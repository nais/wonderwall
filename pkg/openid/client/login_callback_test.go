package client_test

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/nais/wonderwall/pkg/cookie"
	"github.com/nais/wonderwall/pkg/mock"
	"github.com/nais/wonderwall/pkg/openid"
	"github.com/nais/wonderwall/pkg/openid/client"
	urlpkg "github.com/nais/wonderwall/pkg/url"
)

var (
	matchedState = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x01}, openid.StateBytes))
	otherState   = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x02}, openid.StateBytes))
)

func TestLoginCallback(t *testing.T) {
	t.Run("happy path", func(t *testing.T) {
		url := mock.Ingress + "/oauth2/callback?code=some-code&state=" + matchedState
		result, err := newLoginCallback(t, url, nil)
		require.NoError(t, err)
		require.NotNil(t, result.Cookie)

		assert.Equal(t, matchedState, result.Cookie.State)
		assert.Equal(t, "some-acr", result.Cookie.Acr)

		tokens, err := result.Exchange(t.Context())
		require.NoError(t, err)
		require.NotNil(t, tokens)

		assert.NotEmpty(t, tokens.AccessToken)
		assert.NotEmpty(t, tokens.RefreshToken)
		assert.NotEmpty(t, tokens.IDToken.Serialized())
		assert.NotEmpty(t, tokens.TokenType)
		assert.NotEmpty(t, tokens.Expiry)

		assert.Equal(t, "Bearer", tokens.TokenType)

		assert.True(t, time.Now().Before(tokens.Expiry))
		assert.True(t, tokens.Expiry.Before(time.Now().Add(time.Hour)))
	})

	t.Run("state with no matching cookie", func(t *testing.T) {
		url := mock.Ingress + "/oauth2/callback?code=some-code&state=" + otherState
		result, err := newLoginCallback(t, url, nil)
		assert.ErrorIs(t, err, client.ErrCallbackInvalidCookie)
		assert.ErrorIs(t, err, http.ErrNoCookie)
		assert.Nil(t, result.Cookie)
	})

	t.Run("missing state", func(t *testing.T) {
		url := mock.Ingress + "/oauth2/callback"
		result, err := newLoginCallback(t, url, nil)
		assert.ErrorIs(t, err, client.ErrCallbackInvalidCookie)
		assert.ErrorContains(t, err, "missing or repeated callback state")
		assert.Nil(t, result.Cookie)
	})

	t.Run("identity provider error", func(t *testing.T) {
		url := mock.Ingress + "/oauth2/callback?error=invalid_client&error_description=client%20authentication%20failed&state=" + matchedState

		result, err := newLoginCallback(t, url, nil)
		require.NoError(t, err)
		require.NotNil(t, result.Cookie)
		assert.Equal(t, matchedState, result.Cookie.State)

		tokens, err := result.Exchange(t.Context())
		assert.ErrorIs(t, err, client.ErrCallbackIdentityProvider)
		assert.Nil(t, tokens)
	})

	t.Run("supports authorization response with iss parameter", func(t *testing.T) {
		url := mock.Ingress + "/oauth2/callback?code=some-code&state=" + matchedState + "&iss=https://some-issuer"
		result, err := newLoginCallback(t, url, func(idp *mock.IdentityProvider) {
			idp.OpenIDConfig.TestProvider.SetIssuer("https://some-issuer")
			idp.OpenIDConfig.TestProvider.WithAuthorizationResponseIssParameterSupported()
		})
		require.NoError(t, err)

		_, err = result.Exchange(t.Context())
		assert.NoError(t, err)
	})

	t.Run("missing issuer", func(t *testing.T) {
		url := mock.Ingress + "/oauth2/callback?code=some-code&state=" + matchedState
		result, err := newLoginCallback(t, url, func(idp *mock.IdentityProvider) {
			idp.OpenIDConfig.TestProvider.WithAuthorizationResponseIssParameterSupported()
		})
		require.NoError(t, err)

		tokens, err := result.Exchange(t.Context())
		assert.ErrorIs(t, err, client.ErrCallbackInvalidIssuer)
		assert.ErrorContains(t, err, "missing issuer parameter")
		assert.Nil(t, tokens)
	})

	t.Run("invalid issuer", func(t *testing.T) {
		url := mock.Ingress + "/oauth2/callback?code=some-code&state=" + matchedState + "&iss=https://wrong-issuer"
		result, err := newLoginCallback(t, url, func(idp *mock.IdentityProvider) {
			idp.OpenIDConfig.TestProvider.SetIssuer("https://some-issuer")
			idp.OpenIDConfig.TestProvider.WithAuthorizationResponseIssParameterSupported()
		})
		require.NoError(t, err)

		tokens, err := result.Exchange(t.Context())
		assert.ErrorIs(t, err, client.ErrCallbackInvalidIssuer)
		assert.ErrorContains(t, err, "issuer mismatch: expected \"https://some-issuer\", got \"https://wrong-issuer\"")
		assert.Nil(t, tokens)
	})

	t.Run("invalid code", func(t *testing.T) {
		url := mock.Ingress + "/oauth2/callback?code=some-code&state=" + matchedState
		result, err := newLoginCallback(t, url, func(idp *mock.IdentityProvider) {
			idp.ProviderHandler.Codes = map[string]*mock.AuthorizeRequest{
				"some-other-code": {},
				"another-code":    {},
			}
		})
		require.NoError(t, err)

		tokens, err := result.Exchange(t.Context())
		assert.ErrorIs(t, err, client.ErrCallbackRedeemTokens)
		assert.Nil(t, tokens)
	})

	t.Run("nonce mismatch", func(t *testing.T) {
		url := mock.Ingress + "/oauth2/callback?code=some-code&state=" + matchedState
		result, err := newLoginCallback(t, url, func(idp *mock.IdentityProvider) {
			idp.ProviderHandler.Codes["some-code"].Nonce = "some-other-nonce"
		})
		require.NoError(t, err)

		tokens, err := result.Exchange(t.Context())
		assert.ErrorIs(t, err, client.ErrCallbackRedeemTokens)
		assert.Nil(t, tokens)
	})

	t.Run("redirect_uri mismatch", func(t *testing.T) {
		url := mock.Ingress + "/oauth2/callback?code=some-code&state=" + matchedState
		result, err := newLoginCallback(t, url, func(idp *mock.IdentityProvider) {
			idp.ProviderHandler.Codes["some-code"].RedirectUri = "http://not-wonderwall/oauth2/callback"
		})
		require.NoError(t, err)

		tokens, err := result.Exchange(t.Context())
		assert.ErrorIs(t, err, client.ErrCallbackRedeemTokens)
		assert.Nil(t, tokens)
	})

	t.Run("unexpected audience", func(t *testing.T) {
		url := mock.Ingress + "/oauth2/callback?code=some-code&state=" + matchedState
		result, err := newLoginCallback(t, url, func(idp *mock.IdentityProvider) {
			idp.Cfg.OpenID.ClientID = "new-client-id"
		})
		require.NoError(t, err)

		tokens, err := result.Exchange(t.Context())
		assert.ErrorIs(t, err, client.ErrCallbackRedeemTokens)
		assert.Nil(t, tokens)
	})

	t.Run("invalid acr", func(t *testing.T) {
		url := mock.Ingress + "/oauth2/callback?code=some-code&state=" + matchedState
		result, err := newLoginCallback(t, url, func(idp *mock.IdentityProvider) {
			idp.ProviderHandler.Codes["some-code"].AcrLevel = "some-invalid-acr"
		})
		require.NoError(t, err)

		tokens, err := result.Exchange(t.Context())
		assert.ErrorIs(t, err, client.ErrCallbackRedeemTokens)
		assert.ErrorContains(t, err, "invalid acr: got \"some-invalid-acr\", expected \"some-acr\"")
		assert.Nil(t, tokens)
	})
}

func TestLoginCallbackRejectsTokenTypeMismatch(t *testing.T) {
	for _, test := range []struct {
		name      string
		dpop      bool
		tokenType string
	}{
		{name: "DPoP with disabled mode", tokenType: openid.TokenTypeDPoP},
		{name: "Bearer with enabled mode", dpop: true, tokenType: openid.TokenTypeBearer},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := newLoginCallbackWithOptions(t, test.dpop, mock.Ingress+"/oauth2/callback?code=some-code&state="+matchedState, func(idp *mock.IdentityProvider) {
				idp.ProviderHandler.TokenType = test.tokenType
			})
			require.NoError(t, err)

			tokens, err := result.Exchange(t.Context())
			assert.ErrorContains(t, err, "token type does not match configured DPoP mode")
			assert.Nil(t, tokens)
		})
	}
}

func newLoginCallback(t *testing.T, url string, mutateFn func(*mock.IdentityProvider)) (client.LoginCallback, error) {
	return newLoginCallbackWithOptions(t, false, url, mutateFn)
}

func newLoginCallbackWithOptions(t *testing.T, dpop bool, callbackURL string, mutateFn func(*mock.IdentityProvider)) (client.LoginCallback, error) {
	cfg := mock.Config()
	cfg.OpenID.DPoP = dpop

	idp := mock.NewIdentityProvider(cfg)
	// Exchange runs after this helper returns, so the provider must stay up until the test ends.
	t.Cleanup(idp.Close)

	req := idp.GetRequest(callbackURL)
	redirect, err := urlpkg.LoginCallback(req)
	require.NoError(t, err)

	idp.ProviderHandler.Codes = map[string]*mock.AuthorizeRequest{
		"some-code": {
			AcrLevel:      "some-acr",
			ClientID:      idp.OpenIDConfig.Client().ClientID(),
			CodeChallenge: oauth2.S256ChallengeFromVerifier("some-verifier"),
			Nonce:         "some-nonce",
			RedirectUri:   redirect,
		},
	}

	if mutateFn != nil {
		mutateFn(idp)
	}

	crypter := idp.RelyingPartyHandler.Crypter
	login := openid.LoginCookie{
		Acr:          "some-acr",
		State:        matchedState,
		Nonce:        "some-nonce",
		CodeVerifier: "some-verifier",
		RedirectURI:  redirect,
	}
	encrypted, err := login.Encrypt(cookie.DefaultOptions(), crypter)
	require.NoError(t, err)

	recorder := httptest.NewRecorder()
	encrypted.Set(recorder, req, crypter)
	cookies := (&http.Response{Header: recorder.Header()}).Cookies()
	require.Len(t, cookies, 1)
	req.AddCookie(cookies[0])

	return idp.RelyingPartyHandler.Client.LoginCallback(req, crypter)
}
