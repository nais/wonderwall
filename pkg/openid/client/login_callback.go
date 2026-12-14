package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/nais/wonderwall/internal/crypto"
	"github.com/nais/wonderwall/internal/o11y/otel"
	"github.com/nais/wonderwall/pkg/openid"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

var (
	ErrCallbackIdentityProvider = errors.New("callback: identity provider error")
	ErrCallbackInvalidCookie    = errors.New("callback: invalid cookie")
	ErrCallbackInvalidIssuer    = errors.New("callback: invalid issuer")
	ErrCallbackRedeemTokens     = errors.New("callback: redeeming tokens")
)

type LoginCallback struct {
	Cookie *openid.LoginCookie
	client *Client
	query  url.Values
}

// LoginCallback validates the callback state against the login cookie. On
// success, the caller must clear the matched cookie regardless of the result from calling [LoginCallback.Exchange].
func (c *Client) LoginCallback(r *http.Request, crypter crypto.Crypter) (LoginCallback, error) {
	loginCookie, err := openid.GetLoginCookie(r, crypter)
	if err != nil {
		if errors.Is(err, openid.ErrLoginCookieStateMismatch) {
			trace.SpanFromContext(r.Context()).SetAttributes(attribute.Bool("login.state_mismatch", true))
		}
		return LoginCallback{}, fmt.Errorf("%w: %w", ErrCallbackInvalidCookie, err)
	}

	return LoginCallback{
		Cookie: loginCookie,
		client: c,
		query:  r.URL.Query(),
	}, nil
}

// Exchange checks the provider response and redeems the authorization code.
func (in LoginCallback) Exchange(ctx context.Context) (*openid.Tokens, error) {
	span := trace.SpanFromContext(ctx)
	if oauthError := in.query.Get("error"); len(oauthError) > 0 {
		oauthErrorDescription := in.query.Get("error_description")
		span.SetAttributes(
			attribute.String("login.oauth_error", oauthError),
			attribute.String("login.oauth_error_description", oauthErrorDescription),
		)
		return nil, fmt.Errorf("%w: %s: %s", ErrCallbackIdentityProvider, oauthError, oauthErrorDescription)
	}

	if err := in.client.authorizationServerIssuerIdentification(in.query.Get("iss")); err != nil {
		span.SetAttributes(attribute.Bool("login.issuer_mismatch", true))
		return nil, fmt.Errorf("%w: %s", ErrCallbackInvalidIssuer, err)
	}

	tokens, err := in.client.redeemTokens(ctx, in.query.Get("code"), in.Cookie)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrCallbackRedeemTokens, err)
	}

	return tokens, nil
}

// Verify iss parameter if provider supports RFC 9207 - OAuth 2.0 Authorization Server Issuer Identification
func (c *Client) authorizationServerIssuerIdentification(iss string) error {
	if !c.cfg.Provider().AuthorizationResponseIssParameterSupported() {
		return nil
	}

	if len(iss) == 0 {
		return fmt.Errorf("missing issuer parameter")
	}

	expectedIss := c.cfg.Provider().Issuer()
	if iss != expectedIss {
		return fmt.Errorf("issuer mismatch: expected %q, got %q", expectedIss, iss)
	}

	return nil
}

func (c *Client) redeemTokens(ctx context.Context, code string, cookie *openid.LoginCookie) (*openid.Tokens, error) {
	ctx, span := otel.StartSpan(ctx, "Client.RedeemTokens")
	defer span.End()

	rawTokens, err := c.AuthCodeGrant(ctx, code, cookie.CodeVerifier, cookie.RedirectURI)
	if err != nil {
		return nil, fmt.Errorf("exchanging authorization code for token: %w", err)
	}
	span.SetAttributes(attribute.Int64("oauth.token_expires_in_seconds", rawTokens.ExpiresIn))

	jwkSet, err := c.jwksProvider.GetPublicJwkSet(ctx)
	if err != nil {
		return nil, fmt.Errorf("getting jwks: %w", err)
	}

	tokens, err := openid.NewTokens(rawTokens, jwkSet, c.cfg, cookie)
	if err != nil {
		// JWKS might not be up to date, so we'll want to force a refresh for the next attempt
		_, _ = c.jwksProvider.RefreshPublicJwkSet(ctx)
		return nil, fmt.Errorf("parsing tokens: %w", err)
	}
	span.SetAttributes(attribute.String("oauth.token_type", tokens.TokenType))

	return tokens, nil
}
