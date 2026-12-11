package handler

import (
	"errors"
	"net/http"
	"strings"

	"github.com/nais/wonderwall/pkg/cookie"
	"github.com/nais/wonderwall/pkg/openid"
	"github.com/nais/wonderwall/pkg/router/paths"
	"github.com/nais/wonderwall/pkg/url"
)

// redirectStatus names how a redirect was changed to fit the login cookie.
type redirectStatus string

const (
	redirectUnchanged     redirectStatus = "unchanged"
	redirectQueryRemoved  redirectStatus = "query_removed"
	redirectDefaultTarget redirectStatus = "default_redirect"
)

type preparedLoginCookie struct {
	cookie         *openid.EncryptedLoginCookie
	redirect       string
	redirectStatus redirectStatus
}

func (s *Standalone) loginAttemptCookieOptions(r *http.Request) cookie.Options {
	// Login needs the cookies to evict old attempts, and the callback to complete
	// one. The callback returns to the login host, so omit the SSO domain.
	path := url.MatchingPath(r).JoinPath(paths.OAuth2).EscapedPath()
	// Browsers reject __Host- cookies unless Path=/.
	if strings.HasPrefix(cookie.Login, "__Host-") {
		path = "/"
	}
	return s.legacyLoginCookieOptions(r).WithDomain("").WithPath(path)
}

// TODO: remove with the legacy login cookie fallback.
func (s *Standalone) legacyLoginCookieOptions(r *http.Request) cookie.Options {
	return s.GetCookieOptions(r).WithSameSite(http.SameSiteLaxMode)
}

// prepareLoginCookie encrypts the login cookie with the given redirect. If the
// cookie is too large, it retries without the redirect's query and fragment,
// and finally with the default redirect.
func (s *Standalone) prepareLoginCookie(r *http.Request, loginCookie openid.LoginCookie, redirect string) (preparedLoginCookie, error) {
	opts := s.loginAttemptCookieOptions(r)

	// loginCookie is a copy, so setting Referer does not affect the caller.
	encrypt := func(redirect string, status redirectStatus) (preparedLoginCookie, error) {
		loginCookie.Referer = redirect
		encrypted, err := loginCookie.Encrypt(opts, s.Crypter)
		if err != nil {
			return preparedLoginCookie{}, err
		}
		return preparedLoginCookie{cookie: encrypted, redirect: redirect, redirectStatus: status}, nil
	}

	prepared, err := encrypt(redirect, redirectUnchanged)
	if err == nil {
		return prepared, nil
	}
	if !errors.Is(err, openid.ErrLoginCookieTooLarge) {
		return preparedLoginCookie{}, err
	}

	// Stripping can make a redirect invalid, e.g. "?q=1" becomes "".
	if stripped, ok := url.StripQueryAndFragment(redirect); ok && s.Redirect.IsValidRedirect(r, stripped) {
		prepared, err := encrypt(stripped, redirectQueryRemoved)
		if err == nil {
			return prepared, nil
		}
		if !errors.Is(err, openid.ErrLoginCookieTooLarge) {
			return preparedLoginCookie{}, err
		}
	}

	return encrypt(s.Redirect.Clean(r, ""), redirectDefaultTarget)
}
