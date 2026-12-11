package handler

import (
	"errors"
	"net/http"
	urllib "net/url"
	"strings"

	"github.com/nais/wonderwall/pkg/cookie"
	"github.com/nais/wonderwall/pkg/openid"
	"github.com/nais/wonderwall/pkg/router/paths"
	"github.com/nais/wonderwall/pkg/url"
)

// redirectFallback names how a redirect was shortened to fit the login cookie.
type redirectFallback string

const (
	redirectUnchanged     redirectFallback = ""
	redirectQueryRemoved  redirectFallback = "query_removed"
	redirectDefaultTarget redirectFallback = "default_redirect"
)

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

// encryptLoginCookie prepares the login cookie. If the redirect makes the
// cookie too large, it drops the query and fragment, then falls back to the
// default redirect. It returns the redirect stored and the fallback used.
func (s *Standalone) encryptLoginCookie(r *http.Request, loginCookie openid.LoginCookie, redirect string) (*openid.EncryptedLoginCookie, string, redirectFallback, error) {
	opts := s.loginAttemptCookieOptions(r)

	encrypt := func(redirect string) (*openid.EncryptedLoginCookie, error) {
		loginCookie.Referer = redirect
		return loginCookie.Encrypt(opts, s.Crypter)
	}

	encrypted, err := encrypt(redirect)
	if !errors.Is(err, openid.ErrLoginCookieTooLarge) {
		return encrypted, redirect, redirectUnchanged, err
	}

	if u, parseErr := urllib.Parse(redirect); parseErr == nil && (u.RawQuery != "" || u.Fragment != "") {
		u.RawQuery, u.ForceQuery, u.Fragment = "", false, ""
		stripped := u.String()
		cleaned := s.Redirect.Clean(r, stripped)
		encrypted, err = encrypt(cleaned)
		if !errors.Is(err, openid.ErrLoginCookieTooLarge) {
			// Clean replaces a redirect it rejects with the default target.
			if cleaned != stripped {
				return encrypted, cleaned, redirectDefaultTarget, err
			}
			return encrypted, cleaned, redirectQueryRemoved, err
		}
	}

	defaultRedirect := s.Redirect.Clean(r, "")
	encrypted, err = encrypt(defaultRedirect)
	return encrypted, defaultRedirect, redirectDefaultTarget, err
}
