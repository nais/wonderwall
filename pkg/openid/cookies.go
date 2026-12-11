package openid

import (
	"bytes"
	"cmp"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/nais/wonderwall/internal/crypto"
	"github.com/nais/wonderwall/pkg/cookie"
)

// StateBytes is the number of random bytes in the generated callback state.
const StateBytes = 32

const (
	loginAttemptLifetime = 15 * time.Minute
	// Leave room in the request header for session cookies and other headers.
	loginAttemptCookieBudgetBytes = 3 * 1024
	maxLoginAttemptEvictions      = 16
)

var (
	ErrLoginCookieTooLarge      = errors.New("login cookie exceeds the login cookie budget")
	ErrLoginCookieStateMismatch = errors.New("state parameter mismatch (possible csrf)")
)

type LoginCookie struct {
	Acr             string `json:"acr"`
	CodeVerifier    string `json:"code_verifier"`
	Nonce           string `json:"nonce"`
	RedirectURI     string `json:"redirect_uri"`
	Referer         string `json:"referer"`
	State           string `json:"state"`
	ExpiresAtMillis int64  `json:"expires_at_millis,omitempty"`
}

// EncryptedLoginCookie is a login cookie that is ready to be written.
type EncryptedLoginCookie struct {
	cookie *cookie.Cookie
	opts   cookie.Options
}

type LogoutCookie struct {
	State      string `json:"state"`
	RedirectTo string `json:"redirect_to"`
}

// IsAttempt reports whether this is a per-attempt cookie. Legacy shared
// cookies have no expiry.
func (l *LoginCookie) IsAttempt() bool {
	return l.ExpiresAtMillis != 0
}

func (l *LoginCookie) cookieName() string {
	if l.IsAttempt() {
		return cookie.LoginAttemptName(l.State)
	}
	return cookie.Login
}

// Clear removes this cookie. The options must match those used to set it.
func (l *LoginCookie) Clear(w http.ResponseWriter, opts cookie.Options) {
	cookie.Clear(w, l.cookieName(), opts)
}

// Encrypt uses a value receiver so setting the expiry leaves the caller's copy unchanged.
func (l LoginCookie) Encrypt(opts cookie.Options, crypter crypto.Crypter) (*EncryptedLoginCookie, error) {
	l.ExpiresAtMillis = time.Now().Add(loginAttemptLifetime).UnixMilli()

	// HTML escaping would expand each '&' in a redirect to six bytes.
	var payload bytes.Buffer
	encoder := json.NewEncoder(&payload)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(l); err != nil {
		return nil, fmt.Errorf("marshalling login cookie: %w", err)
	}

	c, err := cookie.Make(l.cookieName(), strings.TrimSuffix(payload.String(), "\n"), opts).Encrypt(crypter)
	if err != nil {
		return nil, err
	}

	// Max-Age, unlike Expires, does not depend on the browser's clock.
	c.MaxAge = int(loginAttemptLifetime.Seconds())
	if cookieHeaderBytes(c.Cookie) > loginAttemptCookieBudgetBytes {
		return nil, ErrLoginCookieTooLarge
	}
	return &EncryptedLoginCookie{cookie: c, opts: opts}, nil
}

// Set writes the cookie and returns how many pending attempts it evicted.
func (e *EncryptedLoginCookie) Set(w http.ResponseWriter, r *http.Request, crypter crypto.Crypter) int {
	remainingBytes := loginAttemptCookieBudgetBytes - cookieHeaderBytes(e.cookie.Cookie)
	evicted := evictLoginAttempts(w, r, crypter, e.opts, remainingBytes)
	cookie.Set(w, e.cookie)
	return evicted
}

// GetLoginCookie returns the login cookie matching the callback's state.
func GetLoginCookie(r *http.Request, crypter crypto.Crypter) (*LoginCookie, error) {
	states := r.URL.Query()["state"]
	if len(states) != 1 {
		return nil, errors.New("missing or repeated callback state")
	}
	state := states[0]
	if decoded, err := base64.RawURLEncoding.Strict().DecodeString(state); err != nil || len(decoded) != StateBytes {
		return nil, errors.New("invalid callback state")
	}

	c, perAttempt, err := lookupLoginCookie(r, state)
	if err != nil {
		return nil, fmt.Errorf("no matching login cookie: %w", err)
	}

	login, err := decryptLoginCookie(c.Cookie, crypter)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(login.State), []byte(state)) != 1 {
		return nil, ErrLoginCookieStateMismatch
	}
	if perAttempt != login.IsAttempt() {
		return nil, errors.New("login cookie format does not match its name")
	}
	if perAttempt && login.ExpiresAtMillis <= time.Now().UnixMilli() {
		return nil, errors.New("login attempt expired")
	}
	return login, nil
}

func GetLogoutCookie(r *http.Request, crypter crypto.Crypter) (*LogoutCookie, error) {
	logoutCookieJson, err := cookie.GetDecrypted(r, cookie.Logout, crypter)
	if err != nil {
		return nil, err
	}

	var logoutCookie LogoutCookie
	err = json.Unmarshal([]byte(logoutCookieJson), &logoutCookie)
	if err != nil {
		return nil, fmt.Errorf("unmarshalling: %w", err)
	}

	return &logoutCookie, nil
}

// evictLoginAttempts clears pending attempts, invalid and oldest first, until
// the rest fit in budgetBytes. Concurrent logins cannot see each other's
// cookies, so the budget is a target rather than a hard limit.
func evictLoginAttempts(w http.ResponseWriter, r *http.Request, crypter crypto.Crypter, opts cookie.Options, budgetBytes int) int {
	type pending struct {
		cookie          *http.Cookie
		expiresAtMillis int64 // zero for cookies that cannot be decrypted
	}

	pendingBytes := 0
	var candidates []pending
	for _, c := range r.Cookies() {
		if !cookie.IsLoginAttempt(c.Name) {
			continue
		}
		pendingBytes += cookieHeaderBytes(c)
		if len(candidates) < maxLoginAttemptEvictions {
			candidates = append(candidates, pending{cookie: c})
		}
	}
	if pendingBytes <= budgetBytes {
		return 0
	}

	for i, candidate := range candidates {
		if login, err := decryptLoginCookie(candidate.cookie, crypter); err == nil {
			candidates[i].expiresAtMillis = login.ExpiresAtMillis
		}
	}
	slices.SortStableFunc(candidates, func(a, b pending) int {
		return cmp.Compare(a.expiresAtMillis, b.expiresAtMillis)
	})
	for i, candidate := range candidates {
		if pendingBytes <= budgetBytes {
			return i
		}
		cookie.Clear(w, candidate.cookie.Name, opts)
		pendingBytes -= cookieHeaderBytes(candidate.cookie)
	}
	return len(candidates)
}

func cookieHeaderBytes(c *http.Cookie) int {
	return len("; ") + len(c.Name) + len("=") + len(c.Value)
}

// lookupLoginCookie returns the attempt's own cookie, or else the legacy
// shared cookie.
// TODO: remove the legacy fallback in the next release; it only serves logins
// that started before an upgrade.
func lookupLoginCookie(r *http.Request, state string) (*cookie.Cookie, bool, error) {
	c, err := cookie.Get(r, cookie.LoginAttemptName(state))
	if !errors.Is(err, http.ErrNoCookie) {
		return c, true, err
	}

	c, err = cookie.Get(r, cookie.Login)
	return c, false, err
}

func decryptLoginCookie(c *http.Cookie, crypter crypto.Crypter) (*LoginCookie, error) {
	payload, err := (&cookie.Cookie{Cookie: c}).Decrypt(crypter)
	if err != nil {
		return nil, err
	}

	var login LoginCookie
	if err := json.Unmarshal([]byte(payload), &login); err != nil {
		return nil, fmt.Errorf("unmarshalling: %w", err)
	}
	return &login, nil
}
