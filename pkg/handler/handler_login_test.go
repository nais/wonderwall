package handler_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nais/wonderwall/pkg/cookie"
	"github.com/nais/wonderwall/pkg/middleware"
	"github.com/nais/wonderwall/pkg/mock"
	"github.com/nais/wonderwall/pkg/openid"
	"github.com/nais/wonderwall/pkg/router"
	urlpkg "github.com/nais/wonderwall/pkg/url"
)

// unknownState is well-formed (43-char base64url, like a real state) but matches no pending login.
var unknownState = strings.Repeat("A", 43)

func TestLoginAttempts_OverlappingLoginsComplete(t *testing.T) {
	const (
		targetA = "/app-a"
		targetB = "/app-b"
	)

	for _, order := range []struct {
		name     string
		complete []string
	}{
		{name: "A then B", complete: []string{targetA, targetB}},
		{name: "B then A", complete: []string{targetB, targetA}},
	} {
		t.Run(order.name, func(t *testing.T) {
			idp := newLoginAttemptsIDP(t)
			client := idp.RelyingPartyClient()
			logger := log.StandardLogger()
			previousHooks := logger.ReplaceHooks(make(log.LevelHooks))
			t.Cleanup(func() { logger.ReplaceHooks(previousHooks) })
			hook := logtest.NewLocal(logger)

			authorize := map[string]response{
				targetA: beginLogin(t, client, idp, targetA),
				targetB: beginLogin(t, client, idp, targetB),
			}
			attemptIDs := make(map[string]string, len(authorize))
			for target, resp := range authorize {
				state := resp.Location.Query().Get("state")
				jar := client.Jar.Cookies(jarURL(t, idp, "/oauth2/callback"))
				attemptCookie := getCookieFromJar(cookie.LoginAttemptName(state), jar)
				require.NotNil(t, attemptCookie)
				attemptIDs[target] = strings.TrimPrefix(attemptCookie.Name, cookie.Login+".")
			}
			require.NotEqual(t, attemptIDs[targetA], attemptIDs[targetB])

			for _, target := range order.complete {
				completeLogin(t, client, idp, authorize[target], target)
			}
			var started, completed []any
			for _, entry := range hook.AllEntries() {
				switch entry.Message {
				case "login: redirecting to identity provider":
					started = append(started, entry.Data["login_attempt_id"])
				case "callback: successful login":
					completed = append(completed, entry.Data["login_attempt_id"])
				}
			}
			assert.Equal(t, []any{attemptIDs[targetA], attemptIDs[targetB]}, started)
			assert.Equal(t, []any{attemptIDs[order.complete[0]], attemptIDs[order.complete[1]]}, completed)

			sess := sessionInfo(t, idp, client)
			assert.Equal(t, http.StatusOK, sess.StatusCode)
		})
	}
}

func TestLoginAttempts_UnmatchedCallbackKeepsPendingAttempts(t *testing.T) {
	tests := []struct {
		name  string
		query url.Values
	}{
		{
			name:  "code with unknown state",
			query: url.Values{"code": {"unknown-code"}, "state": {unknownState}},
		},
		{
			name:  "idp error without state",
			query: url.Values{"error": {"access_denied"}},
		},
		{
			name:  "idp error with malformed state",
			query: url.Values{"error": {"access_denied"}, "state": {"x"}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			idp := newLoginAttemptsIDP(t)
			client := idp.RelyingPartyClient()

			authorizeA := beginLogin(t, client, idp, "/app-a")
			authorizeB := beginLogin(t, client, idp, "/app-b")

			stateA := authorizeA.Location.Query().Get("state")
			stateB := authorizeB.Location.Query().Get("state")
			require.NotEmpty(t, stateA)
			require.NotEmpty(t, stateB)

			// The error handler auto-retries with a 307 redirect back to login; no session is created.
			resp := getNavigational(t, client, callbackWithQuery(t, authorizeA, test.query))
			assert.Equal(t, http.StatusTemporaryRedirect, resp.StatusCode)

			sess := sessionInfo(t, idp, client)
			assert.Equal(t, http.StatusUnauthorized, sess.StatusCode)

			// Both pending attempts must survive the unmatched callback and still complete.
			jar := client.Jar.Cookies(jarURL(t, idp, "/oauth2/callback"))
			assert.NotNil(t, getCookieFromJar(cookie.LoginAttemptName(stateA), jar))
			assert.NotNil(t, getCookieFromJar(cookie.LoginAttemptName(stateB), jar))

			completeLogin(t, client, idp, authorizeB, "/app-b")
			completeLogin(t, client, idp, authorizeA, "/app-a")

			sess = sessionInfo(t, idp, client)
			assert.Equal(t, http.StatusOK, sess.StatusCode)
		})
	}
}

func TestLoginAttempts_FailedExchangeConsumesOnlyMatchedAttempt(t *testing.T) {
	for _, tt := range []struct {
		name  string
		query url.Values
	}{
		{name: "provider error", query: url.Values{"error": {"access_denied"}}},
		{name: "invalid code", query: url.Values{"code": {"unknown-code"}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			idp := newLoginAttemptsIDP(t)
			client := idp.RelyingPartyClient()

			authorizeA := beginLogin(t, client, idp, "/app-a")
			authorizeB := beginLogin(t, client, idp, "/app-b")

			stateA := authorizeA.Location.Query().Get("state")
			stateB := authorizeB.Location.Query().Get("state")
			require.NotEmpty(t, stateA)
			tt.query.Set("state", stateA)

			errResp := getNavigational(t, client, callbackWithQuery(t, authorizeA, tt.query))
			assert.Equal(t, http.StatusTemporaryRedirect, errResp.StatusCode)
			require.NotNil(t, errResp.Location)
			assert.Equal(t, "/app-a", errResp.Location.Query().Get("redirect"), "retry must use the matched attempt's redirect")

			jar := client.Jar.Cookies(jarURL(t, idp, "/oauth2/callback"))
			assert.Nil(t, getCookieFromJar(cookie.LoginAttemptName(stateA), jar))
			assert.NotNil(t, getCookieFromJar(cookie.LoginAttemptName(stateB), jar))

			completeLogin(t, client, idp, authorizeB, "/app-b")
		})
	}
}

func TestLoginAttempts_CookieScope(t *testing.T) {
	tests := []struct {
		name         string
		prefix       string
		cookiePrefix string
		wantPath     string
	}{
		{name: "root ingress", prefix: "", wantPath: "/oauth2"},
		{name: "prefixed ingress", prefix: "/prefix", wantPath: "/prefix/oauth2"},
		{name: "__Host- cookie prefix", prefix: "", cookiePrefix: "__Host-wonderwall", wantPath: "/"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.cookiePrefix != "" {
				cookie.ConfigureCookieNamesWithPrefix(test.cookiePrefix)
				t.Cleanup(func() { cookie.ConfigureCookieNamesWithPrefix(cookie.DefaultPrefix) })
			}

			cfg := mock.Config()
			cfg.Ingresses = []string{mock.Ingress + test.prefix}

			idp := mock.NewIdentityProvider(cfg)
			t.Cleanup(idp.Close)

			handler := router.New(idp.RelyingPartyHandler, cfg)
			wantPath := test.wantPath

			loginReq := httptest.NewRequest(http.MethodGet, mock.Ingress+test.prefix+"/oauth2/login?redirect=%2Fapp-a", nil)
			loginReq.Header.Set("Sec-Fetch-Mode", "navigate")
			loginReq.Header.Set("Sec-Fetch-Dest", "document")
			loginRec := httptest.NewRecorder()
			handler.ServeHTTP(loginRec, loginReq)
			require.Equal(t, http.StatusFound, loginRec.Code)

			loc, err := loginRec.Result().Location()
			require.NoError(t, err)

			state := loc.Query().Get("state")
			require.NotEmpty(t, state)

			attemptName := cookie.LoginAttemptName(state)
			attempt := findSetCookie(t, loginRec.Result().Header, attemptName)
			assert.Equal(t, wantPath, attempt.Path)
			assert.Empty(t, attempt.Domain)
			assert.Equal(t, 900, attempt.MaxAge)
			assert.Equal(t, http.SameSiteLaxMode, attempt.SameSite)
			assert.True(t, attempt.HttpOnly)

			callbackReq := httptest.NewRequest(http.MethodGet, mock.Ingress+test.prefix+"/oauth2/callback?error=access_denied&state="+url.QueryEscape(state), nil)
			callbackReq.Header.Set("Sec-Fetch-Mode", "navigate")
			callbackReq.Header.Set("Sec-Fetch-Dest", "document")
			callbackReq.AddCookie(&http.Cookie{Name: attempt.Name, Value: attempt.Value})
			callbackRec := httptest.NewRecorder()
			handler.ServeHTTP(callbackRec, callbackReq)

			cleared := findSetCookie(t, callbackRec.Result().Header, attemptName)
			assert.Equal(t, wantPath, cleared.Path)
			assert.Empty(t, cleared.Domain)
			assert.Equal(t, -1, cleared.MaxAge)
		})
	}
}

func TestLoginAttempts_EvictsOldestWhenBudgetFull(t *testing.T) {
	idp := newLoginAttemptsIDP(t)
	client := idp.RelyingPartyClient()

	loginURL := idp.RelyingPartyServer.URL + "/oauth2/login?redirect=/after-login"
	first := getNavigational(t, client, loginURL)
	require.Equal(t, http.StatusFound, first.StatusCode)
	require.NotNil(t, first.Location)

	assert.Empty(t, client.Jar.Cookies(jarURL(t, idp, "")), "pending login cookies must stay off ordinary app requests")
	loginPath := jarURL(t, idp, "/oauth2/login")

	attemptName := cookie.LoginAttemptName(first.Location.Query().Get("state"))
	findSetCookie(t, first.Headers, attemptName)

	var last response
	evictedOldest := false
	for range 16 {
		last = getNavigational(t, client, loginURL)
		require.Equal(t, http.StatusFound, last.StatusCode)
		if getCookieFromJar(attemptName, client.Jar.Cookies(loginPath)) == nil {
			evictedOldest = true
			break
		}
	}
	require.True(t, evictedOldest, "login should evict the oldest pending cookie when the budget fills")

	require.NotNil(t, last.Location)
	auth := get(t, client, last.Location.String())
	require.Equal(t, http.StatusFound, auth.StatusCode)
	require.NotNil(t, auth.Location)
	completed := getNavigational(t, client, auth.Location.String())
	require.Equal(t, http.StatusFound, completed.StatusCode)
	require.NotNil(t, completed.Location)
	assert.Equal(t, "/after-login", completed.Location.Path)
}

func TestLoginAttempts_LargeAttemptUsesFullBudget(t *testing.T) {
	for _, tt := range []struct {
		name           string
		redirectLength int
		keepsSecond    bool
	}{
		{"evicts oldest only", 1400, true},
		{"evicts both if necessary", 1800, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			idp := newLoginAttemptsIDP(t)
			client := idp.RelyingPartyClient()
			loginPath := jarURL(t, idp, "/oauth2/login")

			authorizeA := beginLogin(t, client, idp, "/app-a")
			authorizeB := beginLogin(t, client, idp, "/app-b")
			largeRedirect := "/" + strings.Repeat("c", tt.redirectLength-1)
			authorizeC := beginLogin(t, client, idp, largeRedirect)

			pending := client.Jar.Cookies(loginPath)
			pendingBytes := 0
			for _, c := range pending {
				if cookie.IsLoginAttempt(c.Name) {
					pendingBytes += len(c.Name) + len(c.Value) + len("; =")
				}
			}
			assert.LessOrEqual(t, pendingBytes, 3*1024)
			assert.Nil(t, getCookieFromJar(cookie.LoginAttemptName(authorizeA.Location.Query().Get("state")), pending))
			second := getCookieFromJar(cookie.LoginAttemptName(authorizeB.Location.Query().Get("state")), pending)
			if tt.keepsSecond {
				require.NotNil(t, second)
				completeLogin(t, client, idp, authorizeB, "/app-b")
			} else {
				assert.Nil(t, second)
			}
			completeLogin(t, client, idp, authorizeC, largeRedirect)
		})
	}
}

func TestLoginCookie_LongRedirects(t *testing.T) {
	manySeparators := "/app?" + strings.TrimSuffix(strings.Repeat("a=1&", 450), "&")

	for _, tt := range []struct {
		name     string
		redirect string
		want     string
	}{
		{"query with many separators is kept", manySeparators, manySeparators},
		{"oversized query is dropped", "/app?q=" + strings.Repeat("a", 2400), "/app"},
		{"oversized path falls back to the default redirect", "/" + strings.Repeat("a", 2400), "/"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			idp := newLoginAttemptsIDP(t)
			client := idp.RelyingPartyClient()

			authorizeResp := beginLogin(t, client, idp, tt.redirect)
			resp := getNavigational(t, client, authorizeResp.Location.String())
			require.Equal(t, http.StatusFound, resp.StatusCode)
			require.NotNil(t, resp.Location)
			assert.Equal(t, tt.want, resp.Location.RequestURI())
		})
	}
}

func TestLoginCookie_RedirectStatus(t *testing.T) {
	for _, tt := range []struct {
		redirect       string
		storedRedirect string
		status         string
	}{
		{"/app?q=" + strings.Repeat("a", 3500), "/app", "query_removed"},
		{"/" + strings.Repeat("a", 3500), "/", "default_redirect"},
		{"/app", "/app", "unchanged"},
	} {
		t.Run(tt.status, func(t *testing.T) {
			idp := newLoginAttemptsIDP(t)
			logger, hook := logtest.NewNullLogger()
			logs := middleware.Logger("test")
			logs.Logger = logger
			login := logs.Handler(http.HandlerFunc(idp.RelyingPartyHandler.Login))
			req := idp.GetRequest(mock.Ingress + "/oauth2/login?redirect=" + url.QueryEscape(tt.redirect))
			rec := httptest.NewRecorder()
			login.ServeHTTP(rec, req)
			require.Equal(t, http.StatusFound, rec.Code)

			var warnings []*log.Entry
			for _, entry := range hook.AllEntries() {
				if entry.Level == log.WarnLevel {
					warnings = append(warnings, entry)
				}
				if strings.HasPrefix(entry.Message, "login:") {
					assert.Equal(t, tt.storedRedirect, entry.Data["redirect_after_login"], entry.Message)
					assert.Equal(t, tt.status, entry.Data["login_redirect_status"], entry.Message)
					assert.Equal(t, len(tt.redirect), entry.Data["login_redirect_bytes"], entry.Message)
				}
			}
			if tt.status == "unchanged" {
				assert.Empty(t, warnings)
				return
			}
			require.Len(t, warnings, 1)
			assert.Equal(t, "login: redirect shortened to fit the login cookie", warnings[0].Message)
		})
	}
}

func newLoginAttemptsIDP(t *testing.T) *mock.IdentityProvider {
	t.Helper()

	idp := mock.NewIdentityProvider(mock.Config())
	t.Cleanup(idp.Close)

	return idp
}

// beginLogin starts a login through /oauth2/login with the given post-login redirect and
// follows it to the mock identity provider, without calling back to Wonderwall yet.
func beginLogin(t *testing.T, client *http.Client, idp *mock.IdentityProvider, redirect string) response {
	t.Helper()

	loginURL, err := url.Parse(idp.RelyingPartyServer.URL + "/oauth2/login")
	require.NoError(t, err)

	q := loginURL.Query()
	q.Set(urlpkg.RedirectQueryParameter, redirect)
	loginURL.RawQuery = q.Encode()

	loginResp := getNavigational(t, client, loginURL.String())
	require.Equal(t, http.StatusFound, loginResp.StatusCode)
	require.NotNil(t, loginResp.Location)

	authorizeResp := get(t, client, loginResp.Location.String())
	require.Equal(t, http.StatusFound, authorizeResp.StatusCode)
	require.NotNil(t, authorizeResp.Location)

	return authorizeResp
}

// completeLogin calls back to Wonderwall with the identity provider response and asserts the login
// redirects to the expected target with a session cookie set.
func completeLogin(t *testing.T, client *http.Client, idp *mock.IdentityProvider, authorizeResp response, wantRedirect string) {
	t.Helper()

	resp := getNavigational(t, client, authorizeResp.Location.String())
	assert.Equal(t, http.StatusFound, resp.StatusCode)
	require.NotNil(t, resp.Location)
	assert.Equal(t, wantRedirect, resp.Location.Path)

	assert.NotNil(t, getCookieFromJar(cookie.Session, client.Jar.Cookies(jarURL(t, idp, ""))))
}

func jarURL(t *testing.T, idp *mock.IdentityProvider, path string) *url.URL {
	t.Helper()

	u, err := url.Parse(idp.RelyingPartyServer.URL + path)
	require.NoError(t, err)

	return u
}

func findSetCookie(t *testing.T, headers http.Header, name string) *http.Cookie {
	t.Helper()

	for _, c := range (&http.Response{Header: headers}).Cookies() {
		if c.Name == name {
			return c
		}
	}

	require.Failf(t, "missing Set-Cookie", "cookie %q not set", name)
	return nil
}

func callbackWithQuery(t *testing.T, authorizeResp response, query url.Values) string {
	t.Helper()

	callbackURL, err := url.Parse(authorizeResp.Location.String())
	require.NoError(t, err)

	callbackURL.RawQuery = query.Encode()

	return callbackURL.String()
}

// TODO: remove the tests below with the legacy login cookie fallback.

// Logins started on an earlier release carry the legacy shared cookie, which
// callbacks must still accept during a rolling deploy.
func TestLegacyLoginCookie_CompletesLogin(t *testing.T) {
	idp := newLoginAttemptsIDP(t)
	client := idp.RelyingPartyClient()

	authorizeResp := beginLogin(t, client, idp, "/after-login")
	replaceWithLegacyCookie(t, client, idp, authorizeResp)
	completeLogin(t, client, idp, authorizeResp, "/after-login")
}

func TestLegacyLoginCookie_MismatchedStateKeepsCookie(t *testing.T) {
	idp := newLoginAttemptsIDP(t)
	client := idp.RelyingPartyClient()
	authorizeResp := beginLogin(t, client, idp, "/after-login")
	replaceWithLegacyCookie(t, client, idp, authorizeResp)

	resp := getNavigational(t, client, callbackWithQuery(t, authorizeResp, url.Values{
		"state": {unknownState},
		"error": {"access_denied"},
	}))
	assert.Equal(t, http.StatusTemporaryRedirect, resp.StatusCode)
	require.NotNil(t, resp.Location)
	assert.NotEqual(t, "/after-login", resp.Location.Query().Get("redirect"), "retry must not use the unmatched cookie's redirect")
	jar := client.Jar.Cookies(jarURL(t, idp, "/oauth2/callback"))
	assert.NotNil(t, getCookieFromJar(cookie.Login, jar))

	completeLogin(t, client, idp, authorizeResp, "/after-login")
}

// replaceWithLegacyCookie swaps the login's per-attempt cookie for the
// equivalent shared cookie that earlier releases write.
func replaceWithLegacyCookie(t *testing.T, client *http.Client, idp *mock.IdentityProvider, authorizeResp response) {
	t.Helper()
	crypter := idp.RelyingPartyHandler.Crypter
	state := authorizeResp.Location.Query().Get("state")
	loginPath := jarURL(t, idp, "/oauth2/login")
	attempt := getCookieFromJar(cookie.LoginAttemptName(state), client.Jar.Cookies(loginPath))
	require.NotNil(t, attempt)

	payload, err := (&cookie.Cookie{Cookie: &http.Cookie{Name: cookie.Login, Value: attempt.Value}}).Decrypt(crypter)
	require.NoError(t, err)
	var login openid.LoginCookie
	require.NoError(t, json.Unmarshal([]byte(payload), &login))
	login.ExpiresAtMillis = 0
	legacyPayload, err := json.Marshal(login)
	require.NoError(t, err)
	legacy, err := cookie.Make(cookie.Login, string(legacyPayload), cookie.DefaultOptions()).Encrypt(crypter)
	require.NoError(t, err)

	client.Jar.SetCookies(loginPath, []*http.Cookie{
		{Name: attempt.Name, Path: "/oauth2", MaxAge: -1},
		{Name: legacy.Name, Value: legacy.Value, Path: "/"},
	})
	require.Nil(t, getCookieFromJar(attempt.Name, client.Jar.Cookies(loginPath)))
}
