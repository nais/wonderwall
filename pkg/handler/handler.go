package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	urllib "net/url"
	"strconv"
	"time"

	"github.com/nais/wonderwall/internal/crypto"
	"github.com/nais/wonderwall/internal/o11y/otel"
	"github.com/nais/wonderwall/internal/retry"
	"github.com/nais/wonderwall/pkg/config"
	"github.com/nais/wonderwall/pkg/cookie"
	"github.com/nais/wonderwall/pkg/handler/acr"
	"github.com/nais/wonderwall/pkg/handler/autologin"
	"github.com/nais/wonderwall/pkg/ingress"
	"github.com/nais/wonderwall/pkg/metrics"
	mw "github.com/nais/wonderwall/pkg/middleware"
	"github.com/nais/wonderwall/pkg/openid"
	openidclient "github.com/nais/wonderwall/pkg/openid/client"
	openidconfig "github.com/nais/wonderwall/pkg/openid/config"
	"github.com/nais/wonderwall/pkg/router"
	"github.com/nais/wonderwall/pkg/session"
	"github.com/nais/wonderwall/pkg/url"
	log "github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

var _ router.Source = &Standalone{}

type Standalone struct {
	AcrHandler     *acr.Handler
	AutoLogin      *autologin.AutoLogin
	Client         *openidclient.Client
	Config         *config.Config
	CookieOptions  cookie.Options
	Crypter        crypto.Crypter
	Ingresses      *ingress.Ingresses
	Redirect       url.Redirect
	SessionManager session.Manager
	UpstreamProxy  *ReverseProxy
}

func NewStandalone(
	cfg *config.Config,
	jwksProvider openidclient.JwksProvider,
	openidConfig openidconfig.Config,
	crypter crypto.Crypter,
) (*Standalone, error) {
	autoLogin, err := autologin.New(cfg)
	if err != nil {
		return nil, err
	}

	cookieOpts := cookie.DefaultOptions().
		WithSecure(cfg.Cookie.Secure)

	openidClient, err := openidclient.NewClient(openidConfig, jwksProvider)
	if err != nil {
		return nil, err
	}

	ingresses, err := ingress.ParseIngresses(cfg)
	if err != nil {
		return nil, err
	}

	sessionManager, err := session.NewManager(cfg, openidConfig, crypter, openidClient, ingresses)
	if err != nil {
		return nil, err
	}

	upstream := &urllib.URL{
		Host:   cfg.Upstream.Host,
		Scheme: "http",
	}
	upstreamOpts := []ReverseProxyOption{
		WithAccessLogs(cfg.Upstream.AccessLogs),
		WithIDToken(cfg.Upstream.IncludeIDToken),
	}
	if cfg.OpenID.DPoP {
		upstreamOpts = append(upstreamOpts, WithDPoPProof(openidClient.DPoPProof))
	}
	upstreamProxy := NewUpstreamProxy(upstream, upstreamOpts...)

	return &Standalone{
		AcrHandler:     acr.NewHandler(cfg),
		AutoLogin:      autoLogin,
		Client:         openidClient,
		Config:         cfg,
		CookieOptions:  cookieOpts,
		Crypter:        crypter,
		Ingresses:      ingresses,
		Redirect:       url.NewStandaloneRedirect(),
		SessionManager: sessionManager,
		UpstreamProxy:  upstreamProxy,
	}, nil
}

func (s *Standalone) GetAcrHandler() *acr.Handler {
	return s.AcrHandler
}

func (s *Standalone) GetAutoLogin() *autologin.AutoLogin {
	return s.AutoLogin
}

func (s *Standalone) GetCookieOptions(r *http.Request) cookie.Options {
	if s.Config.SSO.Enabled {
		return s.CookieOptions
	}

	path := s.GetPath(r)
	return s.CookieOptions.WithPath(path)
}

func (s *Standalone) GetIngresses() *ingress.Ingresses {
	return s.Ingresses
}

func (s *Standalone) GetPath(r *http.Request) string {
	return GetPath(r, s.GetIngresses())
}

func (s *Standalone) GetSession(r *http.Request) (*session.Session, error) {
	if s.Config.AutoRefreshDisabled() {
		return s.SessionManager.Get(r)
	}
	return s.SessionManager.GetOrRefresh(r)
}

func (s *Standalone) Login(w http.ResponseWriter, r *http.Request) {
	r, span := otel.StartSpanFromRequest(r, "Login")
	defer span.End()

	canonicalRedirect := s.Redirect.Canonical(r)
	login, err := s.Client.Login(r)
	if err != nil {
		s.InternalError(w, r, err)
		return
	}

	// Prepare the login cookie before the prompt handling below can delete the
	// user's session.
	loginCookie, storedRedirect, fallback, err := s.encryptLoginCookie(r, login.Cookie, canonicalRedirect)
	if err != nil {
		s.InternalError(w, r, fmt.Errorf("login: preparing cookie: %w", err))
		return
	}

	fields := login.LogFields(log.Fields{"redirect_after_login": storedRedirect})
	span.SetAttributes(attribute.String("login.redirect_after", storedRedirect))
	logger := mw.LogEntryFrom(r).WithFields(fields)

	if prompt := login.Prompt; prompt != "" {
		logger.Infof("login: prompt='%s'; clearing local session...", prompt)

		sess, _ := s.SessionManager.Get(r)
		if sess != nil {
			if sid := sess.ExternalSessionID(); sid != "" {
				fields["sid"] = sid
				logger = logger.WithFields(fields)
			}

			err := s.SessionManager.Delete(r.Context(), sess)
			if err != nil && !errors.Is(err, session.ErrNotFound) {
				s.InternalError(w, r, fmt.Errorf("login: destroying session: %w", err))
				return
			}
		}

		cookie.Clear(w, cookie.Session, s.GetCookieOptions(r))
	}

	err = s.applyLoginRateLimit(w, r, logger)
	if err != nil {
		s.TooManyRequests(w, r, err)
		return
	}

	if evicted := loginCookie.Set(w, r, s.Crypter); evicted > 0 {
		mw.LogEntryFrom(r).WithFields(log.Fields{
			"event":                  "login_attempts_evicted",
			"login_attempts_evicted": evicted,
		}).Info("login: evicted pending attempts to fit the login cookie budget")
		span.SetAttributes(attribute.Int("login.attempts_evicted", evicted))
	}

	if fallback != redirectUnchanged {
		logger.WithFields(log.Fields{
			"event":                   "login_redirect_shortened",
			"login_redirect_bytes":    len(canonicalRedirect),
			"login_redirect_fallback": string(fallback),
		}).Warn("login: redirect shortened to fit the login cookie")
		span.SetAttributes(
			attribute.Bool("login.redirect_shortened", true),
			attribute.Int("login.redirect_bytes", len(canonicalRedirect)),
			attribute.String("login.redirect_fallback", string(fallback)),
		)
	}

	logger.Info("login: redirecting to identity provider")
	// #nosec G710 -- the URL is built from the authorization endpoint in the provider's metadata document
	http.Redirect(w, r, login.AuthCodeURL, http.StatusFound)
}

// applyLoginRateLimit applies a very rudimentary constant rate limit per user-agent, based on cookies.
// The rate limit is reset (i.e., the cookie should be expired) after the configured cooldown period.
//
// This attempts to prevent an endless redirect loop to the authorization endpoint where already authenticated
// end-users are being sent to the login endpoint ad infinitum.
//
// A time window is considered when counting consecutive attempts towards the maximum permitted attempts.
// Each attempt within the window will increment the attempt counter and reset the window.
// If the window expires with no additional attempts, the counter is discarded.
func (s *Standalone) applyLoginRateLimit(w http.ResponseWriter, r *http.Request, logger *log.Entry) error {
	if !s.Config.RateLimit.Enabled {
		return nil
	}

	span := trace.SpanFromContext(r.Context())
	span.SetAttributes(attribute.Bool("login.rate_limited", false))

	// skip user agents without existing sessions
	sess, _ := s.SessionManager.Get(r)
	if sess == nil {
		return nil
	}

	opts := s.GetCookieOptions(r)
	c, err := cookie.Get(r, cookie.LoginCount)
	if err != nil {
		c = cookie.Make(cookie.LoginCount, "0", opts)
	}

	attempts, err := strconv.Atoi(c.Value)
	if err != nil {
		attempts = 0
	}

	maxAttempts := s.Config.RateLimit.Logins
	window := s.Config.RateLimit.Window
	span.SetAttributes(attribute.Int("login.max_attempts", maxAttempts))

	if attempts >= maxAttempts {
		span.SetAttributes(attribute.Int("login.attempts", attempts))
		span.SetAttributes(attribute.Bool("login.rate_limited", true))
		logger.Infof("login/ratelimit: reached %d recent attempts; applying timeout with expiry after %s", maxAttempts, window)
		return fmt.Errorf("login/ratelimit: exceeded %d recent attempts", maxAttempts)
	}

	attempts += 1
	c = cookie.Make(cookie.LoginCount, strconv.Itoa(attempts), opts)
	c.MaxAge = int(window.Seconds())
	cookie.Set(w, c)
	span.SetAttributes(attribute.Int("login.attempts", attempts))
	return nil
}

func (s *Standalone) LoginCallback(w http.ResponseWriter, r *http.Request) {
	r, span := otel.StartSpanFromRequest(r, "LoginCallback")
	defer span.End()

	opts := s.GetCookieOptions(r)
	logger := mw.LogEntryFrom(r)

	loginCookie, err := openid.GetLoginCookie(r, s.Crypter)
	if err != nil {
		if errors.Is(err, openid.ErrLoginCookieStateMismatch) {
			span.SetAttributes(attribute.Bool("login.state_mismatch", true))
		}
		msg := "callback: fetching login cookie (user might have blocked all cookies, or the callback route was accessed before the login route)"
		s.Unauthorized(w, r, fmt.Errorf("%s: %w", msg, err))
		return
	}

	// Clear only the matched cookie so other pending attempts stay usable.
	if loginCookie.IsAttempt() {
		loginCookie.Clear(w, s.loginAttemptCookieOptions(r))
	} else {
		loginCookie.Clear(w, s.legacyLoginCookieOptions(r))
	}

	tokens, err := s.Client.LoginCallback(r, loginCookie)
	if err != nil {
		if errors.Is(err, openidclient.ErrCallbackInvalidState) || errors.Is(err, openidclient.ErrCallbackInvalidIssuer) {
			s.Unauthorized(w, r, err)
			return
		}

		s.InternalError(w, r, err)
		return
	}

	sessionLifetime := s.Config.Session.MaxLifetime

	sess, err := s.SessionManager.Create(r, tokens, sessionLifetime)
	if err != nil {
		s.InternalError(w, r, fmt.Errorf("callback: creating session: %w", err))
		return
	}

	err = sess.SetCookie(w, opts, s.Crypter)
	if err != nil {
		s.InternalError(w, r, fmt.Errorf("callback: setting session cookie: %w", err))
		return
	}

	redirect := s.Redirect.Clean(r, loginCookie.Referer)
	fields := log.Fields{
		"redirect_to": redirect,
		"sid":         sess.ExternalSessionID(),
	}
	span.SetAttributes(attribute.String("login.redirect_to", redirect))
	span.SetAttributes(attribute.String("login.state", loginCookie.State))

	if acr := tokens.IDToken.Acr(); acr != "" {
		fields["acr"] = acr
		span.SetAttributes(attribute.String("login.acr", acr))
	}

	amr := tokens.IDToken.Amr()
	if amr != "" {
		fields["amr"] = amr
		span.SetAttributes(attribute.String("login.amr", amr))
	}

	if authTime := tokens.IDToken.AuthTime(); !authTime.IsZero() {
		formatted := authTime.Format(time.RFC3339)
		fields["auth_time"] = formatted
		span.SetAttributes(attribute.String("login.auth_time", formatted))
	}

	if locale := tokens.IDToken.Locale(); locale != "" {
		fields["locale"] = locale
		span.SetAttributes(attribute.String("login.locale", locale))
	}

	if oid := tokens.IDToken.Oid(); oid != "" {
		fields["oid"] = oid
		span.SetAttributes(attribute.String("login.oid", oid))
	}

	logger.WithFields(fields).Info("callback: successful login")
	metrics.ObserveLogin(amr, redirect)
	cookie.Clear(w, cookie.Retry, s.GetCookieOptions(r))
	// #nosec G710 -- the redirect is validated by Redirect.Clean
	http.Redirect(w, r, redirect, http.StatusFound)
}

func (s *Standalone) Logout(w http.ResponseWriter, r *http.Request) {
	r, span := otel.StartSpanFromRequest(r, "Logout")
	defer span.End()

	logger := mw.LogEntryFrom(r)
	logout, err := s.Client.Logout(r)
	if err != nil {
		s.InternalError(w, r, err)
		return
	}

	var idToken string

	sess, _ := s.SessionManager.Get(r)
	if sess != nil {
		idToken = sess.IDToken()
		logger = logger.WithField("sid", sess.ExternalSessionID())

		err := s.SessionManager.Delete(r.Context(), sess)
		if err != nil && !errors.Is(err, session.ErrNotFound) {
			s.InternalError(w, r, fmt.Errorf("logout: destroying session: %w", err))
			return
		}

		logger.Debug("logout: session deleted")
	}

	cookie.Clear(w, cookie.Session, s.GetCookieOptions(r))

	// only set a canonical redirect if it was provided in the request as a query parameter
	canonicalRedirect := r.URL.Query().Get(url.RedirectQueryParameter)
	if canonicalRedirect != "" {
		canonicalRedirect = s.Redirect.Canonical(r)
	}

	err = logout.SetCookie(w, s.GetCookieOptions(r), s.Crypter, canonicalRedirect)
	if err != nil {
		s.InternalError(w, r, fmt.Errorf("logout: setting logout cookie: %w", err))
		return
	}

	logger.WithField("redirect_after_logout", canonicalRedirect).
		Info("logout: redirecting to identity provider for global/single-logout")
	span.SetAttributes(attribute.String("logout.redirect_after", canonicalRedirect))
	metrics.ObserveLogout(metrics.LogoutOperationSelfInitiated)
	// #nosec G710 -- the URL is built from the end session endpoint in the provider's metadata document; the redirect after logout is validated by Redirect.Canonical
	http.Redirect(w, r, logout.SingleLogoutURL(idToken), http.StatusFound)
}

func (s *Standalone) LogoutLocal(w http.ResponseWriter, r *http.Request) {
	logger := mw.LogEntryFrom(r)

	sess, _ := s.SessionManager.Get(r)
	if sess != nil {
		logger = logger.WithField("sid", sess.ExternalSessionID())

		err := s.SessionManager.Delete(r.Context(), sess)
		if err != nil && !errors.Is(err, session.ErrNotFound) {
			s.InternalError(w, r, fmt.Errorf("logout/local: destroying session: %w", err))
			return
		}

		logger.Debug("logout/local: session deleted")
	}

	cookie.Clear(w, cookie.Session, s.GetCookieOptions(r))
	logger.Debug("logout/local: successful local logout")
	metrics.ObserveLogout(metrics.LogoutOperationLocal)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Standalone) LogoutCallback(w http.ResponseWriter, r *http.Request) {
	r, span := otel.StartSpanFromRequest(r, "LogoutCallback")
	defer span.End()
	logger := mw.LogEntryFrom(r)
	cookie.Clear(w, cookie.Logout, s.GetCookieOptions(r))

	logoutCookie, err := openid.GetLogoutCookie(r, s.Crypter)
	if err != nil {
		logger.Debugf("logout/callback: getting cookie: %+v; ignoring...", err)
	}

	logoutCallback := s.Client.LogoutCallback(r, logoutCookie, s.Redirect)
	redirect := logoutCallback.PostLogoutRedirectURI()

	cookie.Clear(w, cookie.Retry, s.GetCookieOptions(r))
	logger.Infof("logout/callback: redirecting to %q", redirect)
	span.SetAttributes(attribute.String("logout.redirect_to", redirect))
	// #nosec G710 -- PostLogoutRedirectURI only returns a state-checked and validated redirect, or a configured fallback
	http.Redirect(w, r, redirect, http.StatusFound)
}

func (s *Standalone) LogoutFrontChannel(w http.ResponseWriter, r *http.Request) {
	r, span := otel.StartSpanFromRequest(r, "LogoutFrontChannel")
	defer span.End()
	logger := mw.LogEntryFrom(r)

	// Unconditionally destroy all local references to the session.
	cookie.Clear(w, cookie.Session, s.GetCookieOptions(r))

	// sid is the session identifier that SHOULD be included as a parameter in the front-channel logout request.
	sid := r.URL.Query().Get("sid")
	if sid == "" {
		span.SetAttributes(attribute.Bool("logout.frontchannel.missing_sid_parameter", true))
		logger.Debugf("front-channel logout: sid parameter not found in request; ignoring")
		w.WriteHeader(http.StatusAccepted)
		return
	}

	if err := s.SessionManager.DeleteForExternalID(r.Context(), sid); err != nil {
		if errors.Is(err, session.ErrNotFound) {
			w.WriteHeader(http.StatusOK)
			return
		}

		logger.Infof("front-channel logout: destroying session with id %q: %+v", sid, err)
		s.deleteInBackground(logger, "front-channel logout", sid)
		w.WriteHeader(http.StatusAccepted)
		return
	}

	logger.WithField("sid", sid).Info("front-channel logout: session deleted")
	cookie.Clear(w, cookie.Retry, s.GetCookieOptions(r))
	metrics.ObserveLogout(metrics.LogoutOperationFrontChannel)
	w.WriteHeader(http.StatusOK)
}

// LogoutBackChannel implements the RP side of OpenID Connect Back-Channel Logout 1.0.
func (s *Standalone) LogoutBackChannel(w http.ResponseWriter, r *http.Request) {
	r, span := otel.StartSpanFromRequest(r, "LogoutBackChannel")
	defer span.End()
	logger := mw.LogEntryFrom(r)

	sid, err := s.Client.LogoutBackChannel(w, r)
	if err != nil {
		logger.Infof("back-channel logout: %+v", err)
		switch {
		case errors.Is(err, openidclient.ErrLogoutBackChannelMalformedRequest):
			backChannelLogoutError(w, "malformed request body")
		case errors.Is(err, openidclient.ErrLogoutBackChannelMissingToken):
			backChannelLogoutError(w, "missing logout_token")
		case errors.Is(err, openidclient.ErrLogoutBackChannelInvalidToken):
			span.SetAttributes(attribute.Bool("logout.backchannel.invalid_logout_token", true))
			backChannelLogoutError(w, "invalid logout_token")
		default:
			backChannelLogoutError(w, "logout failed")
		}
		return
	}

	logger = logger.WithField("sid", sid)
	err = s.SessionManager.DeleteForExternalID(r.Context(), sid)
	switch {
	case err == nil:
		logger.Info("back-channel logout: session deleted")
	case errors.Is(err, session.ErrNotFound):
		// The spec considers logout of an already logged-out user a success.
		logger.Debug("back-channel logout: session not found")
	default:
		logger.Warnf("back-channel logout: destroying session: %+v", err)
		// The identity provider may not retry, so we keep trying in the background.
		s.deleteInBackground(logger, "back-channel logout", sid)
		backChannelLogoutError(w, "logout failed")
		return
	}

	metrics.ObserveLogout(metrics.LogoutOperationBackChannel)
	w.WriteHeader(http.StatusOK)
}

// backChannelLogoutError responds as required by OpenID Connect Back-Channel Logout 1.0, section 2.8.
func backChannelLogoutError(w http.ResponseWriter, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(openid.TokenErrorResponse{
		Error:            "invalid_request",
		ErrorDescription: description,
	})
}

// deleteInBackground retries deletion of the session with the given external ID after the request has completed.
func (s *Standalone) deleteInBackground(logger *log.Entry, operation, sid string) {
	// #nosec G118 -- the retries must outlive the request, so the request context cannot be used
	go func() {
		err := retry.Do(context.Background(), func(ctx context.Context) error {
			err := s.SessionManager.DeleteForExternalID(ctx, sid)
			if err == nil || errors.Is(err, session.ErrNotFound) {
				return nil
			}
			return retry.RetryableError(err)
		}, retry.WithMax(10*time.Minute))
		if err != nil {
			logger.Warnf("%s: retries exhausted for deletion of session with id %q: %+v", operation, sid, err)
		} else {
			logger.WithField("sid", sid).Infof("%s: session deleted in background", operation)
		}
	}()
}

func (s *Standalone) Session(w http.ResponseWriter, r *http.Request) {
	logger := mw.LogEntryFrom(r)

	sess, err := s.SessionManager.Get(r)
	if err != nil && !errors.Is(err, session.ErrInactive) {
		handleGetSessionError("session/info", w, r, err)
		return
	}

	err = s.sessionWriteMetadataResponse(w, r, sess)
	if err != nil {
		logger.Warnf("session/info: marshalling metadata: %+v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
}

func (s *Standalone) SessionRefresh(w http.ResponseWriter, r *http.Request) {
	logger := mw.LogEntryFrom(r)

	sess, err := s.SessionManager.Get(r)
	if err != nil {
		handleGetSessionError("session/refresh", w, r, err)
		return
	}

	logger = logger.WithField("sid", sess.ExternalSessionID())

	sess, err = s.SessionManager.Refresh(r, sess)
	if err != nil {
		if errors.Is(err, session.ErrInvalidExternal) || errors.Is(err, session.ErrInvalid) || errors.Is(err, session.ErrNotFound) {
			logger.Infof("session/refresh: refreshing: %+v", err)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		logger.Warnf("session/refresh: refreshing: %+v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	err = s.sessionWriteMetadataResponse(w, r, sess)
	if err != nil {
		logger.Warnf("session/refresh: marshalling metadata: %+v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
}

func (s *Standalone) sessionWriteMetadataResponse(w http.ResponseWriter, r *http.Request, sess *session.Session) error {
	w.Header().Set("Content-Type", "application/json")

	metadata := sess.MetadataVerbose()
	if s.Config.AutoRefreshDisabled() {
		metadata.Tokens.NextAutoRefreshInSeconds = session.SecondsNotApplicable
	}

	return json.NewEncoder(w).Encode(metadata)
}

func (s *Standalone) SessionForwardAuth(w http.ResponseWriter, r *http.Request) {
	if !s.Config.Session.ForwardAuth {
		http.NotFound(w, r)
		return
	}

	sess, err := s.GetSession(r)
	if err != nil {
		logger := mw.LogEntryFrom(r)
		if errors.Is(err, session.ErrInvalidExternal) || errors.Is(err, session.ErrInvalid) {
			logger.Infof("session/forwardauth: %+v", err)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		if errors.Is(err, session.ErrNotFound) {
			logger.Debugf("session/forwardauth: %+v", err)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		logger.Warnf("session/forwardauth: %+v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	if s.Config.Session.ForwardAuthSetHeaders {
		w.Header().Set("X-Wonderwall-Forward-Auth-Token", sess.IDToken())
	}
	w.WriteHeader(http.StatusNoContent)
}

// Wildcard proxies all requests to an upstream server.
func (s *Standalone) Wildcard(w http.ResponseWriter, r *http.Request) {
	s.UpstreamProxy.Handler(s, w, r)
}

func handleGetSessionError(route string, w http.ResponseWriter, r *http.Request, err error) {
	logger := mw.LogEntryFrom(r)
	if errors.Is(err, context.Canceled) {
		logger.Infof("%s: getting session: %+v; responding with HTTP 499...", route, err)
		w.WriteHeader(499)
		return
	}

	if errors.Is(err, session.ErrNotFound) {
		logger.Debugf("%s: getting session: %+v", route, err)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	if errors.Is(err, session.ErrInvalid) {
		logger.Infof("%s: getting session: %+v", route, err)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	logger.Warnf("%s: getting session: %+v", route, err)
	w.WriteHeader(http.StatusInternalServerError)
}
