package config_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/nais/wonderwall/internal/crypto"
	"github.com/nais/wonderwall/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nais/wonderwall/pkg/mock"
	openidconfig "github.com/nais/wonderwall/pkg/openid/config"
)

func TestProviderMetadata_Validate(t *testing.T) {
	metadata := &openidconfig.ProviderMetadata{
		ACRValuesSupported: openidconfig.Supported{"idporten-loa-substantial", "idporten-loa-high"},
		UILocalesSupported: openidconfig.Supported{"nb", "nb", "en", "se"},
	}

	for _, tt := range []struct {
		name      string
		config    config.OpenID
		assertion assert.ErrorAssertionFunc
	}{
		{
			name:      "happy path",
			config:    config.OpenID{ACRValues: "idporten-loa-high", UILocales: "nb"},
			assertion: assert.NoError,
		},
		{
			name:      "invalid acr",
			config:    config.OpenID{ACRValues: "Level5"},
			assertion: assert.Error,
		},
		{
			name:      "invalid locale",
			config:    config.OpenID{UILocales: "de"},
			assertion: assert.Error,
		},
		{
			name:      "has acr translation for Level4",
			config:    config.OpenID{ACRValues: "Level4"},
			assertion: assert.NoError,
		},
		{
			name:      "has acr translation for Level3",
			config:    config.OpenID{ACRValues: "Level3"},
			assertion: assert.NoError,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := mock.Config()
			if tt.config.ACRValues != "" {
				cfg.OpenID.ACRValues = tt.config.ACRValues
			}
			if tt.config.UILocales != "" {
				cfg.OpenID.UILocales = tt.config.UILocales
			}

			err := metadata.Validate(cfg.OpenID, nil)
			tt.assertion(t, err)
		})
	}
}

func TestProviderMetadata_ValidateClientAssertionSigningAlg(t *testing.T) {
	key, err := crypto.NewJwk()
	require.NoError(t, err)
	algorithm, ok := key.Algorithm()
	require.True(t, ok)

	for _, tt := range []struct {
		name      string
		supported []string
		clientAlg jwa.KeyAlgorithm
		assertion assert.ErrorAssertionFunc
	}{
		{name: "supported", supported: []string{"RS256"}, clientAlg: algorithm, assertion: assert.NoError},
		{name: "unsupported", supported: []string{"PS256"}, clientAlg: algorithm, assertion: func(t assert.TestingT, err error, msgAndArgs ...any) bool {
			return assert.ErrorContains(t, err, "does not support client assertion signing algorithm", msgAndArgs...)
		}},
		{name: "metadata field absent", clientAlg: algorithm, assertion: assert.NoError},
		// client_secret has no assertion alg; PS256 proves the check is skipped, not passed.
		{name: "no client assertion algorithm", supported: []string{"PS256"}, assertion: assert.NoError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// acr and locale pass on empty input, so zeroing them isolates this test.
			cfg := mock.Config()
			cfg.OpenID.ACRValues = ""
			cfg.OpenID.UILocales = ""

			metadata := &openidconfig.ProviderMetadata{TokenEndpointAuthSigningAlgValuesSupported: tt.supported}
			tt.assertion(t, metadata.Validate(cfg.OpenID, tt.clientAlg))
		})
	}
}

func TestNewProviderConfig_NonOK(t *testing.T) {
	for _, statusCode := range []int{http.StatusNotFound, http.StatusInternalServerError} {
		t.Run(http.StatusText(statusCode), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(statusCode)
				_, _ = w.Write([]byte("<html>not a metadata document</html>"))
			}))
			defer server.Close()

			cfg := mock.Config()
			cfg.OpenID.WellKnownURL = server.URL

			_, err := openidconfig.NewProviderConfig(t.Context(), cfg, nil)
			require.Error(t, err)
			assert.ErrorContains(t, err, "responded with HTTP")
		})
	}
}

func TestNewProviderConfig_CancelledContext(t *testing.T) {
	cfg := mock.Config()
	cfg.OpenID.WellKnownURL = "http://localhost:0/.well-known/openid-configuration"

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := openidconfig.NewProviderConfig(ctx, cfg, nil)
	assert.Error(t, err)
}

func TestNewProviderConfig_JWKSFallbackAlg(t *testing.T) {
	for _, tt := range []struct {
		name       string
		override   string
		advertised []string
		// want is the expected fallback algorithm; empty means no fallback.
		want    string
		wantErr string
	}{
		{name: "unset selects sole asymmetric algorithm", advertised: []string{"PS256"}, want: "PS256"},
		{name: "unset prefers RS256 when advertised", advertised: []string{"PS256", "RS256"}, want: "RS256"},
		{name: "unset with multiple non-RS256 algorithms selects nothing", advertised: []string{"PS256", "ES256"}},
		{name: "unset with no advertised algorithms selects nothing"},
		{name: "unset with only none selects nothing", advertised: []string{"none"}},
		{name: "unset with only symmetric selects nothing", advertised: []string{"HS256"}},
		{name: "unset with unknown algorithm selects nothing", advertised: []string{"FOO256"}},
		{name: "explicit override wins over RS256", override: "PS256", advertised: []string{"RS256", "PS256"}, want: "PS256"},
		{
			name:       "explicit override must be advertised",
			override:   "PS256",
			advertised: []string{"RS256"},
			wantErr:    `openid.jwks-fallback-alg=PS256 for ID token signing (advertised: ["RS256"])`,
		},
		{
			name:     "explicit override with no advertised algorithms fails",
			override: "RS256",
			wantErr:  "openid.jwks-fallback-alg=RS256",
		},
		{
			name:       "explicit override must be recognized",
			override:   "bogus",
			advertised: []string{"RS256"},
			wantErr:    `invalid JWKS fallback algorithm: "bogus"`,
		},
		{
			name:       "explicit override must not be none",
			override:   "none",
			advertised: []string{"none"},
			wantErr:    `invalid JWKS fallback algorithm: "none"`,
		},
		{
			name:       "explicit override must not be symmetric",
			override:   "HS256",
			advertised: []string{"HS256"},
			wantErr:    `invalid JWKS fallback algorithm: "HS256"`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				assert.NoError(t, json.NewEncoder(w).Encode(openidconfig.ProviderMetadata{
					IDTokenSigningAlgValuesSupported: tt.advertised,
				}))
			}))
			t.Cleanup(server.Close)
			cfg := &config.Config{OpenID: config.OpenID{WellKnownURL: server.URL, JWKSFallbackAlg: tt.override}}

			provider, err := openidconfig.NewProviderConfig(t.Context(), cfg, nil)
			if tt.wantErr != "" {
				assert.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)

			alg := provider.JwksFallbackAlg()
			if tt.want == "" {
				assert.Nil(t, alg)
				return
			}
			require.NotNil(t, alg)
			assert.Equal(t, tt.want, alg.String())
		})
	}
}

func TestNewConfig_DPoPRequiresProviderSupport(t *testing.T) {
	key, err := crypto.NewJwk()
	require.NoError(t, err)

	keyJSON, err := json.Marshal(key)
	require.NoError(t, err)

	algorithm, ok := key.Algorithm()
	require.True(t, ok)

	for _, tt := range []struct {
		name                string
		supportedAlgorithms openidconfig.Supported
		wantError           string
	}{
		{
			name:                "provider supports client signing algorithm",
			supportedAlgorithms: openidconfig.Supported{algorithm.String()},
		},
		{
			name:      "provider does not advertise DPoP algorithms",
			wantError: `"openid.dpop" requires provider DPoP support for algorithm "RS256"`,
		},
		{
			name:                "provider advertises a different signing algorithm",
			supportedAlgorithms: openidconfig.Supported{"PS256"},
			wantError:           `"openid.dpop" requires provider DPoP support for algorithm "RS256"`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			metadata := openidconfig.ProviderMetadata{
				ACRValuesSupported:               openidconfig.Supported{"idporten-loa-high"},
				DPoPSigningAlgValuesSupported:    tt.supportedAlgorithms,
				IDTokenSigningAlgValuesSupported: openidconfig.Supported{"RS256"},
				Issuer:                           "https://provider.example",
				TokenEndpoint:                    "https://provider.example/token",
				UILocalesSupported:               openidconfig.Supported{"nb"},
			}

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.NoError(t, json.NewEncoder(w).Encode(metadata))
			}))
			defer server.Close()

			cfg := mock.Config()
			cfg.OpenID.ClientJWK = string(keyJSON)
			cfg.OpenID.WellKnownURL = server.URL
			cfg.OpenID.DPoP = true

			_, err := openidconfig.NewConfig(t.Context(), cfg)

			if tt.wantError != "" {
				assert.EqualError(t, err, tt.wantError)
				return
			}
			assert.NoError(t, err)
		})
	}
}
