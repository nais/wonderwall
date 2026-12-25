package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/nais/wonderwall/internal/crypto"
	"github.com/nais/wonderwall/pkg/config"
	"github.com/nais/wonderwall/pkg/mock"
	openidconfig "github.com/nais/wonderwall/pkg/openid/config"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestJwksProviderRefreshAfterKeyRotation(t *testing.T) {
	initial, err := crypto.NewJwkSet()
	require.NoError(t, err)
	rotated, err := crypto.NewJwkSet()
	require.NoError(t, err)
	rotatedKey, ok := rotated.Public.Key(0)
	require.True(t, ok)
	rotatedID, ok := rotatedKey.KeyID()
	require.True(t, ok)
	require.NoError(t, rotatedKey.Remove(jwk.AlgorithmKey))

	initialBody, err := json.Marshal(initial.Public)
	require.NoError(t, err)
	rotatedBody, err := json.Marshal(rotated.Public)
	require.NoError(t, err)
	var keyRotated atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if keyRotated.Load() {
			_, _ = w.Write(rotatedBody)
			return
		}
		_, _ = w.Write(initialBody)
	}))
	t.Cleanup(server.Close)

	cfg := mock.NewTestConfiguration(mock.Config())
	cfg.TestProvider.SetJwksURI(server.URL)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	provider, err := NewJwksProvider(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		assert.NoError(t, provider.jwksCache.Shutdown(ctx))
	})

	keyRotated.Store(true)
	cached, err := provider.GetPublicJwkSet(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, (*cached).Len())
	_, ok = (*cached).LookupKeyID(rotatedID)
	require.False(t, ok)

	refreshed, err := provider.RefreshPublicJwkSet(ctx)
	require.NoError(t, err)
	key, ok := (*refreshed).LookupKeyID(rotatedID)
	require.True(t, ok)
	alg, ok := key.Algorithm()
	require.True(t, ok)
	assert.Equal(t, jwa.RS256(), alg)
}

func TestEnsureJwkSetWithAlg(t *testing.T) {
	missingAlg, err := crypto.NewJwk()
	require.NoError(t, err)
	require.NoError(t, missingAlg.Remove(jwk.AlgorithmKey))

	validAlg, err := crypto.NewJwkWithAlg(jwa.PS256())
	require.NoError(t, err)

	noneAlg, err := crypto.NewJwk()
	require.NoError(t, err)
	require.NoError(t, noneAlg.Set(jwk.AlgorithmKey, jwa.NoSignature()))

	secondNoneAlg, err := crypto.NewJwk()
	require.NoError(t, err)
	require.NoError(t, secondNoneAlg.Set(jwk.AlgorithmKey, jwa.NoSignature()))

	set := jwk.NewSet()
	for _, key := range []jwk.Key{missingAlg, validAlg, noneAlg, secondNoneAlg} {
		require.NoError(t, set.AddKey(key))
	}

	set, err = ensureJwkSetWithAlg(set, jwa.RS256())
	require.NoError(t, err)
	require.Equal(t, 2, set.Len())

	assert.NotEqual(t, -1, set.Index(missingAlg))
	assert.NotEqual(t, -1, set.Index(validAlg))
	assert.Equal(t, -1, set.Index(noneAlg))
	assert.Equal(t, -1, set.Index(secondNoneAlg))

	key, ok := set.Key(set.Index(missingAlg))
	require.True(t, ok)
	alg, ok := key.Algorithm()
	require.True(t, ok)
	assert.Equal(t, jwa.RS256(), alg)

	key, ok = set.Key(set.Index(validAlg))
	require.True(t, ok)
	alg, ok = key.Algorithm()
	require.True(t, ok)
	assert.Equal(t, jwa.PS256(), alg)
}

func TestEnsureJwkSetWithAlg_NilFallbackLeavesAlgLessKeys(t *testing.T) {
	missingAlg, err := crypto.NewJwk()
	require.NoError(t, err)
	require.NoError(t, missingAlg.Remove(jwk.AlgorithmKey))

	validAlg, err := crypto.NewJwkWithAlg(jwa.PS256())
	require.NoError(t, err)

	noneAlg, err := crypto.NewJwk()
	require.NoError(t, err)
	require.NoError(t, noneAlg.Set(jwk.AlgorithmKey, jwa.NoSignature()))

	set := jwk.NewSet()
	for _, key := range []jwk.Key{missingAlg, validAlg, noneAlg} {
		require.NoError(t, set.AddKey(key))
	}

	set, err = ensureJwkSetWithAlg(set, nil)
	require.NoError(t, err)
	require.Equal(t, 2, set.Len())

	_, ok := missingAlg.Algorithm()
	assert.False(t, ok, "alg-less key must not be tagged without a fallback")
	assert.NotEqual(t, -1, set.Index(missingAlg))
	assert.NotEqual(t, -1, set.Index(validAlg))
	assert.Equal(t, -1, set.Index(noneAlg))
}

func TestJwksProviderAlgLessKey(t *testing.T) {
	for _, tt := range []struct {
		name       string
		advertised []string
		verifies   bool
	}{
		{name: "verifies with sole advertised algorithm", advertised: []string{"PS256"}, verifies: true},
		{name: "rejects and warns once without a fallback", advertised: []string{"PS256", "ES256"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logs := logtest.NewGlobal()
			t.Cleanup(func() { logrus.StandardLogger().ReplaceHooks(make(logrus.LevelHooks)) })

			privateKey, err := crypto.NewJwkWithAlg(jwa.PS256())
			require.NoError(t, err)
			publicKey, err := privateKey.PublicKey()
			require.NoError(t, err)
			require.NoError(t, publicKey.Remove(jwk.AlgorithmKey))
			publicSet := jwk.NewSet()
			require.NoError(t, publicSet.AddKey(publicKey))

			mux := http.NewServeMux()
			mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				assert.NoError(t, json.NewEncoder(w).Encode(openidconfig.ProviderMetadata{
					IDTokenSigningAlgValuesSupported: tt.advertised,
					JwksURI:                          "http://" + r.Host + "/jwks",
				}))
			})
			mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				assert.NoError(t, json.NewEncoder(w).Encode(publicSet))
			})
			server := httptest.NewServer(mux)
			t.Cleanup(server.Close)
			cfg := &config.Config{OpenID: config.OpenID{
				Provider:     config.ProviderOpenID,
				ClientID:     "test-client",
				ClientSecret: "test-secret",
				WellKnownURL: server.URL + "/.well-known/openid-configuration",
			}}

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()

			oidc, err := openidconfig.NewConfig(ctx, cfg)
			require.NoError(t, err)

			provider, err := NewJwksProvider(ctx, oidc)
			require.NoError(t, err)
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				assert.NoError(t, provider.jwksCache.Shutdown(ctx))
			})

			// Look up twice to verify that the warning is not repeated.
			_, err = provider.GetPublicJwkSet(ctx)
			require.NoError(t, err)
			set, err := provider.GetPublicJwkSet(ctx)
			require.NoError(t, err)
			payload := []byte("test payload")
			signed, err := jws.Sign(payload, jws.WithKey(jwa.PS256(), privateKey))
			require.NoError(t, err)
			verified, err := jws.Verify(signed, jws.WithKeySet(*set))

			var warnings []string
			for _, entry := range logs.AllEntries() {
				if entry.Level == logrus.WarnLevel {
					warnings = append(warnings, entry.Message)
				}
			}
			if !tt.verifies {
				require.ErrorIs(t, err, jws.VerifyError())
				require.Len(t, warnings, 1)
				assert.Contains(t, warnings[0], config.OpenIDJWKSFallbackAlg)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, payload, verified)
			assert.Empty(t, warnings)
		})
	}
}
