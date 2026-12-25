package provider

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/jwx-go/jwkfetch/v4"
	"github.com/lestrrat-go/httprc/v3"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/nais/wonderwall/internal/o11y/otel"
	"github.com/nais/wonderwall/pkg/config"
	openidconfig "github.com/nais/wonderwall/pkg/openid/config"
	log "github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel/attribute"
)

const (
	JwkMinimumRefreshInterval = 5 * time.Second
)

type JwksProvider struct {
	config    openidconfig.Provider
	jwksCache *jwkfetch.Cache
	jwksLock  *jwksLock

	warnMissingAlg sync.Once
}

type jwksLock struct {
	lastRefresh time.Time
	sync.Mutex
}

func (p *JwksProvider) GetPublicJwkSet(ctx context.Context) (*jwk.Set, error) {
	url := p.config.JwksURI()
	set, err := p.jwksCache.Lookup(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("provider: fetching jwks: %w", err)
	}

	set, err = p.ensureAlg(set)
	if err != nil {
		return nil, fmt.Errorf("provider: mutating jwks: %w", err)
	}

	return &set, nil
}

func (p *JwksProvider) RefreshPublicJwkSet(ctx context.Context) (*jwk.Set, error) {
	ctx, span := otel.StartSpan(ctx, "JwksProvider.RefreshPublicJwkSet")
	defer span.End()
	p.jwksLock.Lock()
	defer p.jwksLock.Unlock()

	// redirect to cache if recently refreshed to avoid overwhelming provider
	diff := time.Since(p.jwksLock.lastRefresh)
	if diff < JwkMinimumRefreshInterval {
		span.SetAttributes(attribute.Bool("jwks.cooldown", true))
		return p.GetPublicJwkSet(ctx)
	}

	p.jwksLock.lastRefresh = time.Now()

	url := p.config.JwksURI()
	set, err := p.jwksCache.Refresh(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("provider: refreshing jwks: %w", err)
	}

	set, err = p.ensureAlg(set)
	if err != nil {
		return nil, fmt.Errorf("provider: mutating jwks: %w", err)
	}

	span.SetAttributes(attribute.Bool("jwks.refreshed", true))
	return &set, nil
}

func NewJwksProvider(ctx context.Context, openidCfg openidconfig.Config) (*JwksProvider, error) {
	providerCfg := openidCfg.Provider()

	uri := providerCfg.JwksURI()
	// Retain the default transport's proxy support and the library's redirect and timeout protections.
	httpClient := jwkfetch.WrapHTTPClientDefaults(&http.Client{})
	cache, err := jwkfetch.NewCache(ctx, httprc.NewClient(),
		jwkfetch.WithHTTPClient(httpClient),
		// Keep rejecting malformed JWKS entries instead of retaining unusable keys.
		jwkfetch.WithParseOptions(jwk.WithStrictKeySetParsing(true)),
	)
	if err != nil {
		return nil, fmt.Errorf("creating jwks cache: %w", err)
	}

	if err := cache.Register(ctx, uri); err != nil {
		return nil, fmt.Errorf("registering jwks provider uri to cache: %w", err)
	}

	return &JwksProvider{
		config:    providerCfg,
		jwksCache: cache,
		jwksLock:  &jwksLock{},
	}, nil
}

func (p *JwksProvider) ensureAlg(set jwk.Set) (jwk.Set, error) {
	fallbackAlg := p.config.JwksFallbackAlg()
	set, err := ensureJwkSetWithAlg(set, fallbackAlg)
	if err != nil || fallbackAlg != nil {
		return set, err
	}

	for i := range set.Len() {
		key, ok := set.Key(i)
		if !ok {
			continue
		}
		if _, ok := key.Algorithm(); ok {
			continue
		}

		// This runs on every lookup, so only warn once.
		p.warnMissingAlg.Do(func() {
			kid, _ := key.KeyID()
			log.WithField("logger", "wonderwall.provider").
				Warnf("provider JWKS key %q has no 'alg' and no fallback could be selected from the provider's metadata; tokens signed with such keys will be rejected. Set %q to the provider's signing algorithm.", kid, config.OpenIDJWKSFallbackAlg)
		})
		break
	}

	return set, nil
}

func ensureJwkSetWithAlg(set jwk.Set, fallbackAlg jwa.KeyAlgorithm) (jwk.Set, error) {
	// Some providers omit "alg" from JWKS keys; this fallback is a compatibility
	// shim, not a security control. Iterate backwards: RemoveKey shifts later keys down.
	for i := set.Len() - 1; i >= 0; i-- {
		key, ok := set.Key(i)
		if !ok {
			continue
		}

		alg, ok := key.Algorithm()
		if ok {
			// drop keys with "alg=none"
			if alg == jwa.NoSignature() {
				if err := set.RemoveKey(key); err != nil {
					return nil, fmt.Errorf("removing key: %w", err)
				}
			}

			// don't mutate keys with a valid algorithm
			continue
		}

		// Without a fallback, the verifier skips keys that don't declare an algorithm.
		if fallbackAlg == nil {
			continue
		}
		if err := key.Set(jwk.AlgorithmKey, fallbackAlg); err != nil {
			return nil, fmt.Errorf("setting key algorithm: %w", err)
		}
	}

	return set, nil
}
