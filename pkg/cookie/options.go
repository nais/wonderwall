package cookie

import (
	"net/http"
	"time"
)

type Options struct {
	Domain   string
	MaxAge   int // Same semantics as http.Cookie.MaxAge.
	Path     string
	SameSite http.SameSite
	Secure   bool
}

func DefaultOptions() Options {
	return Options{
		SameSite: http.SameSiteLaxMode,
		Secure:   true,
	}
}

func (o Options) WithDomain(domain string) Options {
	o.Domain = domain
	return o
}

// WithMaxAge sets a relative lifetime, independent of the browser's clock.
// It truncates d to whole seconds and uses http.Cookie.MaxAge semantics.
func (o Options) WithMaxAge(d time.Duration) Options {
	o.MaxAge = int(d / time.Second)
	return o
}

func (o Options) WithPath(path string) Options {
	o.Path = path
	return o
}

func (o Options) WithSameSite(sameSite http.SameSite) Options {
	o.SameSite = sameSite
	return o
}

func (o Options) WithSecure(secure bool) Options {
	o.Secure = secure
	return o
}
