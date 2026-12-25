package autologin_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nais/wonderwall/pkg/config"
	"github.com/nais/wonderwall/pkg/handler/autologin"
)

func TestAutoLogin_NeedsLogin(t *testing.T) {
	ignorePaths := []string{"/allowed/", "/public/*", "/static/**", "/invalid/["}

	for _, tt := range []struct {
		name          string
		path          string
		disabled      bool
		authenticated bool
		want          bool
	}{
		{name: "unmatched path", path: "/private", want: true},
		{name: "root path", path: "/", want: true},
		{name: "empty path", path: "", want: true},
		{name: "auto-login disabled", path: "/private", disabled: true, want: false},
		{name: "authenticated", path: "/private", authenticated: true, want: false},
		{name: "default ignored path", path: "/favicon.ico", want: false},
		{name: "exact match", path: "/allowed", want: false},
		{name: "exact match with trailing slash", path: "/allowed/", want: false},
		{name: "exact match without leading slash", path: "allowed", want: false},
		{name: "exact pattern does not match subpath", path: "/allowed/nope", want: true},
		{name: "single asterisk matches direct subpath", path: "/public/a", want: false},
		{name: "single asterisk does not match parent", path: "/public", want: true},
		{name: "single asterisk does not match nested path", path: "/public/a/b", want: true},
		{name: "double asterisk matches parent", path: "/static", want: false},
		{name: "double asterisk matches nested path", path: "/static/a/b", want: false},
		{name: "parent segment", path: "/static/../private", want: true},
		{name: "parent segment with path parameter", path: "/static/..;a=b/private", want: true},
		{name: "trailing parent segment", path: "/public/..", want: true},
		{name: "parent segment within ignored path", path: "/static/a/../b", want: true},
		{name: "parent segment when authenticated", path: "/static/../private", authenticated: true, want: false},
		{name: "consecutive dots within segment", path: "/static/v1..v2", want: false},
		{name: "segment starting with consecutive dots", path: "/static/..a", want: false},
		{name: "invalid pattern is ignored", path: "/invalid/[", want: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a, err := autologin.New(&config.Config{
				AutoLogin:            !tt.disabled,
				AutoLoginIgnorePaths: ignorePaths,
			})
			require.NoError(t, err)

			r := &http.Request{URL: &url.URL{Path: tt.path}}
			assert.Equal(t, tt.want, a.NeedsLogin(r, tt.authenticated))
		})
	}
}
