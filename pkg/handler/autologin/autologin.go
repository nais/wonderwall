package autologin

import (
	"net/http"
	"strings"

	"github.com/bmatcuk/doublestar/v4"

	"github.com/nais/wonderwall/pkg/config"
)

var DefaultIgnorePatterns = []string{
	"/favicon.ico",
	"/robots.txt",
}

type AutoLogin struct {
	Enabled        bool
	IgnorePatterns []string
}

func (a *AutoLogin) NeedsLogin(r *http.Request, isAuthenticated bool) bool {
	if isAuthenticated || !a.Enabled {
		return false
	}

	path := r.URL.Path
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	if path != "/" {
		path = strings.TrimSuffix(path, "/")
	}

	// The upstream may resolve these to a path that isn't ignored.
	if hasParentSegment(path) {
		return true
	}

	for _, pattern := range a.IgnorePatterns {
		match, _ := doublestar.Match(pattern, path)
		if match {
			return false
		}
	}

	return true
}

// hasParentSegment reports whether the decoded path has a ".." segment.
// Some servers strip path parameters before resolving segments, so "..;foo" also counts.
func hasParentSegment(path string) bool {
	for segment := range strings.SplitSeq(path, "/") {
		name, _, _ := strings.Cut(segment, ";")
		if name == ".." {
			return true
		}
	}
	return false
}

func New(cfg *config.Config) (*AutoLogin, error) {
	seen := make(map[string]bool)
	patterns := make([]string, 0)

	for _, path := range append(DefaultIgnorePatterns, cfg.AutoLoginIgnorePaths...) {
		if len(path) == 0 {
			continue
		}

		if path != "/" {
			path = strings.TrimSuffix(path, "/")
		}

		if _, found := seen[path]; !found {
			seen[path] = true
			patterns = append(patterns, path)
		}
	}

	return &AutoLogin{
		Enabled:        cfg.AutoLogin,
		IgnorePatterns: patterns,
	}, nil
}
