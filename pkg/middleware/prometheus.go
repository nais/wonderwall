// This code was originally written by Rene Zbinden and modified by Vladimir Konovalov.
// Copied from https://github.com/766b/chi-prometheus and further adapted.

package middleware

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	chi_middleware "github.com/go-chi/chi/v5/middleware"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/nais/wonderwall/pkg/metrics"
	"github.com/nais/wonderwall/pkg/router/paths"
)

var defaultBuckets = []float64{.001, .01, .05, .1, .5, 1, 1.5, 2, 2.5, 3, 3.5, 4, 4.5, 5}

const (
	serviceName = "wonderwall"
	reqsName    = "requests_total"
	latencyName = "request_duration_seconds"
	unknownHost = "other"
)

// PrometheusMiddleware is a handler that exposes prometheus metrics for the number of requests,
// the latency and the response size, partitioned by status code, method and HTTP path.
type PrometheusMiddleware struct {
	reqs    *prometheus.CounterVec
	latency *prometheus.HistogramVec
}

// Prometheus returns a new PrometheusMiddleware handler.
func Prometheus(provider string, buckets ...float64) *PrometheusMiddleware {
	var m PrometheusMiddleware
	m.reqs = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name:        reqsName,
			Help:        "How many HTTP requests processed, partitioned by status code, method and HTTP path.",
			ConstLabels: prometheus.Labels{"service": serviceName, metrics.LabelProvider: provider},
		},
		[]string{"code", "method", "path", "host"},
	)

	if len(buckets) == 0 {
		buckets = defaultBuckets
	}
	m.latency = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:        latencyName,
			Help:        "How long it took to process the request, partitioned by status code, method and HTTP path.",
			ConstLabels: prometheus.Labels{"service": serviceName, metrics.LabelProvider: provider},
			Buckets:     buckets,
		},
		[]string{"code", "method", "path", "host"},
	)

	m.reqs = metrics.RegisterCollector(m.reqs)
	m.latency = metrics.RegisterCollector(m.latency)

	return &m
}

func (m *PrometheusMiddleware) Handler(next http.Handler) http.Handler {
	relevantPaths := []string{
		paths.OAuth2 + paths.Login,
		paths.OAuth2 + paths.LoginCallback,
		paths.OAuth2 + paths.Logout,
		paths.OAuth2 + paths.LogoutCallback,
		paths.OAuth2 + paths.LogoutFrontChannel,
		paths.OAuth2 + paths.LogoutBackChannel,
		paths.OAuth2 + paths.LogoutLocal,
		paths.OAuth2 + paths.Session,
		paths.OAuth2 + paths.Session + paths.Refresh,
		paths.OAuth2 + paths.Session + paths.ForwardAuth,
	}

	fn := func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ww := chi_middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)
		duration := time.Since(start)

		// The full route pattern is only known after routing. It includes the ingress path prefix, if any.
		path := chi.RouteContext(r.Context()).RoutePattern()
		if !slices.ContainsFunc(relevantPaths, func(suffix string) bool { return strings.HasSuffix(path, suffix) }) {
			return
		}

		host := unknownHost
		if ingress, ok := IngressFrom(r.Context()); ok {
			host = ingress.Host()
		}

		statusCode := strconv.Itoa(ww.Status())
		m.reqs.WithLabelValues(statusCode, r.Method, path, host).Inc()
		m.latency.WithLabelValues(statusCode, r.Method, path, host).Observe(duration.Seconds())
	}
	return http.HandlerFunc(fn)
}
