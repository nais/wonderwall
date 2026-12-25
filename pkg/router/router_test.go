package router_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nais/wonderwall/pkg/mock"
)

func TestRequestMetricLabels(t *testing.T) {
	cfg := mock.Config()
	cfg.Ingresses = []string{"http://app.example", "http://app.example/prefix"}
	idp := mock.NewIdentityProvider(cfg)
	defer idp.Close()

	for _, target := range []string{
		"http://app.example/oauth2/session",
		"http://app.example/oauth2/session/refresh",
		"http://app.example/prefix/oauth2/session",
		"http://unknown-1.example/oauth2/session",
		"http://unknown-2.example/oauth2/session",
		// not recorded
		"http://app.example/oauth2/ping",
		"http://app.example/oauth2/unknown/oauth2/session",
		"http://app.example/unknown/oauth2/session",
	} {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		idp.RelyingPartyServer.Config.Handler.ServeHTTP(httptest.NewRecorder(), r)
	}

	type labels struct{ host, path string }
	want := map[labels]uint64{
		{"app.example", "/oauth2/session"}:         1,
		{"app.example", "/oauth2/session/refresh"}: 1,
		{"app.example", "/prefix/oauth2/session"}:  1,
		{"other", "/oauth2/session"}:               2,
	}

	families, err := prometheus.DefaultGatherer.Gather()
	require.NoError(t, err)

	requests := make(map[labels]uint64)
	durations := make(map[labels]uint64)
	for _, family := range families {
		for _, metric := range family.GetMetric() {
			var l labels
			for _, label := range metric.GetLabel() {
				switch label.GetName() {
				case "host":
					l.host = label.GetValue()
				case "path":
					l.path = label.GetValue()
				}
			}
			switch family.GetName() {
			case "requests_total":
				requests[l] += uint64(metric.GetCounter().GetValue())
			case "request_duration_seconds":
				durations[l] += metric.GetHistogram().GetSampleCount()
			}
		}
	}
	assert.Equal(t, want, requests)
	assert.Equal(t, want, durations)
}
