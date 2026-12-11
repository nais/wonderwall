package openid

import (
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseCallbackState(t *testing.T) {
	valid := base64.RawURLEncoding.EncodeToString(make([]byte, StateBytes))
	short := base64.RawURLEncoding.EncodeToString(make([]byte, StateBytes-1))
	for _, tt := range []struct {
		name      string
		query     url.Values
		wantError string
	}{
		{"valid", url.Values{"state": {valid}}, ""},
		{"missing", nil, "missing or repeated callback state"},
		{"repeated", url.Values{"state": {valid, valid}}, "missing or repeated callback state"},
		{"empty", url.Values{"state": {""}}, "invalid callback state"},
		{"malformed", url.Values{"state": {valid[:len(valid)-1] + "!"}}, "invalid callback state"},
		{"wrong decoded length", url.Values{"state": {short}}, "invalid callback state"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			state, err := ParseCallbackState(tt.query)
			if tt.wantError == "" {
				require.NoError(t, err)
				assert.Equal(t, valid, state)
			} else {
				assert.EqualError(t, err, tt.wantError)
				assert.Empty(t, state)
			}
		})
	}
}
