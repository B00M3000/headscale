package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestPlainHTTPWarning: a warning, and no error, for a server whose Service
// hosts may fail to get certificates.
func TestPlainHTTPWarning(t *testing.T) {
	for _, tt := range []struct {
		url               string
		noServices, noTLS bool
		want              bool
	}{
		{url: "http://headscale.example.com", want: true},
		{url: "http://headscale.example.com:8080", want: true},
		{url: "http://203.0.113.7:8080", want: true},
		{url: "http://[2001:db8::7]:8080", want: true},
		{url: "http://headscale.example.com", noServices: true},
		{url: "http://headscale.example.com", noTLS: true},
		{url: "https://headscale.example.com"},
		{url: "https://headscale.example.com:8443"},
		{url: "http://localhost:8080"},
		{url: "http://127.0.0.1:8080"},
		{url: "http://[::1]:8080"},
		{url: "http://10.1.2.3"},
		{url: "http://192.168.1.2:8080"},
		{url: "http://[fd12::7]:8080"},
	} {
		cfg := Default()
		cfg.ServerURL = tt.url
		cfg.Services.Enabled = !tt.noServices
		cfg.DNSConfig.Certificates.Enabled = !tt.noTLS

		var got bool

		for _, w := range Warnings(&cfg) {
			got = got || assert.ObjectsAreEqual(plainHTTPWarnings(&cfg), []string{w})
		}

		assert.Equal(t, tt.want, got, "%+v", tt)
		assert.Len(t, plainHTTPWarnings(&cfg), map[bool]int{true: 1}[tt.want])
	}
}
