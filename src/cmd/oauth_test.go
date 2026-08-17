package cmd

import (
	"testing"

	"github.com/aldinokemal/go-whatsapp-web-multidevice/config"
	"github.com/stretchr/testify/assert"
)

func TestValidateOAuthConfig(t *testing.T) {
	restore := func() {
		config.McpOAuthEnabled = false
		config.McpOAuthIssuerURL = ""
		config.AppBasicAuthCredential = nil
	}
	defer restore()

	tests := []struct {
		name      string
		enabled   bool
		issuer    string
		basicAuth []string
		wantErr   string
	}{
		{"disabled needs nothing", false, "", nil, ""},
		{"enabled requires issuer", true, "", []string{"a:b"}, "MCP_OAUTH_ISSUER_URL"},
		{"enabled requires basic auth", true, "https://gowa.example.com", nil, "APP_BASIC_AUTH"},
		{"http issuer rejected", true, "http://gowa.example.com", []string{"a:b"}, "https"},
		{"http localhost allowed", true, "http://localhost:3000", []string{"a:b"}, ""},
		{"valid https config", true, "https://gowa.example.com", []string{"a:b"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			restore()
			config.McpOAuthEnabled = tt.enabled
			config.McpOAuthIssuerURL = tt.issuer
			config.AppBasicAuthCredential = tt.basicAuth
			err := validateOAuthConfig()
			if tt.wantErr == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tt.wantErr)
			}
		})
	}
}
