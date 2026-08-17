package cmd

import (
	"errors"
	"fmt"
	"net/url"

	"github.com/aldinokemal/go-whatsapp-web-multidevice/config"
)

// validateOAuthConfig fails fast on startup misconfiguration so operators
// get an actionable error instead of a half-working OAuth flow.
func validateOAuthConfig() error {
	if !config.McpOAuthEnabled {
		return nil
	}
	if config.McpOAuthIssuerURL == "" {
		return errors.New("MCP_OAUTH_ISSUER_URL is required when MCP_OAUTH_ENABLED=true")
	}
	u, err := url.Parse(config.McpOAuthIssuerURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("MCP_OAUTH_ISSUER_URL is not a valid URL: %q", config.McpOAuthIssuerURL)
	}
	isLocal := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"
	if u.Scheme != "https" && !isLocal {
		return errors.New("MCP_OAUTH_ISSUER_URL must use https (OAuth redirects and tokens travel over it)")
	}
	if len(config.AppBasicAuthCredential) == 0 {
		return errors.New("APP_BASIC_AUTH must be set when MCP_OAUTH_ENABLED=true (the OAuth login page checks against it)")
	}
	return nil
}
