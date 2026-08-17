package middleware

import (
	"crypto/subtle"
	"encoding/base64"
	"strings"

	"github.com/gofiber/fiber/v3"
)

type BearerOrBasicConfig struct {
	// ValidateBearer reports whether an opaque OAuth access token is valid.
	ValidateBearer func(token string) bool
	// Accounts are the APP_BASIC_AUTH user->password pairs; basic auth
	// keeps working for MCP clients that send headers (Claude Code, n8n).
	Accounts map[string]string
	// ResourceMetadataURL is advertised in WWW-Authenticate on 401 so MCP
	// clients can discover the OAuth flow (RFC 9728 §5.1).
	ResourceMetadataURL string
}

// BearerOrBasicAuth guards the MCP endpoint when MCP OAuth is enabled:
// Bearer tokens (OAuth) and basic auth are both accepted.
func BearerOrBasicAuth(cfg BearerOrBasicConfig) fiber.Handler {
	return func(c fiber.Ctx) error {
		auth := c.Get(fiber.HeaderAuthorization)
		if token, ok := strings.CutPrefix(auth, "Bearer "); ok && cfg.ValidateBearer(token) {
			return c.Next()
		}
		if b64, ok := strings.CutPrefix(auth, "Basic "); ok {
			if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
				if user, pass, found := strings.Cut(string(raw), ":"); found {
					if expected, exists := cfg.Accounts[user]; exists &&
						subtle.ConstantTimeCompare([]byte(pass), []byte(expected)) == 1 {
						return c.Next()
					}
				}
			}
		}
		c.Set(fiber.HeaderWWWAuthenticate, `Bearer resource_metadata="`+cfg.ResourceMetadataURL+`"`)
		return c.SendStatus(fiber.StatusUnauthorized)
	}
}
