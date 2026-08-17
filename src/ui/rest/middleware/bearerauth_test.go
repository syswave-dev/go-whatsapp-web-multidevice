package middleware

import (
	"encoding/base64"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newBearerTestApp() *fiber.App {
	app := fiber.New()
	app.Use(BearerOrBasicAuth(BearerOrBasicConfig{
		ValidateBearer:      func(tok string) bool { return tok == "good-token" },
		Accounts:            map[string]string{"admin": "secret"},
		ResourceMetadataURL: "https://gowa.example.com/.well-known/oauth-protected-resource",
	}))
	app.Post("/mcp", func(c fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })
	return app
}

func TestBearerOrBasic(t *testing.T) {
	tests := []struct {
		name       string
		authHeader string
		wantStatus int
	}{
		{"valid bearer", "Bearer good-token", fiber.StatusOK},
		{"invalid bearer", "Bearer bad-token", fiber.StatusUnauthorized},
		{"valid basic", "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:secret")), fiber.StatusOK},
		{"invalid basic", "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:wrong")), fiber.StatusUnauthorized},
		{"malformed basic", "Basic %%%", fiber.StatusUnauthorized},
		{"no header", "", fiber.StatusUnauthorized},
		{"unknown scheme", "Digest abc", fiber.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app := newBearerTestApp()
			req := httptest.NewRequest("POST", "/mcp", nil)
			if tt.authHeader != "" {
				req.Header.Set("Authorization", tt.authHeader)
			}
			resp, err := app.Test(req)
			require.NoError(t, err)
			assert.Equal(t, tt.wantStatus, resp.StatusCode)
			if tt.wantStatus == fiber.StatusUnauthorized {
				assert.Equal(t,
					`Bearer resource_metadata="https://gowa.example.com/.well-known/oauth-protected-resource"`,
					resp.Header.Get("WWW-Authenticate"))
			}
		})
	}
}
