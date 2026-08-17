package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aldinokemal/go-whatsapp-web-multidevice/config"
	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// buildOAuthTestApp mirrors restServer's registration order for the
// OAuth-relevant parts: oauth routes + guarded /mcp BEFORE the global
// basic-auth middleware, everything else after.
func buildOAuthTestApp(t *testing.T) *fiber.App {
	t.Helper()
	config.McpOAuthEnabled = true
	config.McpOAuthIssuerURL = "https://gowa.example.com"
	config.OAuthDBURI = "file:" + filepath.Join(t.TempDir(), "oauth.db")
	config.AppBasicAuthCredential = []string{"admin:secret"}
	t.Cleanup(func() {
		config.McpOAuthEnabled = false
		config.McpOAuthIssuerURL = ""
		config.OAuthDBURI = "file:storages/oauth.db"
		config.AppBasicAuthCredential = nil
	})

	app := fiber.New()
	accounts := map[string]string{"admin": "secret"}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	store, db, err := setupOAuth(app, accounts, ctx)
	require.NoError(t, err)
	require.NotNil(t, store)
	t.Cleanup(func() { _ = db.Close() })

	// Stand-in for the MCP handler behind the OAuth-mode mount.
	registerOAuthProtectedMCP(app, store, accounts, func(c fiber.Ctx) error {
		return c.SendString("mcp-ok")
	})
	app.Use(newBasicAuthMiddleware(accounts))
	return app
}

func TestFullOAuthFlow(t *testing.T) {
	app := buildOAuthTestApp(t)

	// 1. Unauthenticated /mcp → 401 + discovery header.
	resp, err := app.Test(httptest.NewRequest("POST", "/mcp", nil))
	require.NoError(t, err)
	assert.Equal(t, fiber.StatusUnauthorized, resp.StatusCode)
	assert.Contains(t, resp.Header.Get("WWW-Authenticate"), "resource_metadata")

	// 2. Discovery documents are public.
	resp, err = app.Test(httptest.NewRequest("GET", "/.well-known/oauth-authorization-server", nil))
	require.NoError(t, err)
	assert.Equal(t, fiber.StatusOK, resp.StatusCode)

	// 3. DCR.
	req := httptest.NewRequest("POST", "/oauth/register",
		strings.NewReader(`{"client_name":"IT","redirect_uris":["https://cb.example/done"]}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err = app.Test(req)
	require.NoError(t, err)
	require.Equal(t, fiber.StatusCreated, resp.StatusCode)
	var reg map[string]any
	body, _ := io.ReadAll(resp.Body)
	require.NoError(t, json.Unmarshal(body, &reg))
	clientID := reg["client_id"].(string)

	// 4. Authorize with APP_BASIC_AUTH credentials.
	verifier := "integration-test-verifier-0123456789abcdef0123456789abcdef"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	form := url.Values{}
	form.Set("username", "admin")
	form.Set("password", "secret")
	form.Set("response_type", "code")
	form.Set("client_id", clientID)
	form.Set("redirect_uri", "https://cb.example/done")
	form.Set("state", "st")
	form.Set("code_challenge", challenge)
	form.Set("code_challenge_method", "S256")
	req = httptest.NewRequest("POST", "/oauth/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err = app.Test(req)
	require.NoError(t, err)
	require.Equal(t, fiber.StatusFound, resp.StatusCode)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	code := loc.Query().Get("code")
	require.NotEmpty(t, code)

	// 5. Token exchange.
	form = url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", clientID)
	form.Set("redirect_uri", "https://cb.example/done")
	form.Set("code", code)
	form.Set("code_verifier", verifier)
	req = httptest.NewRequest("POST", "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err = app.Test(req)
	require.NoError(t, err)
	require.Equal(t, fiber.StatusOK, resp.StatusCode)
	var tok map[string]any
	body, _ = io.ReadAll(resp.Body)
	require.NoError(t, json.Unmarshal(body, &tok))
	access := tok["access_token"].(string)
	refresh := tok["refresh_token"].(string)

	// 6. Bearer works on /mcp.
	req = httptest.NewRequest("POST", "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+access)
	resp, err = app.Test(req)
	require.NoError(t, err)
	assert.Equal(t, fiber.StatusOK, resp.StatusCode)

	// 7. Basic auth still works on /mcp.
	req = httptest.NewRequest("POST", "/mcp", nil)
	req.SetBasicAuth("admin", "secret")
	resp, err = app.Test(req)
	require.NoError(t, err)
	assert.Equal(t, fiber.StatusOK, resp.StatusCode)

	// 8. Refresh rotation.
	form = url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refresh)
	req = httptest.NewRequest("POST", "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err = app.Test(req)
	require.NoError(t, err)
	require.Equal(t, fiber.StatusOK, resp.StatusCode)

	// 9. Reusing the rotated refresh token fails (family revocation).
	req = httptest.NewRequest("POST", "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err = app.Test(req)
	require.NoError(t, err)
	assert.Equal(t, fiber.StatusBadRequest, resp.StatusCode)
}

// TestFullOAuthFlowWithBasePath is the AppBasePath analogue of
// TestFullOAuthFlow. It exists because the discovery metadata advertised
// by registerOAuthProtectedMCP uses the "suffix form"
// ({issuer}{basePath}/.well-known/...), which must actually be routable —
// see route.go's Register for the three well-known variants served.
func TestFullOAuthFlowWithBasePath(t *testing.T) {
	oldBasePath := config.AppBasePath
	config.AppBasePath = "/gowa"
	t.Cleanup(func() { config.AppBasePath = oldBasePath })

	app := buildOAuthTestApp(t)

	// (a) The suffix-form metadata URL (the one actually advertised in
	// WWW-Authenticate / resource_metadata) must resolve.
	resp, err := app.Test(httptest.NewRequest("GET", "/gowa/.well-known/oauth-protected-resource", nil))
	require.NoError(t, err)
	assert.Equal(t, fiber.StatusOK, resp.StatusCode)

	// (b) Full flow under the base path: DCR → authorize → token → bearer on /gowa/mcp.
	req := httptest.NewRequest("POST", "/gowa/oauth/register",
		strings.NewReader(`{"client_name":"IT","redirect_uris":["https://cb.example/done"]}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err = app.Test(req)
	require.NoError(t, err)
	require.Equal(t, fiber.StatusCreated, resp.StatusCode)
	var reg map[string]any
	body, _ := io.ReadAll(resp.Body)
	require.NoError(t, json.Unmarshal(body, &reg))
	clientID := reg["client_id"].(string)

	verifier := "integration-test-verifier-basepath-0123456789abcdef0123456789ab"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	form := url.Values{}
	form.Set("username", "admin")
	form.Set("password", "secret")
	form.Set("response_type", "code")
	form.Set("client_id", clientID)
	form.Set("redirect_uri", "https://cb.example/done")
	form.Set("state", "st")
	form.Set("code_challenge", challenge)
	form.Set("code_challenge_method", "S256")
	req = httptest.NewRequest("POST", "/gowa/oauth/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err = app.Test(req)
	require.NoError(t, err)
	require.Equal(t, fiber.StatusFound, resp.StatusCode)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	code := loc.Query().Get("code")
	require.NotEmpty(t, code)

	form = url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", clientID)
	form.Set("redirect_uri", "https://cb.example/done")
	form.Set("code", code)
	form.Set("code_verifier", verifier)
	req = httptest.NewRequest("POST", "/gowa/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err = app.Test(req)
	require.NoError(t, err)
	require.Equal(t, fiber.StatusOK, resp.StatusCode)
	var tok map[string]any
	body, _ = io.ReadAll(resp.Body)
	require.NoError(t, json.Unmarshal(body, &tok))
	access := tok["access_token"].(string)

	req = httptest.NewRequest("POST", "/gowa/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+access)
	resp, err = app.Test(req)
	require.NoError(t, err)
	assert.Equal(t, fiber.StatusOK, resp.StatusCode)
}
