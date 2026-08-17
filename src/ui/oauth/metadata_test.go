package oauth

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http/httptest"
	"path/filepath"
	"testing"

	oauthstore "github.com/aldinokemal/go-whatsapp-web-multidevice/infrastructure/oauth"
	"github.com/aldinokemal/go-whatsapp-web-multidevice/pkg/sqlite"
	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestApp(t *testing.T) (*fiber.App, Deps) {
	t.Helper()
	db, err := sql.Open(sqlite.DriverName, "file:"+filepath.Join(t.TempDir(), "oauth.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	store, err := oauthstore.NewStore(db)
	require.NoError(t, err)

	deps := Deps{
		Store:    store,
		Accounts: map[string]string{"admin": "secret"},
		Issuer:   "https://gowa.example.com",
		BasePath: "",
	}
	app := fiber.New()
	Register(app, deps)
	return app, deps
}

func getJSON(t *testing.T, app *fiber.App, path string) map[string]any {
	t.Helper()
	resp, err := app.Test(httptest.NewRequest("GET", path, nil))
	require.NoError(t, err)
	require.Equal(t, fiber.StatusOK, resp.StatusCode, path)
	body, _ := io.ReadAll(resp.Body)
	var m map[string]any
	require.NoError(t, json.Unmarshal(body, &m))
	return m
}

func TestProtectedResourceMetadata(t *testing.T) {
	app, _ := newTestApp(t)
	m := getJSON(t, app, "/.well-known/oauth-protected-resource")
	assert.Equal(t, "https://gowa.example.com", m["resource"])
	assert.Equal(t, []any{"https://gowa.example.com"}, m["authorization_servers"])
}

func TestAuthorizationServerMetadata(t *testing.T) {
	app, _ := newTestApp(t)
	m := getJSON(t, app, "/.well-known/oauth-authorization-server")
	assert.Equal(t, "https://gowa.example.com", m["issuer"])
	assert.Equal(t, "https://gowa.example.com/oauth/authorize", m["authorization_endpoint"])
	assert.Equal(t, "https://gowa.example.com/oauth/token", m["token_endpoint"])
	assert.Equal(t, "https://gowa.example.com/oauth/register", m["registration_endpoint"])
	assert.Equal(t, []any{"S256"}, m["code_challenge_methods_supported"])
	assert.Equal(t, []any{"authorization_code", "refresh_token"}, m["grant_types_supported"])
	assert.Equal(t, []any{"none"}, m["token_endpoint_auth_methods_supported"])
}
