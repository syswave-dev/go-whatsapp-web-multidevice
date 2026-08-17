package oauth

import (
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func postJSON(t *testing.T, app *fiber.App, path, body string) (*int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req)
	require.NoError(t, err)
	raw, _ := io.ReadAll(resp.Body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return &resp.StatusCode, m
}

func TestDynamicClientRegistration(t *testing.T) {
	app, deps := newTestApp(t)
	status, m := postJSON(t, app, "/oauth/register",
		`{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}`)
	assert.Equal(t, fiber.StatusCreated, *status)
	assert.NotEmpty(t, m["client_id"])
	assert.Equal(t, "Claude", m["client_name"])
	assert.Equal(t, "none", m["token_endpoint_auth_method"])

	stored, err := deps.Store.GetClient(m["client_id"].(string))
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.Equal(t, []string{"https://claude.ai/api/mcp/auth_callback"}, stored.RedirectURIs)
}

func TestRegistrationRejectsBadRedirects(t *testing.T) {
	app, _ := newTestApp(t)
	for name, body := range map[string]string{
		"no uris":      `{"client_name":"X","redirect_uris":[]}`,
		"missing uris": `{"client_name":"X"}`,
		"relative uri": `{"client_name":"X","redirect_uris":["/cb"]}`,
		"plain http":   `{"client_name":"X","redirect_uris":["http://evil.example/cb"]}`,
		"invalid json": `{`,
	} {
		t.Run(name, func(t *testing.T) {
			status, m := postJSON(t, app, "/oauth/register", body)
			assert.Equal(t, fiber.StatusBadRequest, *status)
			assert.NotEmpty(t, m["error"])
		})
	}
}

func TestRegistrationAllowsLocalhostHTTP(t *testing.T) {
	app, _ := newTestApp(t)
	status, _ := postJSON(t, app, "/oauth/register",
		`{"client_name":"Dev","redirect_uris":["http://localhost:8976/cb"]}`)
	assert.Equal(t, fiber.StatusCreated, *status)
}

func TestRegistrationRejectsOversizedMetadata(t *testing.T) {
	tooManyURIs := `["`
	for i := 0; i < 11; i++ {
		if i > 0 {
			tooManyURIs += `","`
		}
		tooManyURIs += "https://cb.example/" + string(rune('a'+i))
	}
	tooManyURIs += `"]`

	longURI := "https://cb.example/" + strings.Repeat("a", 513)
	longName := strings.Repeat("n", 129)

	for name, body := range map[string]string{
		"too many redirect_uris": `{"client_name":"X","redirect_uris":` + tooManyURIs + `}`,
		"oversized redirect_uri": `{"client_name":"X","redirect_uris":["` + longURI + `"]}`,
		"oversized client_name":  `{"client_name":"` + longName + `","redirect_uris":["https://cb.example/done"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			app, _ := newTestApp(t)
			status, m := postJSON(t, app, "/oauth/register", body)
			assert.Equal(t, fiber.StatusBadRequest, *status)
			assert.Equal(t, "invalid_client_metadata", m["error"])
		})
	}
}

func TestRegistrationRateLimited(t *testing.T) {
	app, _ := newTestApp(t)
	for i := 0; i < 10; i++ {
		status, _ := postJSON(t, app, "/oauth/register",
			`{"client_name":"X","redirect_uris":["https://cb.example/done"]}`)
		require.Equal(t, fiber.StatusCreated, *status)
	}
	// 11th registration from the same IP within the window is rejected.
	status, m := postJSON(t, app, "/oauth/register",
		`{"client_name":"X","redirect_uris":["https://cb.example/done"]}`)
	assert.Equal(t, fiber.StatusTooManyRequests, *status)
	assert.NotEmpty(t, m["error"])
}
