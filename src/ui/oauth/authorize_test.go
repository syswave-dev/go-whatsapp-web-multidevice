package oauth

import (
	"io"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" // S256 of test verifier

func registerTestClient(t *testing.T, app *fiber.App) string {
	t.Helper()
	status, m := postJSON(t, app, "/oauth/register",
		`{"client_name":"T","redirect_uris":["https://cb.example/done"]}`)
	require.Equal(t, fiber.StatusCreated, *status)
	return m["client_id"].(string)
}

func authorizeQuery(clientID string) string {
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", "https://cb.example/done")
	q.Set("state", "xyz123")
	q.Set("code_challenge", testChallenge)
	q.Set("code_challenge_method", "S256")
	return q.Encode()
}

func TestAuthorizeGETRendersForm(t *testing.T) {
	app, _ := newTestApp(t)
	clientID := registerTestClient(t, app)
	resp, err := app.Test(httptest.NewRequest("GET", "/oauth/authorize?"+authorizeQuery(clientID), nil))
	require.NoError(t, err)
	assert.Equal(t, fiber.StatusOK, resp.StatusCode)
	body, _ := io.ReadAll(resp.Body)
	html := string(body)
	assert.Contains(t, html, `name="username"`)
	assert.Contains(t, html, `name="password"`)
	assert.Contains(t, html, "T") // client name shown on consent page
	assert.Contains(t, html, "cb.example", "consent page must show the redirect_uri host so operators can spot phishing clients")
}

func TestAuthorizeGETUnknownClientNoRedirect(t *testing.T) {
	app, _ := newTestApp(t)
	q := strings.Replace(authorizeQuery("unknown"), "client_id=unknown", "client_id=doesnotexist", 1)
	resp, err := app.Test(httptest.NewRequest("GET", "/oauth/authorize?"+q, nil))
	require.NoError(t, err)
	// Unknown client / bad redirect must NEVER redirect (open-redirect guard).
	assert.Equal(t, fiber.StatusBadRequest, resp.StatusCode)
}

func TestAuthorizeGETRejectsPlainPKCE(t *testing.T) {
	app, _ := newTestApp(t)
	clientID := registerTestClient(t, app)
	q := strings.Replace(authorizeQuery(clientID), "code_challenge_method=S256", "code_challenge_method=plain", 1)
	resp, err := app.Test(httptest.NewRequest("GET", "/oauth/authorize?"+q, nil))
	require.NoError(t, err)
	assert.Equal(t, fiber.StatusFound, resp.StatusCode) // redirect_uri is valid → error via redirect
	loc, _ := url.Parse(resp.Header.Get("Location"))
	assert.Equal(t, "invalid_request", loc.Query().Get("error"))
	assert.Equal(t, "xyz123", loc.Query().Get("state"))
}

func TestAuthorizeGETRejectsUnsupportedResponseType(t *testing.T) {
	app, _ := newTestApp(t)
	clientID := registerTestClient(t, app)
	q := strings.Replace(authorizeQuery(clientID), "response_type=code", "response_type=token", 1)
	resp, err := app.Test(httptest.NewRequest("GET", "/oauth/authorize?"+q, nil))
	require.NoError(t, err)
	assert.Equal(t, fiber.StatusFound, resp.StatusCode) // redirect_uri is valid → error via redirect
	loc, _ := url.Parse(resp.Header.Get("Location"))
	assert.Equal(t, "unsupported_response_type", loc.Query().Get("error"))
	assert.Equal(t, "xyz123", loc.Query().Get("state"))
}

func TestAuthorizePOSTIssuesCode(t *testing.T) {
	app, _ := newTestApp(t)
	clientID := registerTestClient(t, app)
	form := url.Values{}
	form.Set("username", "admin")
	form.Set("password", "secret")
	form.Set("response_type", "code")
	form.Set("client_id", clientID)
	form.Set("redirect_uri", "https://cb.example/done")
	form.Set("state", "xyz123")
	form.Set("code_challenge", testChallenge)
	form.Set("code_challenge_method", "S256")
	req := httptest.NewRequest("POST", "/oauth/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := app.Test(req)
	require.NoError(t, err)
	require.Equal(t, fiber.StatusFound, resp.StatusCode)
	loc, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "https", loc.Scheme)
	assert.Equal(t, "cb.example", loc.Host)
	assert.NotEmpty(t, loc.Query().Get("code"))
	assert.Equal(t, "xyz123", loc.Query().Get("state"))
}

func TestAuthorizePOSTWrongPassword(t *testing.T) {
	app, _ := newTestApp(t)
	clientID := registerTestClient(t, app)
	form := url.Values{}
	form.Set("username", "admin")
	form.Set("password", "WRONG")
	form.Set("response_type", "code")
	form.Set("client_id", clientID)
	form.Set("redirect_uri", "https://cb.example/done")
	form.Set("state", "xyz123")
	form.Set("code_challenge", testChallenge)
	form.Set("code_challenge_method", "S256")
	req := httptest.NewRequest("POST", "/oauth/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := app.Test(req)
	require.NoError(t, err)
	assert.Equal(t, fiber.StatusUnauthorized, resp.StatusCode) // re-render form, no redirect, no code
}
