package oauth

import (
	"encoding/json"
	"io"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

// testChallenge in authorize_test.go is the S256 of testVerifier.

func obtainCode(t *testing.T, app *fiber.App, clientID string) string {
	t.Helper()
	form := url.Values{}
	form.Set("username", "admin")
	form.Set("password", "secret")
	form.Set("response_type", "code")
	form.Set("client_id", clientID)
	form.Set("redirect_uri", "https://cb.example/done")
	form.Set("state", "s")
	form.Set("code_challenge", testChallenge)
	form.Set("code_challenge_method", "S256")
	req := httptest.NewRequest("POST", "/oauth/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := app.Test(req)
	require.NoError(t, err)
	require.Equal(t, fiber.StatusFound, resp.StatusCode)
	loc, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	return loc.Query().Get("code")
}

func postToken(t *testing.T, app *fiber.App, form url.Values) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := app.Test(req)
	require.NoError(t, err)
	raw, _ := io.ReadAll(resp.Body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return resp.StatusCode, m
}

func exchangeForm(clientID, code, verifier string) url.Values {
	f := url.Values{}
	f.Set("grant_type", "authorization_code")
	f.Set("client_id", clientID)
	f.Set("redirect_uri", "https://cb.example/done")
	f.Set("code", code)
	f.Set("code_verifier", verifier)
	return f
}

func TestTokenExchange(t *testing.T) {
	app, deps := newTestApp(t)
	clientID := registerTestClient(t, app)
	code := obtainCode(t, app, clientID)

	status, m := postToken(t, app, exchangeForm(clientID, code, testVerifier))
	require.Equal(t, fiber.StatusOK, status)
	assert.Equal(t, "Bearer", m["token_type"])
	assert.EqualValues(t, 3600, m["expires_in"])
	assert.True(t, deps.Store.ValidateAccess(m["access_token"].(string)))
	assert.NotEmpty(t, m["refresh_token"])
}

func TestTokenExchangeWrongVerifier(t *testing.T) {
	app, deps := newTestApp(t)
	clientID := registerTestClient(t, app)
	code := obtainCode(t, app, clientID)

	status, m := postToken(t, app, exchangeForm(clientID, code, "wrong-verifier-wrong-verifier-wrong-verifier"))
	assert.Equal(t, fiber.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", m["error"])
	_ = deps

	// The code is burned even on a failed exchange (single-use).
	status, m = postToken(t, app, exchangeForm(clientID, code, testVerifier))
	assert.Equal(t, fiber.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", m["error"])
}

func TestTokenExchangeWrongRedirectURI(t *testing.T) {
	app, _ := newTestApp(t)
	clientID := registerTestClient(t, app)
	code := obtainCode(t, app, clientID)
	f := exchangeForm(clientID, code, testVerifier)
	f.Set("redirect_uri", "https://evil.example/done")
	status, m := postToken(t, app, f)
	assert.Equal(t, fiber.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", m["error"])
}

func TestRefreshGrant(t *testing.T) {
	app, deps := newTestApp(t)
	clientID := registerTestClient(t, app)
	code := obtainCode(t, app, clientID)
	_, m := postToken(t, app, exchangeForm(clientID, code, testVerifier))
	refresh := m["refresh_token"].(string)

	f := url.Values{}
	f.Set("grant_type", "refresh_token")
	f.Set("refresh_token", refresh)
	status, m2 := postToken(t, app, f)
	require.Equal(t, fiber.StatusOK, status)
	assert.True(t, deps.Store.ValidateAccess(m2["access_token"].(string)))
	assert.NotEqual(t, refresh, m2["refresh_token"])

	// Reuse of the rotated refresh token fails AND kills the family.
	status, m3 := postToken(t, app, f)
	assert.Equal(t, fiber.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", m3["error"])
	assert.False(t, deps.Store.ValidateAccess(m2["access_token"].(string)))
}

func TestRefreshGrantRejectsMismatchedClientID(t *testing.T) {
	app, deps := newTestApp(t)
	clientID := registerTestClient(t, app)
	code := obtainCode(t, app, clientID)
	_, m := postToken(t, app, exchangeForm(clientID, code, testVerifier))
	access1 := m["access_token"].(string)
	refresh := m["refresh_token"].(string)
	require.True(t, deps.Store.ValidateAccess(access1))

	f := url.Values{}
	f.Set("grant_type", "refresh_token")
	f.Set("refresh_token", refresh)
	f.Set("client_id", "someone-elses-client-id")
	status, m2 := postToken(t, app, f)
	assert.Equal(t, fiber.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", m2["error"])

	// The client_id check runs AFTER RotateRefresh has already rotated the
	// token (rotation must never be gated behind the client_id check, or
	// theft detection could be dodged — see the regression test below). A
	// mismatch on an otherwise-valid refresh token is itself suspicious,
	// so it burns the whole family: the original access token, issued
	// before this request, is now revoked too.
	assert.False(t, deps.Store.ValidateAccess(access1), "family should be revoked on client_id mismatch")

	// The refresh token was already consumed by the rotation inside the
	// mismatched request above, so retrying — even with the correct
	// client_id — now fails as an ordinary already-rotated-token reuse.
	f.Set("client_id", clientID)
	status, m3 := postToken(t, app, f)
	assert.Equal(t, fiber.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", m3["error"])
}

// TestRefreshGrantReplayWithWrongClientIDStillTriggersTheftDetection is the
// regression test for the client_id-mismatch-bypasses-theft-detection bug:
// an attacker replaying an already-rotated (revoked-but-unexpired) refresh
// token must hit RotateRefresh's reuse detection regardless of what
// client_id they attach, because the rotation/theft check runs before any
// client_id comparison.
func TestRefreshGrantReplayWithWrongClientIDStillTriggersTheftDetection(t *testing.T) {
	app, deps := newTestApp(t)
	clientID := registerTestClient(t, app)
	code := obtainCode(t, app, clientID)
	_, m := postToken(t, app, exchangeForm(clientID, code, testVerifier))
	refresh1 := m["refresh_token"].(string)

	// Legitimate rotation.
	f := url.Values{}
	f.Set("grant_type", "refresh_token")
	f.Set("refresh_token", refresh1)
	status, m2 := postToken(t, app, f)
	require.Equal(t, fiber.StatusOK, status)
	access2 := m2["access_token"].(string)
	require.True(t, deps.Store.ValidateAccess(access2))

	// Attacker replays the OLD (now-revoked) refresh token and attaches a
	// wrong client_id, hoping to dodge/confuse the theft-detection path.
	f2 := url.Values{}
	f2.Set("grant_type", "refresh_token")
	f2.Set("refresh_token", refresh1)
	f2.Set("client_id", "attacker-supplied-client-id")
	status, m3 := postToken(t, app, f2)
	assert.Equal(t, fiber.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", m3["error"])

	// Theft detection must still have fired: the family (including the
	// access token from the legitimate rotation) is revoked.
	assert.False(t, deps.Store.ValidateAccess(access2), "theft detection must fire even when a wrong client_id is attached to the replay")
}

func TestTokenResponsesAreNoStore(t *testing.T) {
	app, _ := newTestApp(t)
	clientID := registerTestClient(t, app)
	code := obtainCode(t, app, clientID)

	req := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(exchangeForm(clientID, code, testVerifier).Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := app.Test(req)
	require.NoError(t, err)
	require.Equal(t, fiber.StatusOK, resp.StatusCode)
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))

	// Error path: wrong grant_type.
	f := url.Values{}
	f.Set("grant_type", "bogus")
	req = httptest.NewRequest("POST", "/oauth/token", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err = app.Test(req)
	require.NoError(t, err)
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
}

func TestUnsupportedGrantType(t *testing.T) {
	app, _ := newTestApp(t)
	f := url.Values{}
	f.Set("grant_type", "client_credentials")
	status, m := postToken(t, app, f)
	assert.Equal(t, fiber.StatusBadRequest, status)
	assert.Equal(t, "unsupported_grant_type", m["error"])
}
