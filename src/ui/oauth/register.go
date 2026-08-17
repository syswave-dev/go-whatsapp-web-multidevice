package oauth

import (
	"encoding/json"
	"net/url"

	"github.com/gofiber/fiber/v3"
)

type registerRequest struct {
	ClientName   string   `json:"client_name"`
	RedirectURIs []string `json:"redirect_uris"`
}

// DCR is unauthenticated by design (RFC 7591), so it is a target for both
// abuse (flooding the client table) and outright resource exhaustion
// (oversized payloads). These caps keep both cheap to reject.
const (
	maxRedirectURIs   = 10
	maxRedirectURILen = 512
	maxClientNameLen  = 128
)

func oauthError(c fiber.Ctx, status int, code, description string) error {
	return c.Status(status).JSON(fiber.Map{"error": code, "error_description": description})
}

// handleRegister implements RFC 7591 dynamic client registration for
// public clients (no client secret; PKCE carries the proof instead).
func (h *handlers) handleRegister(c fiber.Ctx) error {
	ip := c.IP()
	if !h.registerLimiter.allow(ip) {
		return oauthError(c, fiber.StatusTooManyRequests, "too_many_requests", "too many registrations from this IP, try again later")
	}
	// Every attempt that clears the rate check counts against the window,
	// success or failure alike, so a client cannot probe indefinitely by
	// sending deliberately-invalid requests.
	defer h.registerLimiter.fail(ip)

	var req registerRequest
	if err := json.Unmarshal(c.Body(), &req); err != nil {
		return oauthError(c, fiber.StatusBadRequest, "invalid_client_metadata", "request body is not valid JSON")
	}
	if len(req.RedirectURIs) == 0 {
		return oauthError(c, fiber.StatusBadRequest, "invalid_redirect_uri", "redirect_uris is required")
	}
	if len(req.RedirectURIs) > maxRedirectURIs {
		return oauthError(c, fiber.StatusBadRequest, "invalid_client_metadata", "too many redirect_uris")
	}
	for _, raw := range req.RedirectURIs {
		if len(raw) > maxRedirectURILen {
			return oauthError(c, fiber.StatusBadRequest, "invalid_client_metadata", "redirect_uri exceeds maximum length")
		}
		u, err := url.Parse(raw)
		if err != nil || !u.IsAbs() {
			return oauthError(c, fiber.StatusBadRequest, "invalid_redirect_uri", "redirect_uris must be absolute URLs")
		}
		isLocal := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"
		if u.Scheme != "https" && !(u.Scheme == "http" && isLocal) {
			return oauthError(c, fiber.StatusBadRequest, "invalid_redirect_uri", "redirect_uris must use https (http only for localhost)")
		}
	}
	if len(req.ClientName) > maxClientNameLen {
		return oauthError(c, fiber.StatusBadRequest, "invalid_client_metadata", "client_name exceeds maximum length")
	}
	name := req.ClientName
	if name == "" {
		name = "MCP client"
	}
	client, err := h.deps.Store.CreateClient(name, req.RedirectURIs)
	if err != nil {
		return oauthError(c, fiber.StatusInternalServerError, "server_error", "could not store client")
	}
	return c.Status(fiber.StatusCreated).JSON(fiber.Map{
		"client_id":                  client.ID,
		"client_name":                client.Name,
		"redirect_uris":              client.RedirectURIs,
		"token_endpoint_auth_method": "none",
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
	})
}
