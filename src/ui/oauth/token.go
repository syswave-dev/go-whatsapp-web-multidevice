package oauth

import (
	"errors"

	oauthstore "github.com/aldinokemal/go-whatsapp-web-multidevice/infrastructure/oauth"
	"github.com/gofiber/fiber/v3"
)

func (h *handlers) handleToken(c fiber.Ctx) error {
	// RFC 6749 §5.1: token responses (success and error alike) must not be
	// cached, since they carry bearer credentials.
	c.Set("Cache-Control", "no-store")
	switch c.FormValue("grant_type") {
	case "authorization_code":
		return h.tokenFromCode(c)
	case "refresh_token":
		return h.tokenFromRefresh(c)
	default:
		return oauthError(c, fiber.StatusBadRequest, "unsupported_grant_type", "supported: authorization_code, refresh_token")
	}
}

func (h *handlers) tokenResponse(c fiber.Ctx, access, refresh string) error {
	return c.JSON(fiber.Map{
		"access_token":  access,
		"token_type":    "Bearer",
		"expires_in":    int(AccessTokenTTL.Seconds()),
		"refresh_token": refresh,
	})
}

func (h *handlers) tokenFromCode(c fiber.Ctx) error {
	code := c.FormValue("code")
	verifier := c.FormValue("code_verifier")
	if code == "" || verifier == "" {
		return oauthError(c, fiber.StatusBadRequest, "invalid_request", "code and code_verifier are required")
	}
	// Consume first: even a failed exchange burns the code (single-use).
	stored, err := h.deps.Store.ConsumeCode(code)
	if errors.Is(err, oauthstore.ErrInvalidCode) {
		return oauthError(c, fiber.StatusBadRequest, "invalid_grant", "authorization code is invalid, expired, or already used")
	}
	if err != nil {
		return oauthError(c, fiber.StatusInternalServerError, "server_error", "code lookup failed")
	}
	if c.FormValue("client_id") != stored.ClientID || c.FormValue("redirect_uri") != stored.RedirectURI {
		return oauthError(c, fiber.StatusBadRequest, "invalid_grant", "client_id or redirect_uri does not match the authorization request")
	}
	if !VerifyPKCES256(verifier, stored.PKCEChallenge) {
		return oauthError(c, fiber.StatusBadRequest, "invalid_grant", "PKCE verification failed")
	}
	access, refresh, err := h.deps.Store.IssueTokens(stored.ClientID, AccessTokenTTL, RefreshTokenTTL)
	if err != nil {
		return oauthError(c, fiber.StatusInternalServerError, "server_error", "token issuance failed")
	}
	return h.tokenResponse(c, access, refresh)
}

func (h *handlers) tokenFromRefresh(c fiber.Ctx) error {
	refresh := c.FormValue("refresh_token")
	if refresh == "" {
		return oauthError(c, fiber.StatusBadRequest, "invalid_request", "refresh_token is required")
	}
	// RotateRefresh's atomic revoked-row check is the theft-detection path
	// (reuse of an already-rotated refresh token revokes the whole family).
	// That MUST run before any client_id comparison: a lookup-then-check
	// ahead of rotation would let an attacker replay an already-revoked
	// token with a deliberately wrong client_id and short-circuit out
	// before RotateRefresh's reuse detection ever runs, leaving a
	// compromised family live.
	access, newRefresh, err := h.deps.Store.RotateRefresh(refresh, AccessTokenTTL, RefreshTokenTTL)
	if errors.Is(err, oauthstore.ErrInvalidToken) {
		return oauthError(c, fiber.StatusBadRequest, "invalid_grant", "refresh token is invalid, expired, or revoked")
	}
	if err != nil {
		return oauthError(c, fiber.StatusInternalServerError, "server_error", "token rotation failed")
	}

	// client_id is optional on the refresh grant for public clients, but
	// when the caller does send one it must match the token's owner. This
	// only runs after a successful rotation, so it can never be used to
	// dodge theft detection. A mismatch here is itself suspicious (an
	// attacker guessing/spraying client_ids against a token they hold),
	// so it revokes the family it was just rotated into rather than just
	// rejecting the single request.
	if formClientID := c.FormValue("client_id"); formClientID != "" {
		clientID, familyID, err := h.deps.Store.TokenClientAndFamily(newRefresh)
		if err != nil {
			return oauthError(c, fiber.StatusInternalServerError, "server_error", "token lookup failed")
		}
		if formClientID != clientID {
			if err := h.deps.Store.RevokeFamily(familyID); err != nil {
				return oauthError(c, fiber.StatusInternalServerError, "server_error", "token revocation failed")
			}
			return oauthError(c, fiber.StatusBadRequest, "invalid_grant", "client_id does not match refresh token")
		}
	}
	return h.tokenResponse(c, access, newRefresh)
}
