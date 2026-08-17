package oauth

import "github.com/gofiber/fiber/v3"

func (h *handlers) protectedResourceMetadata(c fiber.Ctx) error {
	return c.JSON(fiber.Map{
		"resource":                 h.deps.base(),
		"authorization_servers":    []string{h.deps.base()},
		"bearer_methods_supported": []string{"header"},
	})
}

func (h *handlers) authorizationServerMetadata(c fiber.Ctx) error {
	return c.JSON(fiber.Map{
		"issuer":                                h.deps.base(),
		"authorization_endpoint":                h.deps.base() + "/oauth/authorize",
		"token_endpoint":                        h.deps.base() + "/oauth/token",
		"registration_endpoint":                 h.deps.base() + "/oauth/register",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
	})
}
