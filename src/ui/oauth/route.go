// Package oauth serves the embedded OAuth 2.1 authorization server used by
// MCP clients that require OAuth (claude.ai custom connectors). It is only
// registered when MCP_OAUTH_ENABLED=true.
package oauth

import (
	"time"

	oauthstore "github.com/aldinokemal/go-whatsapp-web-multidevice/infrastructure/oauth"
	"github.com/gofiber/fiber/v3"
)

const (
	AccessTokenTTL  = time.Hour
	RefreshTokenTTL = 30 * 24 * time.Hour
	CodeTTL         = 10 * time.Minute
)

type Deps struct {
	Store    *oauthstore.Store
	Accounts map[string]string // APP_BASIC_AUTH user -> password
	Issuer   string            // external base URL, no trailing slash
	BasePath string            // AppBasePath ("" or "/prefix")
}

// base returns the externally visible URL prefix for OAuth endpoints.
func (d Deps) base() string { return d.Issuer + d.BasePath }

// Register mounts the metadata and /oauth/* routes. It must be called
// BEFORE the global basic-auth middleware is installed: every route here
// is reachable unauthenticated by design (the authorize POST does its own
// credential check).
func Register(app fiber.Router, deps Deps) {
	h := &handlers{
		deps:            deps,
		limiter:         newLoginLimiter(10, 15*time.Minute),
		registerLimiter: newLoginLimiter(10, time.Hour),
	}

	// RFC 8414/9728 place well-known documents at the host root. When a
	// base path is configured, RFC 8414 clients append it to the well-known
	// path (insertion form), while other clients (and our own advertised
	// resource_metadata URL, see registerOAuthProtectedMCP) expect the base
	// path before the well-known suffix (suffix form). Serve all three so
	// nothing advertised ends up unroutable.
	app.Get("/.well-known/oauth-protected-resource", h.protectedResourceMetadata)
	app.Get("/.well-known/oauth-authorization-server", h.authorizationServerMetadata)
	if deps.BasePath != "" {
		app.Get("/.well-known/oauth-protected-resource"+deps.BasePath, h.protectedResourceMetadata)
		app.Get("/.well-known/oauth-authorization-server"+deps.BasePath, h.authorizationServerMetadata)
		app.Get(deps.BasePath+"/.well-known/oauth-protected-resource", h.protectedResourceMetadata)
		app.Get(deps.BasePath+"/.well-known/oauth-authorization-server", h.authorizationServerMetadata)
	}
	registerFlowRoutes(app, deps, h)
}

type handlers struct {
	deps            Deps
	limiter         *loginLimiter // guards /oauth/authorize login attempts
	registerLimiter *loginLimiter // guards /oauth/register (unauthenticated DCR)
}

// registerFlowRoutes mounts /oauth/authorize, /oauth/token, and
// /oauth/register. Split out so metadata can land first; filled in by the
// DCR/authorize/token tasks.
func registerFlowRoutes(app fiber.Router, deps Deps, h *handlers) {
	app.Post(deps.BasePath+"/oauth/register", h.handleRegister)
	app.Get(deps.BasePath+"/oauth/authorize", h.handleAuthorizeGET)
	app.Post(deps.BasePath+"/oauth/authorize", h.handleAuthorizePOST)
	app.Post(deps.BasePath+"/oauth/token", h.handleToken)
}
