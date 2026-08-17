package cmd

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/aldinokemal/go-whatsapp-web-multidevice/config"
	oauthstore "github.com/aldinokemal/go-whatsapp-web-multidevice/infrastructure/oauth"
	"github.com/aldinokemal/go-whatsapp-web-multidevice/pkg/sqlite"
	uioauth "github.com/aldinokemal/go-whatsapp-web-multidevice/ui/oauth"
	"github.com/aldinokemal/go-whatsapp-web-multidevice/ui/rest/middleware"
	"github.com/gofiber/fiber/v3"
	"github.com/sirupsen/logrus"
)

// validateOAuthConfig fails fast on startup misconfiguration so operators
// get an actionable error instead of a half-working OAuth flow.
func validateOAuthConfig() error {
	if !config.McpOAuthEnabled {
		return nil
	}
	if config.McpOAuthIssuerURL == "" {
		return errors.New("MCP_OAUTH_ISSUER_URL is required when MCP_OAUTH_ENABLED=true")
	}
	u, err := url.Parse(config.McpOAuthIssuerURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("MCP_OAUTH_ISSUER_URL is not a valid URL: %q", config.McpOAuthIssuerURL)
	}
	isLocal := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"
	if u.Scheme != "https" && !isLocal {
		return errors.New("MCP_OAUTH_ISSUER_URL must use https (OAuth redirects and tokens travel over it)")
	}
	if len(config.AppBasicAuthCredential) == 0 {
		return errors.New("APP_BASIC_AUTH must be set when MCP_OAUTH_ENABLED=true (the OAuth login page checks against it)")
	}
	return nil
}

// setupOAuth opens the OAuth store, registers the public OAuth routes on
// app, and starts the hourly cleanup. Must run BEFORE the global basic-auth
// middleware is installed; every route it registers is public by design.
func setupOAuth(app *fiber.App, accounts map[string]string, ctx context.Context) (*oauthstore.Store, *sql.DB, error) {
	db, err := sql.Open(sqlite.DriverName, config.OAuthDBURI)
	if err != nil {
		return nil, nil, err
	}
	store, err := oauthstore.NewStore(db)
	if err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	uioauth.Register(app, uioauth.Deps{
		Store:    store,
		Accounts: accounts,
		Issuer:   config.McpOAuthIssuerURL,
		BasePath: config.AppBasePath,
	})
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := store.Cleanup(); err != nil {
					logrus.Warnf("OAuth store cleanup: %v", err)
				}
			}
		}
	}()
	return store, db, nil
}

// registerOAuthProtectedMCP mounts MCP-path routes behind the combined
// Bearer-or-Basic middleware. Registered before the global basic-auth
// app.Use so Bearer requests are not rejected by basic auth first.
func registerOAuthProtectedMCP(app *fiber.App, store *oauthstore.Store, accounts map[string]string, handler fiber.Handler) {
	guard := middleware.BearerOrBasicAuth(middleware.BearerOrBasicConfig{
		ValidateBearer:      store.ValidateAccess,
		Accounts:            accounts,
		ResourceMetadataURL: config.McpOAuthIssuerURL + config.AppBasePath + "/.well-known/oauth-protected-resource",
	})
	app.Post(config.AppBasePath+"/mcp", guard, handler)
	app.Delete(config.AppBasePath+"/mcp", guard, handler)
}
