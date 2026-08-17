package oauth

import (
	"crypto/subtle"
	_ "embed"
	"html/template"
	"net/url"

	"github.com/gofiber/fiber/v3"
)

//go:embed login.html
var loginHTML string

var loginTemplate = template.Must(template.New("login").Parse(loginHTML))

type authorizeParams struct {
	ResponseType        string
	ClientID            string
	RedirectURI         string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
}

func readAuthorizeParams(get func(string) string) authorizeParams {
	return authorizeParams{
		ResponseType:        get("response_type"),
		ClientID:            get("client_id"),
		RedirectURI:         get("redirect_uri"),
		State:               get("state"),
		CodeChallenge:       get("code_challenge"),
		CodeChallengeMethod: get("code_challenge_method"),
	}
}

// validateAuthorizeParams returns (client, redirectOK, errCode). When
// redirectOK is false the caller must render an HTML error and MUST NOT
// redirect (unknown client / unregistered redirect_uri = open-redirect risk).
func (h *handlers) validateAuthorizeParams(p authorizeParams) (clientName string, redirectOK bool, errCode string) {
	client, err := h.deps.Store.GetClient(p.ClientID)
	if err != nil || client == nil {
		return "", false, "invalid_request"
	}
	registered := false
	for _, u := range client.RedirectURIs {
		if u == p.RedirectURI {
			registered = true
			break
		}
	}
	if !registered {
		return "", false, "invalid_request"
	}
	// redirect_uri is validated (registered) at this point, so any further
	// error is reported via redirect rather than an in-page error (RFC
	// 6749 §4.1.2.1). response_type gets its own RFC-specific error code;
	// PKCE problems (plain method, missing challenge) stay invalid_request.
	if p.ResponseType != "code" {
		return client.Name, true, "unsupported_response_type"
	}
	if p.CodeChallenge == "" || p.CodeChallengeMethod != "S256" {
		return client.Name, true, "invalid_request"
	}
	return client.Name, true, ""
}

func redirectWithError(c fiber.Ctx, redirectURI, errCode, state string) error {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return c.Status(fiber.StatusBadRequest).SendString("invalid redirect_uri")
	}
	q := u.Query()
	q.Set("error", errCode)
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	return c.Redirect().Status(fiber.StatusFound).To(u.String())
}

func (h *handlers) renderLogin(c fiber.Ctx, p authorizeParams, clientName, errMsg string, status int) error {
	redirectHost := p.RedirectURI
	if u, err := url.Parse(p.RedirectURI); err == nil && u.Host != "" {
		redirectHost = u.Host
	}
	c.Status(status).Type("html")
	return loginTemplate.Execute(c.Response().BodyWriter(), fiber.Map{
		"ClientName":          clientName,
		"RedirectHost":        redirectHost,
		"Error":               errMsg,
		"Action":              h.deps.BasePath + "/oauth/authorize",
		"ResponseType":        p.ResponseType,
		"ClientID":            p.ClientID,
		"RedirectURI":         p.RedirectURI,
		"State":               p.State,
		"CodeChallenge":       p.CodeChallenge,
		"CodeChallengeMethod": p.CodeChallengeMethod,
	})
}

func (h *handlers) handleAuthorizeGET(c fiber.Ctx) error {
	p := readAuthorizeParams(func(k string) string { return c.Query(k) })
	clientName, redirectOK, errCode := h.validateAuthorizeParams(p)
	if !redirectOK {
		return c.Status(fiber.StatusBadRequest).SendString("unknown client or unregistered redirect_uri")
	}
	if errCode != "" {
		return redirectWithError(c, p.RedirectURI, errCode, p.State)
	}
	return h.renderLogin(c, p, clientName, "", fiber.StatusOK)
}

func (h *handlers) handleAuthorizePOST(c fiber.Ctx) error {
	p := readAuthorizeParams(func(k string) string { return c.FormValue(k) })
	clientName, redirectOK, errCode := h.validateAuthorizeParams(p)
	if !redirectOK {
		return c.Status(fiber.StatusBadRequest).SendString("unknown client or unregistered redirect_uri")
	}
	if errCode != "" {
		return redirectWithError(c, p.RedirectURI, errCode, p.State)
	}

	ip := c.IP()
	if !h.limiter.allow(ip) {
		return c.Status(fiber.StatusTooManyRequests).SendString("too many failed logins, try again later")
	}
	username, password := c.FormValue("username"), c.FormValue("password")
	expected, ok := h.deps.Accounts[username]
	// Always run constant-time comparison to avoid timing-based username enumeration.
	// When username is missing, expected is "" and we still compare against it.
	valid := subtle.ConstantTimeCompare([]byte(password), []byte(expected)) == 1
	if !ok || !valid {
		h.limiter.fail(ip)
		return h.renderLogin(c, p, clientName, "Invalid username or password.", fiber.StatusUnauthorized)
	}

	code, err := h.deps.Store.CreateCode(p.ClientID, p.RedirectURI, p.CodeChallenge, CodeTTL)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).SendString("could not issue authorization code")
	}
	u, _ := url.Parse(p.RedirectURI) // validated against the registered URI above
	q := u.Query()
	q.Set("code", code)
	if p.State != "" {
		q.Set("state", p.State)
	}
	u.RawQuery = q.Encode()
	return c.Redirect().Status(fiber.StatusFound).To(u.String())
}
