package auth

import (
	"strconv"

	"go.laravel.com/web"

	"meshvpn.local/admin-api/internal/adapter/httpx"
	"meshvpn.local/admin-api/internal/domain"
	domainauth "meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/services"
)

type loginRequest struct {
	NetworkID  string `json:"networkId"`
	Handle     string `json:"handle"`
	Credential string `json:"credential"`
}

// Login implements POST /api/v1/auth/login.
func Login(r *web.Request) *web.Response {
	var body loginRequest
	if err := httpx.DecodeJSON(r, &body); err != nil {
		return httpx.Error(r, err)
	}
	res, err := services.From(r).Auth.Login(r, domainauth.LoginInput{
		NetworkID:  body.NetworkID,
		Handle:     body.Handle,
		Credential: body.Credential,
		RemoteIP:   httpx.ClientIP(r),
	})
	if err != nil {
		return httpx.Error(r, err)
	}
	return httpx.OK(res).WithHeader("Cache-Control", "no-store")
}

// Logout implements POST /api/v1/auth/logout.
func Logout(r *web.Request) *web.Response {
	if err := services.From(r).Auth.Logout(r, httpx.Principal(r), httpx.ClientIP(r)); err != nil {
		return httpx.Error(r, err)
	}
	return httpx.NoContent()
}

// Session implements GET /api/v1/auth/session.
func Session(r *web.Request) *web.Response {
	view, err := services.From(r).Auth.CurrentSession(r, httpx.Principal(r))
	if err != nil {
		return httpx.Error(r, err)
	}
	return httpx.OK(view).WithHeader("Cache-Control", "no-store")
}

// RevokeSession implements DELETE /api/v1/auth/sessions/{sessionId}.
func RevokeSession(r *web.Request) *web.Response {
	sessionID, err := strconv.ParseInt(httpx.PathParam(r, "sessionId"), 10, 64)
	if err != nil {
		return httpx.Error(r, &domain.ValidationError{Field: "sessionId", Message: "sessionId must be a positive integer"})
	}
	if err := services.From(r).Auth.RevokeOperatorSession(r, httpx.Principal(r), sessionID, httpx.ClientIP(r)); err != nil {
		return httpx.Error(r, err)
	}
	return httpx.NoContent()
}
