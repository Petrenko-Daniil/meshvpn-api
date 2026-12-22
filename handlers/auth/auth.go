// Package auth provides HTTP handlers for operator authentication and sessions.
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

// ListSessions implements GET /api/v1/auth/sessions. Without operatorId it lists
// the caller's own active sessions; another operator's sessions need
// session:revoke-any (otherwise 404). Query: operatorId (optional, positive),
// limit (optional, 1..100, default 50).
func ListSessions(r *web.Request) *web.Response {
	query := r.URL.Query()
	var targetOperatorID int64
	if raw := query.Get("operatorId"); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			return httpx.Error(r, &domain.ValidationError{Field: "operatorId", Message: "operatorId must be a positive integer"})
		}
		targetOperatorID = id
	}
	limit := domainauth.DefaultSessionListLimit
	if raw := query.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > domainauth.MaxSessionListLimit {
			return httpx.Error(r, &domain.ValidationError{Field: "limit", Message: "limit must be between 1 and 100"})
		}
		limit = n
	}
	items, err := services.From(r).Auth.ListOperatorSessions(r, httpx.Principal(r), targetOperatorID, limit)
	if err != nil {
		return httpx.Error(r, err)
	}
	return httpx.OK(items).WithHeader("Cache-Control", "no-store")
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
