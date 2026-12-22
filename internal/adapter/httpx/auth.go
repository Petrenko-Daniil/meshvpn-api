// Package httpx provides HTTP middleware, routing, and JSON helpers for the admin API.
package httpx

import (
	"context"
	"errors"
	"strconv"

	"go.laravel.com/auth"
	"go.laravel.com/web"

	"meshvpn.local/admin-api/internal/domain"
	domainauth "meshvpn.local/admin-api/internal/domain/auth"
)

// TokenAuthenticator resolves a raw bearer token into a domain Principal.
type TokenAuthenticator func(ctx context.Context, rawToken string) (*domainauth.Principal, error)

// AuthPrincipal adapts domain/auth.Principal to go.laravel.com/auth.Authenticatable
// so both API routes and routing.Channels can resolve the signed-in operator
// without leaking framework interfaces into internal/domain.
type AuthPrincipal struct {
	Principal *domainauth.Principal
}

// AuthIdentifier returns the operator ID formatted as a decimal string.
func (a AuthPrincipal) AuthIdentifier() string {
	if a.Principal == nil {
		return ""
	}
	return strconv.FormatInt(a.Principal.Subject.OperatorID, 10)
}

// AuthPassword returns an empty string because bearer auth does not use passwords.
func (AuthPrincipal) AuthPassword() string { return "" }

// AuthRememberToken returns an empty string because API sessions are stateless.
func (AuthPrincipal) AuthRememberToken() string { return "" }

// BearerAuth is a thin named middleware wrapping go.laravel.com/auth.Via so
// route metadata carries an explicit, stable middleware name.
type BearerAuth struct {
	guard web.Middleware
}

// NewBearerAuth constructs a stateless Bearer token authentication middleware.
func NewBearerAuth(resolve func(r *web.Request) TokenAuthenticator) BearerAuth {
	guard := auth.Via(func(r *web.Request) (*AuthPrincipal, error) {
		token := r.BearerToken()
		if token == "" {
			return nil, nil
		}
		authenticator := resolve(r)
		if authenticator == nil {
			return nil, errors.New("httpx: bearer authenticator is not configured")
		}
		principal, err := authenticator(r, token)
		if err != nil {
			if errors.Is(err, domain.ErrUnauthorized) {
				return nil, nil
			}
			return nil, err
		}
		if principal == nil {
			return nil, nil
		}
		return &AuthPrincipal{Principal: principal}, nil
	})
	return BearerAuth{guard: guard}
}

// Handle delegates bearer token authentication to the wrapped guard middleware.
func (m BearerAuth) Handle(r *web.Request, next web.Next) *web.Response {
	return m.guard.Handle(r, next)
}

// Principal retrieves the authenticated domain Principal from r, or nil.
func Principal(r *web.Request) *domainauth.Principal {
	ap := r.User[AuthPrincipal]()
	if ap == nil {
		return nil
	}
	return ap.Principal
}
