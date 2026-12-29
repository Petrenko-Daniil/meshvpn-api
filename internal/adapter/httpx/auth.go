// Package httpx provides HTTP middleware, routing, and JSON helpers for the admin API.
package httpx

import (
	"context"
	"errors"
	"strconv"

	"go.laravel.com/auth"
	"go.laravel.com/rate"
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

// DefaultBearerAuthFailPerMinute caps failed/unauthenticated requests to
// protected routes per source IP (or IPv6 /64) per minute before BearerAuth
// queries operator_sessions.
const DefaultBearerAuthFailPerMinute = 30

// BearerAuth is a thin named middleware wrapping go.laravel.com/auth.Via so
// route metadata carries an explicit, stable middleware name while optionally
// enforcing a per-IP rate limit on failed authentication attempts before
// hitting the session store.
type BearerAuth struct {
	guard        web.Middleware
	hasFailLimit bool
	failLimit    rate.Limit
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

// WithFailRateLimit returns a copy of m that enforces a per-IP ceiling on
// failed authentication attempts before invoking TokenAuthenticator.
func (m BearerAuth) WithFailRateLimit(perMinute int) BearerAuth {
	if perMinute <= 0 {
		perMinute = DefaultBearerAuthFailPerMinute
	}
	m.hasFailLimit = true
	m.failLimit = rate.PerMinute(perMinute)
	return m
}

// Handle checks the per-IP failed-authentication limit before delegating to
// the wrapped guard, and records a failure whenever authentication does not
// succeed so forged Bearer floods cannot trigger unbounded DB lookups.
func (m BearerAuth) Handle(r *web.Request, next web.Next) *web.Response {
	if !m.hasFailLimit {
		return m.guard.Handle(r, next)
	}
	failKey := "auth:bearer:fail:" + sourceKey(ClientIP(r))
	if _, err := rate.Check(r, failKey, m.failLimit); err != nil {
		if tooMany, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
			return Error(r, &domain.RateLimitedError{RetryAfter: tooMany.RetryAfter})
		}
		return Error(r, err)
	}
	authenticated := false
	res := m.guard.Handle(r, func(r *web.Request) *web.Response {
		authenticated = true
		return next(r)
	})
	if !authenticated {
		_ = rate.Hit(r, failKey, m.failLimit)
	}
	return res
}

// Principal retrieves the authenticated domain Principal from r, or nil.
func Principal(r *web.Request) *domainauth.Principal {
	ap := r.User[AuthPrincipal]()
	if ap == nil {
		return nil
	}
	return ap.Principal
}
