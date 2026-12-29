// Package httpx provides HTTP middleware, routing, and JSON helpers for the admin API.
package httpx

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/web"

	"meshvpn.local/admin-api/internal/domain"
	domainauth "meshvpn.local/admin-api/internal/domain/auth"
)

// TokenAuthenticator resolves a raw bearer token into a domain Principal.
type TokenAuthenticator func(ctx context.Context, rawToken string) (*domainauth.Principal, error)

// TokenPrecheck verifies in memory whether rawToken could have been issued by
// this server (for example, checking its HMAC tag) before querying the session
// store. Tokens that fail precheck are rejected with zero DB lookups.
type TokenPrecheck func(r *web.Request, rawToken string) bool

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

const (
	// DefaultBearerAuthFailPerMinute caps forged (invalid-signature) Bearer
	// token attempts per source IP (or IPv6 /64) per minute before returning 429.
	// Valid server-signed tokens bypass this bucket completely.
	DefaultBearerAuthFailPerMinute = 30

	// DefaultBearerTokenFailPerMinute caps repeated 401 failures for a single
	// signed-but-revoked/expired Bearer token hash per minute before rejecting
	// from memory with 429 and zero DB lookups.
	DefaultBearerTokenFailPerMinute = 5

	maxMemLimiterEntries = 4096
)

type memRateWindow struct {
	count   int
	resetAt time.Time
}

// memRateLimiter is a bounded in-memory fixed-window limiter so unauthenticated
// Bearer floods never query PostgreSQL (neither operator_sessions nor cache).
type memRateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	entries map[string]memRateWindow
	keys    []string
	next    int
}

func newMemRateLimiter(limit int, window time.Duration) *memRateLimiter {
	return &memRateLimiter{
		limit:   limit,
		window:  window,
		entries: map[string]memRateWindow{},
	}
}

func (l *memRateLimiter) check(key string, now time.Time) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, ok := l.entries[key]
	if !ok || !now.Before(w.resetAt) {
		return 0, true
	}
	if w.count >= l.limit {
		return w.resetAt.Sub(now), false
	}
	return 0, true
}

func (l *memRateLimiter) hit(key string, now time.Time) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, ok := l.entries[key]
	if !ok || !now.Before(w.resetAt) {
		if !ok {
			// Evict one old key in constant time. Saturation must not
			// reset the failure counts of all other sources.
			if len(l.keys) < maxMemLimiterEntries {
				l.keys = append(l.keys, key)
			} else {
				delete(l.entries, l.keys[l.next])
				l.keys[l.next] = key
				l.next = (l.next + 1) % len(l.keys)
			}
		}
		w = memRateWindow{resetAt: now.Add(l.window)}
	}
	w.count++
	l.entries[key] = w
	if w.count > l.limit {
		return w.resetAt.Sub(now), false
	}
	return 0, true
}

// BearerAuth is a thin named middleware wrapping go.laravel.com/auth.Via so
// route metadata carries an explicit, stable middleware name while throttling
// forged and repeatedly-failing tokens in memory without ever locking out
// legitimate valid credentials.
type BearerAuth struct {
	resolve          func(r *web.Request) TokenAuthenticator
	precheck         TokenPrecheck
	hasFailLimit     bool
	forgedLimiter    *memRateLimiter
	tokenFailLimiter *memRateLimiter
}

// NewBearerAuth constructs a stateless Bearer token authentication middleware.
func NewBearerAuth(resolve func(r *web.Request) TokenAuthenticator) BearerAuth {
	return BearerAuth{resolve: resolve}
}

// WithTokenPrecheck returns a copy of m that runs precheck in memory on every
// non-empty Bearer token before querying TokenAuthenticator.
func (m BearerAuth) WithTokenPrecheck(precheck TokenPrecheck) BearerAuth {
	m.precheck = precheck
	return m
}

// WithFailRateLimit returns a copy of m that enforces in-memory ceilings on
// forged Bearer tokens (per source IP) and repeated 401 failures of a single
// revoked/expired token (per token hash) without blocking valid credentials.
func (m BearerAuth) WithFailRateLimit(perMinute int) BearerAuth {
	if perMinute <= 0 {
		perMinute = DefaultBearerAuthFailPerMinute
	}
	m.hasFailLimit = true
	m.forgedLimiter = newMemRateLimiter(perMinute, time.Minute)
	m.tokenFailLimiter = newMemRateLimiter(DefaultBearerTokenFailPerMinute, time.Minute)
	return m
}

// Handle authenticates the Bearer token while ensuring:
//  1. Missing Authorization headers return 401 in memory without touching the
//     store or consuming any rate-limit bucket.
//  2. Forged tokens failing precheck are rejected in memory (zero DB lookups)
//     and rate-limited per IP, never affecting valid tokens from the same IP.
//  3. Signed-but-revoked/expired tokens are rate-limited strictly by token hash
//     only on definitive 401 failures (never on transient 5xx store errors), so
//     other callers' failures never lock out a valid credential.
func (m BearerAuth) Handle(r *web.Request, next web.Next) *web.Response {
	token := r.BearerToken()
	if token == "" {
		return Error(r, domain.ErrUnauthorized)
	}

	var now time.Time
	var tokenHash string
	if m.hasFailLimit {
		now = date.Now(r)
		if m.precheck != nil && !m.precheck(r, token) {
			if retryAfter, ok := m.forgedLimiter.hit(sourceKey(ClientIP(r)), now); !ok {
				return Error(r, &domain.RateLimitedError{RetryAfter: retryAfter})
			}
			return Error(r, domain.ErrUnauthorized)
		}
		tokenHash = domainauth.HashToken(token)
		if retryAfter, ok := m.tokenFailLimiter.check(tokenHash, now); !ok {
			return Error(r, &domain.RateLimitedError{RetryAfter: retryAfter})
		}
	}

	unauthorized := false
	guard := auth.Via(func(r *web.Request) (*AuthPrincipal, error) {
		authenticator := m.resolve(r)
		if authenticator == nil {
			return nil, errors.New("httpx: bearer authenticator is not configured")
		}
		principal, err := authenticator(r, token)
		if err != nil {
			if errors.Is(err, domain.ErrUnauthorized) {
				unauthorized = true
				return nil, nil
			}
			return nil, err
		}
		if principal == nil {
			unauthorized = true
			return nil, nil
		}
		return &AuthPrincipal{Principal: principal}, nil
	})

	res := guard.Handle(r, next)
	if m.hasFailLimit && unauthorized {
		m.tokenFailLimiter.hit(tokenHash, now)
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
