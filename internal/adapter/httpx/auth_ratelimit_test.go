package httpx_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"meshvpn.local/admin-api/internal/adapter/httpx"
	"meshvpn.local/admin-api/internal/domain"
	domainauth "meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/testenv"
)

func TestBearerAuthRateLimitsFailuresWithoutLockingOutValidCredentials(t *testing.T) {
	var authCalls atomic.Int64
	var forceStoreErr atomic.Bool
	validPrincipal := &domainauth.Principal{
		SessionID: 42,
		NetworkID: "net-1",
		Subject: authz.Subject{
			OperatorID: 7,
			Handle:     "owner",
			GlobalRole: authz.RoleOwner,
		},
	}
	pol := authz.NewDefaultPolicy()

	opts := laravel.Options{
		Routes: laravel.Routes{
			API: func(route *routing.Router, _ *config.Config) {
				r := httpx.NewRouter(
					route,
					"/api/v1",
					func(*web.Request) httpx.TokenAuthenticator {
						return func(_ context.Context, rawToken string) (*domainauth.Principal, error) {
							authCalls.Add(1)
							if forceStoreErr.Load() {
								return nil, errors.New("simulated db outage")
							}
							if rawToken == "signed.good-token" {
								return validPrincipal, nil
							}
							return nil, domain.ErrUnauthorized
						}
					},
					func(*web.Request) *authz.Policy { return pol },
				).WithTokenPrecheck(func(_ *web.Request, rawToken string) bool {
					return strings.HasPrefix(rawToken, "signed.")
				})
				r.Protected(http.MethodGet, "/probe", authz.PermNetworksList, func(*web.Request) *web.Response {
					return web.JSON(map[string]bool{"ok": true})
				})
			},
			APIPrefix: "/api/v1",
		},
		Errors: web.Errors{Respond: httpx.FormatErrorResponse},
	}

	client := laraveltest.New(t, opts, laraveltest.Env(testenv.CacheOnlyEnv(nil)))

	// 1. Missing Authorization headers never query the store and never lock out valid callers.
	authCalls.Store(0)
	for range httpx.DefaultBearerAuthFailPerMinute + 10 {
		client.NewBrowser().WithIP("2001:db8:cafe:1::1").
			Get("/api/v1/probe").
			AssertStatus(http.StatusUnauthorized)
	}
	if got := authCalls.Load(); got != 0 {
		t.Fatalf("missing header invoked authenticator %d times, want 0", got)
	}

	// 2. Forged (unsigned) tokens from an IPv6 /64 never query the store and are
	// throttled to 429 after DefaultBearerAuthFailPerMinute attempts.
	for i := range httpx.DefaultBearerAuthFailPerMinute {
		client.NewBrowser().
			WithIP(fmt.Sprintf("2001:db8:cafe:1::%x", i+1)).
			WithHeader("Authorization", fmt.Sprintf("Bearer forged-%d", i)).
			Get("/api/v1/probe").
			AssertStatus(http.StatusUnauthorized)
	}
	if got := authCalls.Load(); got != 0 {
		t.Fatalf("forged tokens invoked authenticator %d times, want 0", got)
	}

	over := client.NewBrowser().
		WithIP("2001:db8:cafe:1::ffff").
		WithHeader("Authorization", "Bearer forged-over-limit").
		Get("/api/v1/probe")
	over.AssertStatus(http.StatusTooManyRequests)
	if over.Header.Get("Retry-After") == "" {
		t.Fatal("expected Retry-After on 429 response")
	}
	if got := authCalls.Load(); got != 0 {
		t.Fatalf("over-limit forged token invoked authenticator %d times, want 0", got)
	}

	// 3. A valid credential from the EXACT SAME flooded IPv6 /64 is NEVER locked out!
	client.NewBrowser().
		WithIP("2001:db8:cafe:1::1").
		WithHeader("Authorization", "Bearer signed.good-token").
		Get("/api/v1/probe").
		AssertStatus(http.StatusOK)

	// 4. A signed-but-revoked token is rate-limited per token hash (zero DB lookups
	// after DefaultBearerTokenFailPerMinute) without affecting a valid credential
	// from the exact same IP.
	authCalls.Store(0)
	for range httpx.DefaultBearerTokenFailPerMinute {
		client.NewBrowser().
			WithIP("2001:db8:cafe:1::1").
			WithHeader("Authorization", "Bearer signed.revoked-token").
			Get("/api/v1/probe").
			AssertStatus(http.StatusUnauthorized)
	}
	if got := authCalls.Load(); got != httpx.DefaultBearerTokenFailPerMinute {
		t.Fatalf("revoked token authenticator calls = %d, want %d", got, httpx.DefaultBearerTokenFailPerMinute)
	}
	revokedOver := client.NewBrowser().
		WithIP("2001:db8:cafe:1::1").
		WithHeader("Authorization", "Bearer signed.revoked-token").
		Get("/api/v1/probe")
	revokedOver.AssertStatus(http.StatusTooManyRequests)
	if revokedOver.Header.Get("Retry-After") == "" {
		t.Fatal("expected Retry-After on per-token 429 response")
	}
	if got := authCalls.Load(); got != httpx.DefaultBearerTokenFailPerMinute {
		t.Fatalf("over-limit revoked token invoked authenticator: calls=%d, want %d", got, httpx.DefaultBearerTokenFailPerMinute)
	}

	// Valid credential on the same IP still succeeds immediately.
	client.NewBrowser().
		WithIP("2001:db8:cafe:1::1").
		WithHeader("Authorization", "Bearer signed.good-token").
		Get("/api/v1/probe").
		AssertStatus(http.StatusOK)

	// 5. Transient 5xx store errors never consume the per-token fail bucket, so
	// recovery immediately restores access for the valid credential.
	forceStoreErr.Store(true)
	for range httpx.DefaultBearerTokenFailPerMinute + 5 {
		client.NewBrowser().
			WithIP("2001:db8:cafe:1::1").
			WithHeader("Authorization", "Bearer signed.good-token").
			Get("/api/v1/probe").
			AssertStatus(http.StatusInternalServerError)
	}
	forceStoreErr.Store(false)
	client.NewBrowser().
		WithIP("2001:db8:cafe:1::1").
		WithHeader("Authorization", "Bearer signed.good-token").
		Get("/api/v1/probe").
		AssertStatus(http.StatusOK)

	// 6. A different /64 is unaffected by the forged-token flood on cafe:1::/64.
	client.NewBrowser().
		WithIP("2001:db8:cafe:2::1").
		WithHeader("Authorization", "Bearer forged-other-subnet").
		Get("/api/v1/probe").
		AssertStatus(http.StatusUnauthorized)
}
