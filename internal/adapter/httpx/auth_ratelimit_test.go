package httpx_test

import (
	"context"
	"fmt"
	"net/http"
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

func TestBearerAuthRateLimitsFailedLookupsBeforeStore(t *testing.T) {
	var authCalls atomic.Int64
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
							if rawToken == "good-token" {
								return validPrincipal, nil
							}
							return nil, domain.ErrUnauthorized
						}
					},
					func(*web.Request) *authz.Policy { return pol },
				)
				r.Protected(http.MethodGet, "/probe", authz.PermNetworksList, func(*web.Request) *web.Response {
					return web.JSON(map[string]bool{"ok": true})
				})
			},
			APIPrefix: "/api/v1",
		},
		Errors: web.Errors{Respond: httpx.FormatErrorResponse},
	}

	client := laraveltest.New(t, opts, laraveltest.Env(testenv.CacheOnlyEnv(nil)))

	// Valid requests from a clean IP do not consume the failed-auth bucket.
	for range httpx.DefaultBearerAuthFailPerMinute + 5 {
		client.NewBrowser().WithIP("192.0.2.10").
			WithHeader("Authorization", "Bearer good-token").
			Get("/api/v1/probe").
			AssertStatus(http.StatusOK)
	}

	// Forged tokens from an IPv6 /64 exhaust the failed-auth bucket after 30 tries.
	authCalls.Store(0)
	for i := range httpx.DefaultBearerAuthFailPerMinute {
		client.NewBrowser().
			WithIP(fmt.Sprintf("2001:db8:cafe:1::%x", i+1)).
			WithHeader("Authorization", fmt.Sprintf("Bearer forged-%d", i)).
			Get("/api/v1/probe").
			AssertStatus(http.StatusUnauthorized)
	}
	if got := authCalls.Load(); got != httpx.DefaultBearerAuthFailPerMinute {
		t.Fatalf("authenticator calls = %d, want %d", got, httpx.DefaultBearerAuthFailPerMinute)
	}

	// Subsequent forged requests from the same /64 are rejected with 429 BEFORE
	// calling TokenAuthenticator (zero DB lookups).
	res := client.NewBrowser().
		WithIP("2001:db8:cafe:1::ffff").
		WithHeader("Authorization", "Bearer forged-over-limit").
		Get("/api/v1/probe")
	res.AssertStatus(http.StatusTooManyRequests)
	if res.Header.Get("Retry-After") == "" {
		t.Fatal("expected Retry-After on 429 response")
	}
	if got := authCalls.Load(); got != httpx.DefaultBearerAuthFailPerMinute {
		t.Fatalf("over-limit request invoked authenticator: calls=%d, want %d", got, httpx.DefaultBearerAuthFailPerMinute)
	}

	// A different /64 is unaffected.
	client.NewBrowser().
		WithIP("2001:db8:cafe:2::1").
		WithHeader("Authorization", "Bearer forged-other-subnet").
		Get("/api/v1/probe").
		AssertStatus(http.StatusUnauthorized)
}
