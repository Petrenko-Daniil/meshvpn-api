package routes_test

import (
	"fmt"
	"net/http"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"meshvpn.local/admin-api/bootstrap"
	authhandler "meshvpn.local/admin-api/handlers/auth"
	"meshvpn.local/admin-api/internal/adapter/httpx"
	"meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/testenv"
)

func TestReverseProxyDefaultsTrustNobody(t *testing.T) {
	client := newDeviceClient(t, map[string]string{
		"LOGIN_RATE_LIMIT_ACCOUNT_PER_MINUTE": "100",
		"LOGIN_RATE_LIMIT_IP_PER_MINUTE":      "2",
		"LOGIN_BLOCKED_ADDRESSES":             "198.51.100.0/24",
	})

	// Untrusted proxy headers are ignored: blocked X-Forwarded-For does not block
	// an unblocked peer, and different X-Forwarded-For headers share the peer's IP bucket.
	for i := range 2 {
		client.NewBrowser().
			WithIP("192.0.2.70").
			WithHeader("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i+1)).
			WithHeader("X-Forwarded-Proto", "https").
			PostJSON("/api/v1/auth/login", map[string]string{
				"networkId":  devNetwork,
				"handle":     fmt.Sprintf("unknown-%d", i),
				"credential": "wrong-password-000",
			}).
			AssertStatus(http.StatusUnauthorized)
	}
	client.NewBrowser().
		WithIP("192.0.2.70").
		WithHeader("X-Forwarded-For", "203.0.113.55").
		PostJSON("/api/v1/auth/login", loginBody(devPassword)).
		AssertStatus(http.StatusTooManyRequests)

	// Successful login from a clean peer ignores spoofed X-Forwarded-For for
	// session created_ip and still sets Secure on the device cookie.
	res := client.NewBrowser().
		WithIP("192.0.2.71").
		WithHeader("X-Forwarded-For", "198.51.100.99").
		WithHeader("X-Forwarded-Proto", "http").
		PostJSON("/api/v1/auth/login", loginBody(devPassword)).
		AssertStatus(http.StatusOK)

	c := setCookie(res.Header, authhandler.DeviceCookieName)
	if c == nil || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected hardened Secure cookie, got %+v", c)
	}
	client.AssertDatabaseHas("operator_sessions", db.Values{"created_ip": "192.0.2.71"})
	client.AssertDatabaseMissing("operator_sessions", db.Values{"created_ip": "198.51.100.99"})
}

func TestReverseProxyTrustedProxiesClientIPRateLimitsAndPrefix(t *testing.T) {
	client := newDeviceClient(t, map[string]string{
		bootstrap.TrustedProxiesEnv:           "10.0.0.0/8, 192.0.2.254",
		bootstrap.PathPrefixEnv:               "/q7f3k9",
		"LOGIN_RATE_LIMIT_ACCOUNT_PER_MINUTE": "100",
		"LOGIN_RATE_LIMIT_IP_PER_MINUTE":      "2",
		"LOGIN_BLOCKED_ADDRESSES":             "203.0.113.0/24",
	})

	// Requests outside ACCESS_PATH_PREFIX still return plain 404 even via a trusted proxy.
	outside := client.NewBrowser().
		WithIP("10.0.0.5").
		WithHeader("X-Forwarded-For", "198.51.100.10").
		WithHeader("X-Forwarded-Proto", "https").
		PostJSON("/api/v1/auth/login", loginBody(devPassword))
	if outside.Status != http.StatusNotFound || outside.Body != "404 page not found\n" {
		t.Fatalf("outside prefix via trusted proxy: status=%d body=%q", outside.Status, outside.Body)
	}

	// Blocked client IP behind a trusted proxy is rejected.
	client.NewBrowser().
		WithIP("10.0.0.5").
		WithHeader("X-Forwarded-For", "198.51.100.10, 203.0.113.42, 10.0.0.2").
		WithHeader("X-Forwarded-Proto", "https").
		PostJSON("/q7f3k9/api/v1/auth/login", loginBody(devPassword)).
		AssertStatus(http.StatusTooManyRequests)

	// Client A (rightmost untrusted IP 198.51.100.10; left-hand spoofed IP 203.0.113.9
	// is ignored) exhausts its own per-IP bucket through trusted proxy 10.0.0.5.
	for i := range 2 {
		client.NewBrowser().
			WithIP("10.0.0.5").
			WithHeader("X-Forwarded-For", "203.0.113.9, 198.51.100.10, 10.0.0.2").
			WithHeader("X-Forwarded-Proto", "https").
			PostJSON("/q7f3k9/api/v1/auth/login", map[string]string{
				"networkId":  devNetwork,
				"handle":     fmt.Sprintf("unknown-a-%d", i),
				"credential": "wrong-password-000",
			}).
			AssertStatus(http.StatusUnauthorized)
	}
	client.NewBrowser().
		WithIP("10.0.0.5").
		WithHeader("X-Forwarded-For", "198.51.100.10").
		WithHeader("X-Forwarded-Proto", "https").
		PostJSON("/q7f3k9/api/v1/auth/login", loginBody(devPassword)).
		AssertStatus(http.StatusTooManyRequests)

	// Client B (198.51.100.11) behind the SAME trusted proxy has its own IP bucket,
	// records forwarded client IP in session & device & audit, and receives Secure cookie
	// scoped to ACCESS_PATH_PREFIX.
	resB := client.NewBrowser().
		WithIP("10.0.0.5").
		WithHeader("X-Forwarded-For", "198.51.100.11, 10.0.0.2").
		WithHeader("X-Forwarded-Proto", "https").
		PostJSON("/q7f3k9/api/v1/auth/login", loginBody(devPassword)).
		AssertStatus(http.StatusOK)

	cookieB := setCookie(resB.Header, authhandler.DeviceCookieName)
	if cookieB == nil || !cookieB.Secure || !cookieB.HttpOnly || cookieB.SameSite != http.SameSiteStrictMode || cookieB.Path != "/q7f3k9/api/v1/auth" {
		t.Fatalf("unexpected device cookie behind trusted proxy+prefix: %+v", cookieB)
	}
	client.AssertDatabaseHas("operator_sessions", db.Values{"created_ip": "198.51.100.11"})
	client.AssertDatabaseHas("operator_devices", db.Values{
		"token_hash": auth.HashToken(cookieB.Value),
		"created_ip": "198.51.100.11",
	})
	client.AssertDatabaseHas("audit_logs", db.Values{
		"action":    "auth.login.succeeded",
		"outcome":   "success",
		"remote_ip": "198.51.100.11",
	})

	// Even if trusted proxy sends X-Forwarded-Proto: http, device cookie remains Secure.
	resHTTP := client.NewBrowser().
		WithIP("192.0.2.254").
		WithHeader("X-Forwarded-For", "198.51.100.12").
		WithHeader("X-Forwarded-Proto", "http").
		PostJSON("/q7f3k9/api/v1/auth/login", loginBody(devPassword)).
		AssertStatus(http.StatusOK)
	cookieHTTP := setCookie(resHTTP.Header, authhandler.DeviceCookieName)
	if cookieHTTP == nil || !cookieHTTP.Secure || cookieHTTP.Path != "/q7f3k9/api/v1/auth" {
		t.Fatalf("expected Secure cookie even with X-Forwarded-Proto: http, got %+v", cookieHTTP)
	}

	// Untrusted peer outside TRUSTED_PROXIES cannot spoof X-Forwarded-For or X-Forwarded-Proto.
	client.NewBrowser().
		WithIP("192.0.2.88").
		WithHeader("X-Forwarded-For", "198.51.100.13").
		WithHeader("X-Forwarded-Proto", "https").
		PostJSON("/q7f3k9/api/v1/auth/login", loginBody(devPassword)).
		AssertStatus(http.StatusOK)
	client.AssertDatabaseHas("operator_sessions", db.Values{"created_ip": "192.0.2.88"})
	client.AssertDatabaseMissing("operator_sessions", db.Values{"created_ip": "198.51.100.13"})
}

func TestReverseProxyProtoAndClientIPResolution(t *testing.T) {
	probeOpts := func(extraEnv map[string]string) *laraveltest.Client {
		opts, _ := bootstrap.BuildOptions()
		opts.Drivers = nil
		opts.Migrations = nil
		opts.Routes = laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/probe", func(r *web.Request) *web.Response {
					return web.JSON(map[string]any{
						"ip":     httpx.ClientIP(r),
						"secure": r.IsSecure(),
					})
				})
			},
		}
		return laraveltest.New(t, opts, laraveltest.Env(testenv.CacheOnlyEnv(extraEnv)))
	}

	// Default (no TRUSTED_PROXIES): ignore X-Forwarded-For and X-Forwarded-Proto.
	untrusted := probeOpts(nil)
	untrusted.NewBrowser().
		WithIP("10.0.0.5").
		WithHeader("X-Forwarded-For", "198.51.100.10").
		WithHeader("X-Forwarded-Proto", "https").
		Get("/probe").
		AssertOK().
		AssertExactJSON(map[string]any{"ip": "10.0.0.5", "secure": false})

	// Trusted proxy: honor X-Forwarded-For (rightmost untrusted) and X-Forwarded-Proto.
	trusted := probeOpts(map[string]string{
		bootstrap.TrustedProxiesEnv: "10.0.0.0/8",
		bootstrap.PathPrefixEnv:     "/q7f3k9",
	})
	trusted.NewBrowser().
		WithIP("10.0.0.5").
		WithHeader("X-Forwarded-For", "203.0.113.1, 198.51.100.10, 10.0.0.2").
		WithHeader("X-Forwarded-Proto", "https").
		Get("/q7f3k9/probe").
		AssertOK().
		AssertExactJSON(map[string]any{"ip": "198.51.100.10", "secure": true})

	trusted.NewBrowser().
		WithIP("10.0.0.5").
		WithHeader("X-Forwarded-For", "198.51.100.10").
		WithHeader("X-Forwarded-Proto", "http").
		Get("/q7f3k9/probe").
		AssertOK().
		AssertExactJSON(map[string]any{"ip": "198.51.100.10", "secure": false})

	// Untrusted peer when TRUSTED_PROXIES is set: still ignore forwarded headers.
	trusted.NewBrowser().
		WithIP("192.0.2.88").
		WithHeader("X-Forwarded-For", "198.51.100.10").
		WithHeader("X-Forwarded-Proto", "https").
		Get("/q7f3k9/probe").
		AssertOK().
		AssertExactJSON(map[string]any{"ip": "192.0.2.88", "secure": false})
}

func TestReverseProxyRejectsInvalidTrustedProxiesConfig(t *testing.T) {
	opts, _ := bootstrap.BuildOptions()
	envMap := testenv.CacheOnlyEnv(map[string]string{
		bootstrap.TrustedProxiesEnv: "10.0.0.0/8,not-a-valid-proxy",
	})
	for k, v := range envMap {
		t.Setenv(k, v)
	}
	if _, err := laravel.New(opts); err == nil {
		t.Fatal("expected laravel.New to reject invalid TRUSTED_PROXIES entry")
	}
}
