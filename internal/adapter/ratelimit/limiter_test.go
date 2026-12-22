package ratelimit_test

import (
	"errors"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/laraveltest"

	"meshvpn.local/admin-api/internal/adapter/ratelimit"
	"meshvpn.local/admin-api/internal/domain"
)

func TestLoginLimiterChecksIPBeforeAccount(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{}, laraveltest.Env(map[string]string{
		"APP_ENV":     "testing",
		"CACHE_STORE": "memory",
	}))
	ctx := client.Context()

	// Account limit 1/min, IP limit 2/min.
	limiter := ratelimit.NewLoginLimiter(1, 2)

	// Attempt 1: consumes IP (1/2) and account "alice" (1/1).
	if err := limiter.AllowLogin(ctx, "alice", "192.0.2.50"); err != nil {
		t.Fatalf("attempt 1 failed unexpectedly: %v", err)
	}
	// Attempt 2 on already-limited "alice" MUST still consume IP (2/2) so the
	// attacker cannot lock out arbitrary accounts without exhausting its IP quota.
	if err := limiter.AllowLogin(ctx, "alice", "192.0.2.50"); err == nil {
		t.Fatal("attempt 2 on alice should be rate limited")
	}

	// Attempt 3 from the same IP targeting a brand-new account "bob" must be
	// blocked by the IP limit WITHOUT consuming "bob"'s account bucket.
	var rlErr *domain.RateLimitedError
	if err := limiter.AllowLogin(ctx, "bob", "192.0.2.50"); !errors.As(err, &rlErr) {
		t.Fatalf("attempt 3 from exhausted IP got %v, want RateLimitedError", err)
	}

	// "bob" logging in from a different IP must still succeed!
	if err := limiter.AllowLogin(ctx, "bob", "192.0.2.51"); err != nil {
		t.Fatalf("bob from clean IP was locked out by attacker IP: %v", err)
	}
}

func TestLoginLimiterSeparatesHandleAndSourceAndIPv6Prefix(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{}, laraveltest.Env(map[string]string{"APP_ENV": "testing", "CACHE_STORE": "memory"}))
	limiter := ratelimit.NewLoginLimiter(60, 100)
	ctx := client.Context()
	for i := 0; i < 5; i++ {
		if err := limiter.AllowLogin(ctx, "alice", "2001:db8:1:2::1"); err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if err := limiter.AllowLogin(ctx, "alice", "2001:db8:1:2::abcd"); err == nil {
		t.Fatal("same /64 should share the strict handle/source bucket")
	}
	if err := limiter.AllowLogin(ctx, "bob", "2001:db8:1:2::1"); err != nil {
		t.Fatalf("different handle should have separate strict bucket: %v", err)
	}
}
