package ratelimit_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/laraveltest"

	"meshvpn.local/admin-api/internal/adapter/ratelimit"
	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/testenv"
)

func TestLoginLimiterChecksIPBeforeAccount(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{}, laraveltest.Env(testenv.CacheOnlyEnv(nil)))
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
	client := laraveltest.New(t, laravel.Options{}, laraveltest.Env(testenv.CacheOnlyEnv(nil)))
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

func newDeviceLimiterContext(t *testing.T) (*ratelimit.LoginLimiter, context.Context) {
	t.Helper()
	client := laraveltest.New(t, laravel.Options{}, laraveltest.Env(testenv.CacheOnlyEnv(nil)))
	return ratelimit.NewLoginLimiter(60, 100), client.Context()
}

func TestDeviceLoginUsesItsOwnStrictBucket(t *testing.T) {
	limiter, ctx := newDeviceLimiterContext(t)
	// Strangers exhaust the shared handle/source bucket.
	for i := 0; i < 5; i++ {
		if err := limiter.AllowLogin(ctx, "alice", "198.51.100.7"); err != nil {
			t.Fatalf("stranger attempt %d: %v", i, err)
		}
	}
	if err := limiter.AllowLogin(ctx, "alice", "198.51.100.7"); err == nil {
		t.Fatal("stranger bucket should be exhausted")
	}
	// The operator's known browser is unaffected, from the same source too.
	for i := 0; i < 5; i++ {
		if err := limiter.AllowDeviceLogin(ctx, "alice", "198.51.100.7"); err != nil {
			t.Fatalf("device attempt %d: %v", i, err)
		}
	}
	// ...but its own bucket is strict.
	if err := limiter.AllowDeviceLogin(ctx, "alice", "198.51.100.7"); err == nil {
		t.Fatal("device bucket should be strict")
	}
	// Another handle's device bucket is separate.
	if err := limiter.AllowDeviceLogin(ctx, "bob", "198.51.100.7"); err != nil {
		t.Fatalf("bob device: %v", err)
	}
}

func TestDeviceLoginStaysBlockedForBlockedAddresses(t *testing.T) {
	limiter, ctx := newDeviceLimiterContext(t)
	limiter.SetBlocked([]string{"203.0.113.0/24", "2001:db8:bad::/48"})
	for _, ip := range []string{"203.0.113.9", "2001:db8:bad::5"} {
		if err := limiter.AllowDeviceLogin(ctx, "alice", ip); err == nil {
			t.Fatalf("blocked %s was allowed with a device", ip)
		}
	}
	if err := limiter.AllowDeviceLogin(ctx, "alice", "192.0.2.1"); err != nil {
		t.Fatalf("unblocked address denied: %v", err)
	}
}

func TestDeviceLoginIgnoresStrangersPerIPLimitAndBoundsAcrossAddresses(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{}, laraveltest.Env(testenv.CacheOnlyEnv(nil)))
	limiter := ratelimit.NewLoginLimiter(5, 3)
	ctx := client.Context()

	// Strangers exhaust login:ip on both IPv4 and an IPv6 /64.
	for i := range 3 {
		if err := limiter.AllowLogin(ctx, "u"+string(rune('a'+i)), "192.0.2.50"); err != nil {
			t.Fatalf("stranger ipv4 attempt %d: %v", i, err)
		}
		if err := limiter.AllowLogin(ctx, "v"+string(rune('a'+i)), fmt.Sprintf("2001:db8:cafe:9::%x", i+1)); err != nil {
			t.Fatalf("stranger ipv6 attempt %d: %v", i, err)
		}
	}
	if err := limiter.AllowLogin(ctx, "alice", "192.0.2.50"); err == nil {
		t.Fatal("IPv4 source should be exhausted for strangers")
	}
	if err := limiter.AllowLogin(ctx, "alice", "2001:db8:cafe:9::99"); err == nil {
		t.Fatal("IPv6 /64 source should be exhausted for strangers")
	}

	// A known browser behind the same NAT or IPv6 /64 is NOT locked out by
	// strangers' failures, while its own device bucket remains strict (5/min)
	// across all addresses.
	if err := limiter.AllowDeviceLogin(ctx, "alice", "192.0.2.50"); err != nil {
		t.Fatalf("known browser behind shared IPv4 NAT was locked out: %v", err)
	}
	if err := limiter.AllowDeviceLogin(ctx, "alice", "2001:db8:cafe:9::99"); err != nil {
		t.Fatalf("known browser behind shared IPv6 /64 was locked out: %v", err)
	}
	for i := range 3 {
		ip := fmt.Sprintf("198.51.100.%d", 10+i)
		if err := limiter.AllowDeviceLogin(ctx, "alice", ip); err != nil {
			t.Fatalf("device attempt %d: %v", i, err)
		}
	}
	if err := limiter.AllowDeviceLogin(ctx, "alice", "198.51.100.99"); err == nil {
		t.Fatal("device bucket must bound guesses across addresses")
	}

	// AllowDeviceToken strictly bounds probes per cookie hash (5/min).
	for i := range 5 {
		if err := limiter.AllowDeviceToken(ctx, "cookie-hash-1"); err != nil {
			t.Fatalf("device token attempt %d: %v", i, err)
		}
	}
	if err := limiter.AllowDeviceToken(ctx, "cookie-hash-1"); err == nil {
		t.Fatal("device token bucket must cap attempts per cookie")
	}
	if err := limiter.AllowDeviceToken(ctx, "cookie-hash-2"); err != nil {
		t.Fatalf("distinct device token was affected: %v", err)
	}
}

func TestLoginLimiterTreatsIPv4MappedAsIPv4(t *testing.T) {
	limiter, ctx := newDeviceLimiterContext(t)
	limiter.SetBlocked([]string{"203.0.113.0/24"})
	if err := limiter.AllowLogin(ctx, "alice", "::ffff:203.0.113.9"); err == nil {
		t.Fatal("IPv4-mapped form bypassed the block list")
	}
	if err := limiter.AllowDeviceLogin(ctx, "alice", "::ffff:203.0.113.9"); err == nil {
		t.Fatal("IPv4-mapped form bypassed the block list with a device")
	}
	// Mapped addresses must not all share one IPv6 /64 bucket.
	for i := range 5 {
		if err := limiter.AllowLogin(ctx, "bob", "::ffff:192.0.2.1"); err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	limiter2 := ratelimit.NewLoginLimiter(60, 100)
	if err := limiter2.AllowLogin(ctx, "bob", "::ffff:192.0.2.2"); err != nil {
		t.Fatalf("another mapped address shared the bucket: %v", err)
	}
}

func TestLoginLimiterIPBucketGroupsIPv6PrefixAndNormalizesIPv4Mapped(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{}, laraveltest.Env(testenv.CacheOnlyEnv(nil)))
	ctx := client.Context()
	limiter := ratelimit.NewLoginLimiter(60, 2)

	// Distinct addresses within one /64 targeting distinct handles must still
	// share the per-source limit so rotating the lower 64 bits cannot bypass it.
	if err := limiter.AllowLogin(ctx, "alice", "2001:db8:1:2::1"); err != nil {
		t.Fatalf("attempt 1 failed: %v", err)
	}
	if err := limiter.AllowLogin(ctx, "bob", "2001:db8:1:2::2"); err != nil {
		t.Fatalf("attempt 2 failed: %v", err)
	}
	var rlErr *domain.RateLimitedError
	if err := limiter.AllowLogin(ctx, "carol", "2001:db8:1:2::abcd"); !errors.As(err, &rlErr) {
		t.Fatalf("same /64 bypassed ip limit: got %v, want RateLimitedError", err)
	}
	// A different /64 remains unaffected.
	if err := limiter.AllowLogin(ctx, "carol", "2001:db8:1:3::1"); err != nil {
		t.Fatalf("separate /64 was limited: %v", err)
	}

	// IPv4-mapped IPv6 and plain IPv4 must share the same per-source bucket.
	if err := limiter.AllowLogin(ctx, "alice", "::ffff:192.0.2.77"); err != nil {
		t.Fatalf("mapped attempt 1 failed: %v", err)
	}
	if err := limiter.AllowLogin(ctx, "bob", "192.0.2.77"); err != nil {
		t.Fatalf("plain attempt 2 failed: %v", err)
	}
	if err := limiter.AllowLogin(ctx, "carol", "[::ffff:192.0.2.77]"); !errors.As(err, &rlErr) {
		t.Fatalf("IPv4-mapped form bypassed ip limit: got %v, want RateLimitedError", err)
	}
}

func TestLoginLimiterBlockListMatchesAlternateAddressForms(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{}, laraveltest.Env(testenv.CacheOnlyEnv(nil)))
	ctx := client.Context()
	limiter := ratelimit.NewLoginLimiter(60, 20)
	limiter.SetBlocked([]string{"::ffff:203.0.113.9", "::ffff:198.51.100.0/120", "[2001:db8:bad::5]"})

	for _, source := range []string{
		"203.0.113.9", "203.0.113.9:1234", " 198.51.100.7 ",
		"2001:db8:bad::5%eth0", "[2001:db8:bad::5]:443",
	} {
		if err := limiter.AllowLogin(ctx, "alice", source); err == nil {
			t.Errorf("blocked source %q was allowed", source)
		}
	}
}

func TestLoginLimiterConcurrentBurstAcrossSharedCache(t *testing.T) {
	sharedPrefix := testenv.NextCachePrefix()
	clientA := laraveltest.New(t, laravel.Options{}, laraveltest.Env(testenv.CacheOnlyEnv(map[string]string{
		"CACHE_PREFIX": sharedPrefix,
	})))
	clientB := clientA
	if testenv.CacheStore() != "memory" && testenv.CacheStore() != "discard" {
		// Non-memory stores (e.g. Redis) are shared across independent app instances.
		clientB = laraveltest.New(t, laravel.Options{}, laraveltest.Env(testenv.CacheOnlyEnv(map[string]string{
			"CACHE_PREFIX": sharedPrefix,
		})))
	}

	limiterA := ratelimit.NewLoginLimiter(60, 5)
	limiterB := ratelimit.NewLoginLimiter(60, 5)
	ctxA := clientA.Context()
	ctxB := clientB.Context()

	const total = 12
	start := make(chan struct{})
	var wg sync.WaitGroup
	var allowed, limited atomic.Int64
	errs := make(chan error, total)

	for i := range total {
		wg.Add(1)
		lim := limiterA
		ctx := ctxA
		if i%2 == 1 {
			lim = limiterB
			ctx = ctxB
		}
		account := fmt.Sprintf("user-%d", i)
		go func() {
			defer wg.Done()
			<-start
			err := lim.AllowLogin(ctx, account, "198.51.100.55")
			if err == nil {
				allowed.Add(1)
				return
			}
			var rlErr *domain.RateLimitedError
			if errors.As(err, &rlErr) {
				limited.Add(1)
				return
			}
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("unexpected limiter error under concurrency: %v", err)
	}
	if allowed.Load() != 5 || limited.Load() != total-5 {
		t.Fatalf("allowed=%d limited=%d, want allowed=5 limited=%d", allowed.Load(), limited.Load(), total-5)
	}

	// Account bucket exhaustion and ClearAccount propagate across shared cache.
	accLimiterA := ratelimit.NewLoginLimiter(2, 100)
	accLimiterB := ratelimit.NewLoginLimiter(2, 100)
	for i := range 2 {
		if err := accLimiterA.AllowLogin(ctxA, "shared-op", fmt.Sprintf("192.0.2.%d", 10+i)); err != nil {
			t.Fatalf("account attempt %d: %v", i, err)
		}
	}
	var rlErr *domain.RateLimitedError
	if err := accLimiterB.AllowLogin(ctxB, "shared-op", "192.0.2.30"); !errors.As(err, &rlErr) {
		t.Fatalf("instance B did not observe exhausted account bucket: got %v", err)
	}
	if err := accLimiterA.ClearAccount(ctxA, "shared-op"); err != nil {
		t.Fatalf("ClearAccount: %v", err)
	}
	if err := accLimiterB.AllowLogin(ctxB, "shared-op", "192.0.2.31"); err != nil {
		t.Fatalf("instance B still limited after ClearAccount: %v", err)
	}
}
