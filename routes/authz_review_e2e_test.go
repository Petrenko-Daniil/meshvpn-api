package routes_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	"meshvpn.local/admin-api/bootstrap"
	"meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/testenv"
	"meshvpn.local/admin-api/services"
)

// TestAuthzReviewLoginSpoofedXForwardedForIgnored verifies that untrusted
// X-Forwarded-For headers cannot bypass the per-IP login rate limit or the
// blocked-address list.
func TestAuthzReviewLoginSpoofedXForwardedForIgnored(t *testing.T) {
	client := newDeviceClient(t, map[string]string{
		"LOGIN_RATE_LIMIT_ACCOUNT_PER_MINUTE": "100",
		"LOGIN_RATE_LIMIT_IP_PER_MINUTE":      "3",
		"LOGIN_BLOCKED_ADDRESSES":             "203.0.113.0/24",
	})

	// Blocked peer cannot bypass blocklist by spoofing X-Forwarded-For.
	client.NewBrowser().
		WithIP("203.0.113.15").
		WithHeader("X-Forwarded-For", "198.51.100.1").
		PostJSON("/api/v1/auth/login", loginBody(devPassword)).
		AssertStatus(http.StatusTooManyRequests)

	// Unblocked peer cannot bypass per-IP rate limit by rotating X-Forwarded-For.
	for i := range 3 {
		client.NewBrowser().
			WithIP("192.0.2.80").
			WithHeader("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i+10)).
			PostJSON("/api/v1/auth/login", map[string]string{
				"networkId":  devNetwork,
				"handle":     fmt.Sprintf("unknown-user-%d", i),
				"credential": "wrong-password-000",
			}).
			AssertStatus(http.StatusUnauthorized)
	}
	res := client.NewBrowser().
		WithIP("192.0.2.80").
		WithHeader("X-Forwarded-For", "198.51.100.99").
		PostJSON("/api/v1/auth/login", loginBody(devPassword))
	res.AssertStatus(http.StatusTooManyRequests)
	if res.Header.Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429 response")
	}
}

// TestAuthzReviewLoginHandleCaseWhitespaceAndUnicode verifies that case and
// whitespace variations share the account rate-limit bucket, and that case,
// zero-width, and Unicode homoglyph variants cannot authenticate as the target.
func TestAuthzReviewLoginHandleCaseWhitespaceAndUnicode(t *testing.T) {
	t.Run("case and unicode variants cannot authenticate", func(t *testing.T) {
		client := newDeviceClient(t, map[string]string{
			"LOGIN_RATE_LIMIT_ACCOUNT_PER_MINUTE": "100",
			"LOGIN_RATE_LIMIT_IP_PER_MINUTE":      "100",
		})
		nonExact := []string{
			strings.ToUpper(devHandle),
			"Device-Owner",
			devHandle + "\u200b",       // zero-width space
			"d\u0435vice-owner",        // Cyrillic 'е' (U+0435)
			"device\u00a0owner",        // NBSP in middle
			"\xef\xbd\x84evice-owner",  // fullwidth 'ｄ'
			devHandle + "\u0301",       // combining acute accent
			devHandle + " extra-chars", // trailing garbage
		}
		for i, h := range nonExact {
			client.NewBrowser().
				WithIP(fmt.Sprintf("192.0.2.%d", 10+i)).
				PostJSON("/api/v1/auth/login", map[string]string{
					"networkId":  devNetwork,
					"handle":     h,
					"credential": devPassword,
				}).
				AssertStatus(http.StatusUnauthorized)
		}
	})

	t.Run("case and whitespace variants share account bucket", func(t *testing.T) {
		client := newDeviceClient(t, map[string]string{
			"LOGIN_RATE_LIMIT_ACCOUNT_PER_MINUTE": "3",
			"LOGIN_RATE_LIMIT_IP_PER_MINUTE":      "100",
		})
		// Using distinct IPs avoids the per-(account, IP) pair limit so we
		// exercise the shared per-account bucket specifically.
		variants := []string{
			strings.ToUpper(devHandle),
			" " + devHandle + " ",
			"\t" + strings.ToUpper(devHandle) + "\n",
		}
		for i, h := range variants {
			client.NewBrowser().
				WithIP(fmt.Sprintf("198.51.100.%d", 10+i)).
				PostJSON("/api/v1/auth/login", map[string]string{
					"networkId":  devNetwork,
					"handle":     h,
					"credential": "wrong-password-000",
				}).
				AssertStatus(http.StatusUnauthorized)
		}
		// The 4th attempt on the canonical handle from a fresh IP is now locked out.
		client.NewBrowser().
			WithIP("198.51.100.99").
			PostJSON("/api/v1/auth/login", loginBody(devPassword)).
			AssertStatus(http.StatusTooManyRequests)
	})
}

// TestAuthzReviewLoginUserEnumerationUniformResponse checks that unknown handle,
// wrong password, disabled operator, and ungranted network all return an
// identical 401 ApiError payload and no device cookie.
func TestAuthzReviewLoginUserEnumerationUniformResponse(t *testing.T) {
	client := newDeviceClient(t, map[string]string{
		"LOGIN_RATE_LIMIT_ACCOUNT_PER_MINUTE": "100",
		"LOGIN_RATE_LIMIT_IP_PER_MINUTE":      "100",
	})
	ctx := client.Context()

	if _, err := services.From(ctx).Auth.CreateOperator(ctx, auth.CreateOperatorInput{
		Handle:         "disabled-op",
		Password:       devPassword,
		Role:           authz.RoleOwner,
		GrantNetworkID: devNetwork,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := services.From(ctx).Auth.DisableOperator(ctx, "disabled-op"); err != nil {
		t.Fatal(err)
	}

	otherNet := strings.Repeat("12", 32)
	bodies := make([]string, 0, 4)
	cases := []map[string]string{
		{"networkId": devNetwork, "handle": "no-such-operator", "credential": devPassword},
		{"networkId": devNetwork, "handle": devHandle, "credential": "wrong-password-000"},
		{"networkId": devNetwork, "handle": "disabled-op", "credential": devPassword},
		{"networkId": otherNet, "handle": devHandle, "credential": devPassword},
	}
	for i, payload := range cases {
		res := client.NewBrowser().
			WithIP(fmt.Sprintf("192.0.2.%d", 150+i)).
			PostJSON("/api/v1/auth/login", payload)
		res.AssertStatus(http.StatusUnauthorized)
		if setCookie(res.Header, "pref") != nil {
			t.Fatalf("case %d unexpectedly set device cookie", i)
		}
		bodies = append(bodies, res.Body)
	}
	for i := 1; i < len(bodies); i++ {
		if bodies[i] != bodies[0] {
			t.Fatalf("enumeration response mismatch at case %d:\ngot:  %s\nwant: %s", i, bodies[i], bodies[0])
		}
	}
}

// TestAuthzReviewSessionRevokedWhenNetworkGrantRemoved verifies that removing
// an operator's network grant immediately invalidates sessions bound to that
// network.
func TestAuthzReviewSessionRevokedWhenNetworkGrantRemoved(t *testing.T) {
	f := newNegFixture(t, negOptions{})
	f.client.WithHeader("Authorization", f.tokenA).Get("/api/v1/auth/session").AssertStatus(http.StatusOK)

	if _, err := db.Exec(f.client.Context(), "delete from operator_network_grants where network_id = ?", f.netA); err != nil {
		t.Fatal(err)
	}

	f.run(t, negCase{name: "session after grant removal", method: http.MethodGet, path: "/api/v1/auth/session", auth: f.tokenA, want: 401, code: "unauthorized"})
	f.run(t, negCase{name: "networks after grant removal", method: http.MethodGet, path: "/api/v1/networks", auth: f.tokenA, want: 401, code: "unauthorized"})
}

// TestAuthzReviewTenantIsolationAndBodyIDRejection checks network isolation on
// GET /networks, cross-network object IDs on user/device endpoints, and
// rejection of injected ID fields in JSON bodies.
func TestAuthzReviewTenantIsolationAndBodyIDRejection(t *testing.T) {
	f := newNegFixture(t, negOptions{})

	// GET /networks must list only the caller's granted network.
	bodyA := f.client.WithHeader("Authorization", f.tokenA).Get("/api/v1/networks").AssertStatus(http.StatusOK).Body
	var netsA struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(bodyA), &netsA); err != nil {
		t.Fatal(err)
	}
	if len(netsA.Items) != 1 || netsA.Items[0].ID != f.netA {
		t.Fatalf("operator A saw unexpected networks: %+v", netsA.Items)
	}

	cases := []negCase{
		// Cross-network user/device object isolation.
		{name: "users update user of other network", method: http.MethodPatch, path: "/api/v1/networks/" + f.netA + "/users/" + f.userB, auth: f.tokenA, ctype: jsonCType, body: []byte(`{"status":"suspended"}`), want: 404, code: "not_found"},
		{name: "users revoke user of other network", method: http.MethodDelete, path: "/api/v1/networks/" + f.netA + "/users/" + f.userB, auth: f.tokenA, want: 404, code: "not_found"},
		{name: "devices index for user of other network", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/users/" + f.userB + "/devices", auth: f.tokenA, want: 404, code: "not_found"},
		{name: "devices create for user of other network", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/users/" + f.userB + "/devices", auth: f.tokenA, ctype: jsonCType, body: []byte(`{"kind":"linux","label":"box","manual":true}`), want: 404, code: "not_found"},

		// Injected IDs in JSON bodies must be rejected before handlers/services.
		{name: "users create rejects networkId in body", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/users", auth: f.tokenA, ctype: jsonCType, body: []byte(`{"displayName":"alice","networkId":"` + f.netB + `"}`), want: 422, code: "validation_error"},
		{name: "users create rejects id in body", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/users", auth: f.tokenA, ctype: jsonCType, body: []byte(`{"displayName":"alice","id":"` + f.userB + `"}`), want: 422, code: "validation_error"},
		{name: "users update rejects userId in body", method: http.MethodPatch, path: "/api/v1/networks/" + f.netA + "/users/" + f.userA, auth: f.tokenA, ctype: jsonCType, body: []byte(`{"status":"suspended","userId":"` + f.userB + `"}`), want: 422, code: "validation_error"},
		{name: "devices create rejects userId in body", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/users/" + f.userA + "/devices", auth: f.tokenA, ctype: jsonCType, body: []byte(`{"kind":"linux","label":"box","manual":true,"userId":"` + f.userB + `"}`), want: 422, code: "validation_error"},
		{name: "seats create rejects networkId in body", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats", auth: f.tokenA, ctype: jsonCType, body: seatBody(`,"networkId":"` + f.netB + `"`), want: 422, code: "validation_error"},
		{name: "seats create rejects resourceId in body", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats", auth: f.tokenA, ctype: jsonCType, body: seatBody(`,"resourceId":"` + f.resB + `"`), want: 422, code: "validation_error"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f.run(t, c)
		})
	}
	if n := f.submits.Load(); n != 0 {
		t.Fatalf("rejected requests reached submission %d time(s)", n)
	}
}

// TestAuthzReviewBroadcastingAuthChannelAuthorizationAndRateLimit verifies
// private channel authorization (own network allowed, foreign/non-private/extra
// segments rejected) and the 60/min per-operator rate limit on
// POST /api/v1/broadcasting/auth.
func TestAuthzReviewBroadcastingAuthChannelAuthorizationAndRateLimit(t *testing.T) {
	opts, _ := bootstrap.BuildOptions()
	client := laraveltest.New(t, opts, laraveltest.Env(testenv.AppEnv(map[string]string{
		"BROADCAST_CONNECTION": "reverb",
		"REVERB_APP_ID":        "testapp",
		"REVERB_APP_KEY":       "testkey",
		"REVERB_APP_SECRET":    "fake-test-secret",
		"REVERB_HOST":          "127.0.0.1",
		"REVERB_PORT":          "18280",
		"REVERB_SCHEME":        "http",
	})), laraveltest.RefreshDatabase)

	ctx := client.Context()
	now := time.Now().UTC()
	netA := strings.Repeat("aa", 32)
	netB := strings.Repeat("bb", 32)
	for _, id := range []string{netA, netB} {
		if err := db.Table("networks").Insert(ctx, db.Values{
			"id": id, "name": "net-" + id[:4], "authority_node": "192.0.2.10:8443",
			"peers_count": 1, "region": "eu-central", "created_at": now, "updated_at": now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	login := func(handle, netID string) string {
		if _, err := services.From(ctx).Auth.CreateOperator(ctx, auth.CreateOperatorInput{
			Handle: handle, Password: devPassword, Role: authz.RoleOwner, GrantNetworkID: netID,
		}); err != nil {
			t.Fatal(err)
		}
		res, err := services.From(ctx).Auth.Login(ctx, auth.LoginInput{
			NetworkID: netID, Handle: handle, Credential: devPassword, RemoteIP: "192.0.2.9",
		})
		if err != nil {
			t.Fatal(err)
		}
		return "Bearer " + res.Token
	}
	tokA := login("bcast-owner-a", netA)
	tokB := login("bcast-owner-b", netB)

	// Forbidden channel names and foreign networks must be refused (403).
	forbidden := []string{
		"private-networks." + netB,
		"presence-networks." + netA,
		"networks." + netA,
		"private-encrypted-networks." + netA,
		"private-networks." + netA + ".extra",
		"private-other." + netA,
	}
	spent := 0
	for _, ch := range forbidden {
		spent++
		client.WithHeader("Authorization", tokA).
			PostBody("/api/v1/broadcasting/auth", "application/x-www-form-urlencoded",
				[]byte("socket_id=1.1&channel_name="+ch)).
			AssertStatus(http.StatusForbidden)
	}

	// The framework accepts up to 200 bytes, but storage is limited to 64.
	spent++
	client.WithHeader("Authorization", tokA).PostJSON("/api/v1/broadcasting/auth", map[string]string{
		"socket_id":    strings.Repeat("1", 63) + ".1",
		"channel_name": "private-networks." + netA,
	}).AssertStatus(http.StatusBadRequest)
	client.AssertDatabaseCount("operator_realtime_leases", 0)

	// Own network private channel succeeds (both form and JSON) and returns a signed grant.
	spent++
	okRes := client.WithHeader("Authorization", tokA).
		PostJSON("/api/v1/broadcasting/auth", map[string]string{
			"socket_id":    "12.34",
			"channel_name": "private-networks." + netA,
		}).
		AssertStatus(http.StatusOK)
	var grant struct {
		Auth string `json:"auth"`
	}
	if err := json.Unmarshal([]byte(okRes.Body), &grant); err != nil || !strings.HasPrefix(grant.Auth, "testkey:") {
		t.Fatalf("unexpected broadcast grant: %q err=%v", okRes.Body, err)
	}
	if cc := okRes.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("expected Cache-Control no-store, got %q", cc)
	}

	// Exhaust remaining requests of the 60/min bucket; the 61st must return 429.
	for ; spent < 60; spent++ {
		client.WithHeader("Authorization", tokA).
			PostJSON("/api/v1/broadcasting/auth", map[string]string{
				"socket_id":    "12.34",
				"channel_name": "private-networks." + netA,
			}).
			AssertStatus(http.StatusOK)
	}
	over := client.WithHeader("Authorization", tokA).
		PostJSON("/api/v1/broadcasting/auth", map[string]string{
			"socket_id":    "12.34",
			"channel_name": "private-networks." + netA,
		}).
		AssertStatus(http.StatusTooManyRequests)
	if over.Header.Get("Retry-After") == "" {
		t.Fatal("expected Retry-After on 429 broadcast auth response")
	}

	// Operator B's bucket is independent.
	client.WithHeader("Authorization", tokB).
		PostJSON("/api/v1/broadcasting/auth", map[string]string{
			"socket_id":    "12.34",
			"channel_name": "private-networks." + netB,
		}).
		AssertStatus(http.StatusOK)
}

// TestAuthzReviewMutationRouteRateLimits verifies that users:mutate,
// devices:mutate, and seats:mutate each enforce 60 requests/min per operator.
func TestAuthzReviewMutationRouteRateLimits(t *testing.T) {
	f := newNegFixture(t, negOptions{})
	paths := []struct {
		name string
		path string
	}{
		{"users:mutate", "/api/v1/networks/" + f.netA + "/users"},
		{"devices:mutate", "/api/v1/networks/" + f.netA + "/users/" + f.userA + "/devices"},
		{"seats:mutate", "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats"},
	}
	for _, p := range paths {
		t.Run(p.name, func(t *testing.T) {
			for range 60 {
				f.run(t, negCase{
					name: "within limit", method: http.MethodPost, path: p.path,
					auth: f.tokenA, ctype: jsonCType, body: []byte(`{}`), want: 422, code: "validation_error",
				})
			}
			f.run(t, negCase{
				name: "over limit", method: http.MethodPost, path: p.path,
				auth: f.tokenA, ctype: jsonCType, body: []byte(`{}`), want: 429, code: "rate_limited",
			})
		})
	}
}

// TestAuthzReviewUnauthenticatedBearerFloodRateLimited verifies that forged
// Bearer tokens on protected routes hit a per-IP failed-authentication limit
// and revoked tokens hit a per-token limit without EVER locking out a valid
// Bearer credential from the same source IP.
func TestAuthzReviewUnauthenticatedBearerFloodRateLimited(t *testing.T) {
	f := newNegFixture(t, negOptions{})
	for i := range 30 {
		f.client.NewBrowser().
			WithIP("198.51.100.88").
			WithHeader("Authorization", fmt.Sprintf("Bearer forged-%d", i)).
			Get("/api/v1/networks").
			AssertStatus(http.StatusUnauthorized)
	}
	over := f.client.NewBrowser().
		WithIP("198.51.100.88").
		WithHeader("Authorization", "Bearer forged-31").
		Get("/api/v1/networks")
	over.AssertStatus(http.StatusTooManyRequests)
	if over.Header.Get("Retry-After") == "" {
		t.Fatal("expected Retry-After on 429 failed-auth response")
	}

	// Valid credential from the EXACT SAME flooded IP must never be locked out.
	f.client.NewBrowser().
		WithIP("198.51.100.88").
		WithHeader("Authorization", f.tokenA).
		Get("/api/v1/networks").
		AssertStatus(http.StatusOK)
	f.client.NewBrowser().
		WithIP("198.51.100.88").
		WithHeader("Authorization", f.tokenA).
		Get("/api/v1/auth/session").
		AssertStatus(http.StatusOK)

	// A revoked (formerly valid, server-signed) token is throttled per token
	// hash without locking out another valid token from the same IP.
	ctx := f.client.Context()
	revokedRes, err := services.From(ctx).Auth.Login(ctx, auth.LoginInput{
		NetworkID: f.netA, Handle: "neg-owner-a", Credential: "fake-test-password-123", RemoteIP: "198.51.100.88",
	})
	if err != nil {
		t.Fatal(err)
	}
	f.client.NewBrowser().
		WithIP("198.51.100.88").
		WithHeader("Authorization", "Bearer "+revokedRes.Token).
		Post("/api/v1/auth/logout", nil).
		AssertStatus(http.StatusNoContent)
	for range 5 {
		f.client.NewBrowser().
			WithIP("198.51.100.88").
			WithHeader("Authorization", "Bearer "+revokedRes.Token).
			Get("/api/v1/networks").
			AssertStatus(http.StatusUnauthorized)
	}
	f.client.NewBrowser().
		WithIP("198.51.100.88").
		WithHeader("Authorization", "Bearer "+revokedRes.Token).
		Get("/api/v1/networks").
		AssertStatus(http.StatusTooManyRequests)
	f.client.NewBrowser().
		WithIP("198.51.100.88").
		WithHeader("Authorization", f.tokenA).
		Get("/api/v1/networks").
		AssertStatus(http.StatusOK)

	// Another source IP is not affected by the forged-token flood.
	f.client.NewBrowser().
		WithIP("198.51.100.89").
		WithHeader("Authorization", "Bearer forged-other").
		Get("/api/v1/networks").
		AssertStatus(http.StatusUnauthorized)
}

// TestAuthzReviewReadLogoutAndHealthRateLimits verifies that authenticated read
// routes, POST /auth/logout, and GET /up all enforce rate limits.
func TestAuthzReviewReadLogoutAndHealthRateLimits(t *testing.T) {
	f := newNegFixture(t, negOptions{})

	// The 120/min token bucket replenishes every 500 ms, even during a slow race build.
	f.client.Freeze()
	readBuckets := []struct {
		name string
		path string
	}{
		{"fleet:read", "/api/v1/networks/" + f.netA + "/fleet/summary"},
		{"users:read", "/api/v1/networks/" + f.netA + "/users"},
		{"seats:read", "/api/v1/networks/" + f.netA + "/resources"},
		{"auth:session:read", "/api/v1/auth/session"},
	}
	for _, b := range readBuckets {
		t.Run(b.name, func(t *testing.T) {
			for range 120 {
				f.run(t, negCase{name: "within read limit", method: http.MethodGet, path: b.path, auth: f.tokenA, want: 200})
			}
			f.run(t, negCase{name: "over read limit", method: http.MethodGet, path: b.path, auth: f.tokenA, want: 429, code: "rate_limited"})
		})
	}

	t.Run("auth:logout", func(t *testing.T) {
		ctx := f.client.Context()
		authSvc := services.From(ctx).Auth
		for i := range 30 {
			res, err := authSvc.Login(ctx, auth.LoginInput{
				NetworkID: f.netA, Handle: "neg-owner-a", Credential: "fake-test-password-123", RemoteIP: fmt.Sprintf("192.0.2.%d", 10+i),
			})
			if err != nil {
				t.Fatal(err)
			}
			f.run(t, negCase{name: "within logout limit", method: http.MethodPost, path: "/api/v1/auth/logout", auth: "Bearer " + res.Token, want: 204})
		}
		res, err := authSvc.Login(ctx, auth.LoginInput{
			NetworkID: f.netA, Handle: "neg-owner-a", Credential: "fake-test-password-123", RemoteIP: "192.0.2.99",
		})
		if err != nil {
			t.Fatal(err)
		}
		f.run(t, negCase{name: "over logout limit", method: http.MethodPost, path: "/api/v1/auth/logout", auth: "Bearer " + res.Token, want: 429, code: "rate_limited"})
	})

	t.Run("health:read", func(_ *testing.T) {
		for range 120 {
			f.client.NewBrowser().WithIP("198.51.100.77").Get("/up").AssertStatus(http.StatusOK)
		}
		f.client.NewBrowser().WithIP("198.51.100.77").Get("/up").AssertStatus(http.StatusTooManyRequests)
		f.client.Travel(500 * time.Millisecond)
		f.client.NewBrowser().WithIP("198.51.100.77").Get("/up").AssertStatus(http.StatusOK)
		f.client.NewBrowser().WithIP("198.51.100.77").Get("/up").AssertStatus(http.StatusTooManyRequests)
	})
}
