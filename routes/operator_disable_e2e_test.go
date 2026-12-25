package routes_test

import (
	"net/http"
	"testing"
	"time"

	"go.laravel.com/db"

	authhandler "meshvpn.local/admin-api/handlers/auth"
	"meshvpn.local/admin-api/internal/adapter/dbstore"
	"meshvpn.local/admin-api/internal/domain/auth"
)

func TestOperatorDisableCommandRevokesDeviceRecords(t *testing.T) {
	client := newDeviceClient(t, nil)
	ctx := client.Context()
	first := client.NewBrowser().WithIP("192.0.2.70").PostJSON("/api/v1/auth/login", loginBody(devPassword)).AssertStatus(200)
	c := setCookie(first.Header, authhandler.DeviceCookieName)

	client.Command("operator:disable --handle=" + devHandle).AssertSuccessful()

	dev, err := dbstore.AuthStore{}.FindDeviceByTokenHash(ctx, auth.HashToken(c.Value))
	if err != nil || dev.RevokedAt == nil {
		t.Fatalf("device not revoked by disable: %+v, %v", dev, err)
	}
	client.AssertDatabaseHas("audit_logs", db.Values{"action": "operator.disabled"})
	op, err := dbstore.AuthStore{}.FindOperatorByHandle(ctx, devHandle)
	if err != nil {
		t.Fatal(err)
	}
	if sessions, err := (dbstore.AuthStore{}).ListActiveOperatorSessions(ctx, op.ID, time.Now(), 10); err != nil || len(sessions) != 0 {
		t.Fatalf("disable left active sessions: %+v, %v", sessions, err)
	}
	client.NewBrowser().WithIP("192.0.2.70").WithCookie(c.Name, c.Value).
		PostJSON("/api/v1/auth/login", loginBody(devPassword)).AssertStatus(401)

	// Re-enabling the account must not bring the old browser or session back.
	if _, err := db.Exec(ctx, "update operators set disabled_at = null"); err != nil {
		t.Fatal(err)
	}
	if sessions, err := (dbstore.AuthStore{}).ListActiveOperatorSessions(ctx, op.ID, time.Now(), 10); err != nil || len(sessions) != 0 {
		t.Fatalf("re-enable revived sessions: %+v, %v", sessions, err)
	}
	res := client.NewBrowser().WithIP("192.0.2.71").WithCookie(c.Name, c.Value).
		PostJSON("/api/v1/auth/login", loginBody(devPassword)).AssertStatus(200)
	if setCookie(res.Header, c.Name) == nil {
		t.Fatal("revoked device was treated as known")
	}
}

// A UI on another origin gets no credentialed CORS, so its browser neither
// stores nor sends the device cookie. See README, "Access hardening".
func TestCrossOriginResponsesNeverAllowCredentials(t *testing.T) {
	client := newDeviceClient(t, nil)
	other := client.NewBrowser().WithHeader("Origin", "https://ui.example.com")
	res := other.PostJSON("/api/v1/auth/login", loginBody(devPassword)).AssertStatus(200)
	preflightReq, err := http.NewRequest(http.MethodOptions, "/api/v1/auth/login", nil)
	if err != nil {
		t.Fatal(err)
	}
	preflightReq.Header.Set("Access-Control-Request-Method", "POST")
	preflight := other.Do(preflightReq)
	for _, h := range []http.Header{res.Header, preflight.Header} {
		if got := h.Get("Access-Control-Allow-Credentials"); got != "" {
			t.Fatalf("Access-Control-Allow-Credentials = %q", got)
		}
	}

	// GET /up allows non-credentialed cross-origin health checks from the SPA.
	upRes := other.Get("/up").AssertStatus(http.StatusOK)
	if got := upRes.Header.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("GET /up Access-Control-Allow-Origin = %q, want *", got)
	}
	if got := upRes.Header.Get("Access-Control-Allow-Credentials"); got != "" {
		t.Fatalf("GET /up Access-Control-Allow-Credentials = %q, want empty", got)
	}

	// With ACCESS_PATH_PREFIX, unprefixed /up still returns plain 404 without CORS headers.
	prefixed := newDeviceClient(t, map[string]string{"ACCESS_PATH_PREFIX": "/q7f3k9"})
	unprefixedUp := prefixed.NewBrowser().WithHeader("Origin", "https://ui.example.com").Get("/up")
	unprefixedUp.AssertStatus(http.StatusNotFound)
	if got := unprefixedUp.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("unprefixed /up leaked Access-Control-Allow-Origin = %q", got)
	}
	prefixedUp := prefixed.NewBrowser().WithHeader("Origin", "https://ui.example.com").Get("/q7f3k9/up")
	prefixedUp.AssertStatus(http.StatusOK)
	if got := prefixedUp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("prefixed /up Access-Control-Allow-Origin = %q, want *", got)
	}
}
