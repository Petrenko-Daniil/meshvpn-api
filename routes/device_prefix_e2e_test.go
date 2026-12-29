package routes_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	"meshvpn.local/admin-api/bootstrap"
	authhandler "meshvpn.local/admin-api/handlers/auth"
	"meshvpn.local/admin-api/internal/adapter/dbstore"
	"meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/testenv"
	"meshvpn.local/admin-api/services"
)

const (
	devNetwork  = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
	devHandle   = "device-owner"
	devPassword = "fake-test-password-123"
)

func newDeviceClient(t *testing.T, extraEnv map[string]string) *laraveltest.Client {
	t.Helper()
	opts, _ := bootstrap.BuildOptions()
	client := laraveltest.New(t, opts, laraveltest.Env(testenv.AppEnv(extraEnv)), laraveltest.RefreshDatabase)
	ctx := client.Context()
	now := time.Now().UTC()
	if err := db.Table("networks").Insert(ctx, db.Values{
		"id": devNetwork, "name": "dev-net", "authority_node": "192.0.2.10:8443",
		"peers_count": 1, "region": "eu-central", "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := services.From(ctx).Auth.CreateOperator(ctx, auth.CreateOperatorInput{
		Handle: devHandle, Password: devPassword, Role: authz.RoleOwner, GrantNetworkID: devNetwork,
	}); err != nil {
		t.Fatal(err)
	}
	return client
}

func loginBody(password string) map[string]string {
	return map[string]string{"networkId": devNetwork, "handle": devHandle, "credential": password}
}

func setCookie(h http.Header, name string) *http.Cookie {
	for _, c := range (&http.Response{Header: h}).Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestLoginIssuesHardenedDeviceCookieStoredOnlyAsHash(t *testing.T) {
	client := newDeviceClient(t, nil)
	res := client.NewBrowser().WithIP("192.0.2.20").PostJSON("/api/v1/auth/login", loginBody(devPassword)).AssertStatus(200)

	c := setCookie(res.Header, authhandler.DeviceCookieName)
	if c == nil {
		t.Fatalf("no device cookie; Set-Cookie=%v", res.Header["Set-Cookie"])
	}
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/api/v1/auth" || c.Domain != "" || c.MaxAge < 24*3600 {
		t.Fatalf("cookie not hardened/long-lived: %+v", c)
	}
	if len(c.Value) < 32 {
		t.Fatalf("cookie value too short: %q", c.Value)
	}
	if strings.Contains(res.Body, c.Value) {
		t.Fatal("device cookie value leaked into the response body")
	}
	client.AssertDatabaseMissing("operator_devices", db.Values{"token_hash": c.Value})
	client.AssertDatabaseHas("operator_devices", db.Values{"token_hash": auth.HashToken(c.Value)})
	client.AssertDatabaseCount("operator_devices", 1)

	// A known browser is not issued another cookie.
	again := client.NewBrowser().WithIP("192.0.2.20").WithCookie(c.Name, c.Value).
		PostJSON("/api/v1/auth/login", loginBody(devPassword)).AssertStatus(200)
	if setCookie(again.Header, c.Name) != nil {
		t.Fatal("known device was issued a second cookie")
	}
	client.AssertDatabaseCount("operator_devices", 1)

	// A failed login issues nothing.
	client.NewBrowser().WithIP("192.0.2.21").PostJSON("/api/v1/auth/login", loginBody("wrong-password-xx")).AssertStatus(401)
	client.AssertDatabaseCount("operator_devices", 1)
}

func TestDeviceCookieSurvivesStrangerLockoutButNeverReplacesPassword(t *testing.T) {
	client := newDeviceClient(t, nil)
	first := client.NewBrowser().WithIP("192.0.2.30").PostJSON("/api/v1/auth/login", loginBody(devPassword)).AssertStatus(200)
	c := setCookie(first.Header, authhandler.DeviceCookieName)

	// Strangers from the same source burn the shared handle/source bucket.
	stranger := client.NewBrowser().WithIP("192.0.2.30")
	locked := false
	for i := 0; i < 10 && !locked; i++ {
		locked = stranger.PostJSON("/api/v1/auth/login", loginBody("guess-guess-guess")).Status == 429
	}
	if !locked {
		t.Fatal("stranger was never rate limited")
	}
	client.NewBrowser().WithIP("192.0.2.30").PostJSON("/api/v1/auth/login", loginBody(devPassword)).AssertStatus(429)

	known := client.NewBrowser().WithIP("192.0.2.30").WithCookie(c.Name, c.Value)
	known.PostJSON("/api/v1/auth/login", loginBody(devPassword)).AssertStatus(200)
	known.PostJSON("/api/v1/auth/login", loginBody("wrong-password-xx")).AssertStatus(401)
	known.PostJSON("/api/v1/auth/login", loginBody("")).AssertStatus(422)
}

func TestBlockedAddressStaysBlockedWithDeviceCookie(t *testing.T) {
	client := newDeviceClient(t, map[string]string{"LOGIN_BLOCKED_ADDRESSES": "203.0.113.0/24"})
	first := client.NewBrowser().WithIP("192.0.2.40").PostJSON("/api/v1/auth/login", loginBody(devPassword)).AssertStatus(200)
	c := setCookie(first.Header, authhandler.DeviceCookieName)

	client.NewBrowser().WithIP("203.0.113.9").WithCookie(c.Name, c.Value).
		PostJSON("/api/v1/auth/login", loginBody(devPassword)).AssertStatus(429)
	client.NewBrowser().WithIP("203.0.113.9").
		PostJSON("/api/v1/auth/login", loginBody(devPassword)).AssertStatus(429)
}

func TestPasswordChangeRevokesDeviceCookieEndToEnd(t *testing.T) {
	client := newDeviceClient(t, nil)
	ctx := client.Context()
	first := client.NewBrowser().WithIP("192.0.2.50").PostJSON("/api/v1/auth/login", loginBody(devPassword)).AssertStatus(200)
	c := setCookie(first.Header, authhandler.DeviceCookieName)

	op, err := dbstore.AuthStore{}.FindOperatorByHandle(ctx, devHandle)
	if err != nil {
		t.Fatal(err)
	}
	if err := services.From(ctx).Auth.ChangePassword(ctx, auth.ChangePasswordInput{
		OperatorID: op.ID, Current: devPassword, New: "another-fake-password-456", RemoteIP: "192.0.2.50",
	}); err != nil {
		t.Fatal(err)
	}
	dev, err := dbstore.AuthStore{}.FindDeviceByTokenHash(ctx, auth.HashToken(c.Value))
	if err != nil || dev.RevokedAt == nil {
		t.Fatalf("device not revoked by password change: %+v, %v", dev, err)
	}
	// The old cookie no longer counts: login with the new password issues a fresh one.
	res := client.NewBrowser().WithIP("192.0.2.50").WithCookie(c.Name, c.Value).
		PostJSON("/api/v1/auth/login", loginBody("another-fake-password-456")).AssertStatus(200)
	if setCookie(res.Header, c.Name) == nil {
		t.Fatal("revoked device was treated as known")
	}
}

func TestSecretPrefixHidesEverythingOutsideWithPlain404(t *testing.T) {
	client := newDeviceClient(t, map[string]string{bootstrap.PathPrefixEnv: "/s3cret-x7"})
	methods := []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}
	paths := []string{"/", "/up", "/api/v1/auth/login", "/api/v1/networks", "/s3cret", "/s3cret-x7x", "/favicon.ico", "/storage/x", "/s3cret-x7/../up"}
	for _, m := range methods {
		for _, p := range paths {
			if p == "/s3cret" {
				continue
			}
			req, _ := http.NewRequest(m, p, nil)
			res := client.NewBrowser().Do(req)
			if res.Status != 404 {
				t.Errorf("%s %s: status %d, want 404", m, p, res.Status)
			}
			if m != "HEAD" && res.Body != "404 page not found\n" {
				t.Errorf("%s %s: body %q", m, p, res.Body)
			}
			for k := range res.Header {
				if k != "Content-Type" && k != "Content-Length" {
					t.Errorf("%s %s: extra header %q", m, p, k)
				}
			}
		}
	}

	// Inside the prefix the API works unchanged and leaks no project name.
	res := client.NewBrowser().WithIP("192.0.2.60").PostJSON("/s3cret-x7/api/v1/auth/login", loginBody(devPassword)).AssertStatus(200)
	assertNoProjectName(t, res.Header, res.Body)
	if c := setCookie(res.Header, authhandler.DeviceCookieName); c == nil || c.Path != "/s3cret-x7/api/v1/auth" {
		t.Fatalf("device cookie missing or not scoped to the prefix: %v", res.Header["Set-Cookie"])
	}
	client.NewBrowser().Get("/s3cret-x7/up").AssertStatus(200)
	bad := client.NewBrowser().PostJSON("/s3cret-x7/api/v1/auth/login", loginBody("wrong-password-xx")).AssertStatus(401)
	assertNoProjectName(t, bad.Header, bad.Body)
	missing := client.NewBrowser().Get("/s3cret-x7/api/v1/nope").AssertStatus(404)
	assertNoProjectName(t, missing.Header, missing.Body)
	var apiErr struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal([]byte(missing.Body), &apiErr); err != nil || apiErr.Code != "not_found" {
		t.Fatalf("inside-prefix 404 changed: %q", missing.Body)
	}
}

func TestWithoutPrefixNothingChanges(t *testing.T) {
	client := newDeviceClient(t, nil)
	client.NewBrowser().Get("/up").AssertStatus(200)
	res := client.NewBrowser().Get("/nope").AssertStatus(404)
	var apiErr struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal([]byte(res.Body), &apiErr); err != nil || apiErr.Code != "not_found" {
		t.Fatalf("default 404 changed: %q", res.Body)
	}
	assertNoProjectName(t, res.Header, res.Body)
}

func assertNoProjectName(t *testing.T, h http.Header, body string) {
	t.Helper()
	var sb strings.Builder
	for k, vs := range h {
		sb.WriteString(k + ": " + strings.Join(vs, ",") + "\n")
	}
	sb.WriteString(body)
	low := strings.ToLower(sb.String())
	for _, bad := range []string{"meshvpn", "mesh vpn", "meshbox", "mesh-vpn", "admin-api"} {
		if strings.Contains(low, bad) {
			t.Errorf("project name %q leaked in:\n%s", bad, sb.String())
		}
	}
}

func TestDeviceRowsPerOperatorAreCapped(t *testing.T) {
	client := newDeviceClient(t, nil)
	// Scripts and private windows never send the cookie back.
	for i := range auth.MaxDevicesPerOperator + 3 {
		client.NewBrowser().WithIP(fmt.Sprintf("192.0.2.%d", 100+i)).
			PostJSON("/api/v1/auth/login", loginBody(devPassword)).AssertStatus(200)
	}
	client.AssertDatabaseCount("operator_devices", auth.MaxDevicesPerOperator)
}

func TestSecretPrefixDisablesDebugEndpointsOutsideIt(t *testing.T) {
	client := newDeviceClient(t, map[string]string{bootstrap.PathPrefixEnv: "/s3cret-x7", "APP_DEBUG": "true"})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// The framework answers its debug reload stream before any middleware.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "/_laravel/reload", nil)
	if err != nil {
		t.Fatal(err)
	}
	res := client.NewBrowser().Do(req)
	if res.Status != 404 || res.Body != "404 page not found\n" {
		t.Fatalf("debug endpoint visible outside the prefix: %d %q", res.Status, res.Body)
	}
}

func TestDeviceCookieSurvivesSharedNATAndIPv6Exhaustion(t *testing.T) {
	client := newDeviceClient(t, map[string]string{
		"LOGIN_RATE_LIMIT_IP_PER_MINUTE": "3",
	})
	first := client.NewBrowser().WithIP("192.0.2.40").
		PostJSON("/api/v1/auth/login", loginBody(devPassword)).AssertStatus(http.StatusOK)
	c := setCookie(first.Header, authhandler.DeviceCookieName)
	if c == nil {
		t.Fatal("expected device cookie on login")
	}

	// Strangers behind the same shared IPv4 NAT and IPv6 /64 exhaust login:ip
	// using arbitrary handles and forged pref cookies.
	for i := range 3 {
		client.NewBrowser().WithIP("198.51.100.44").
			WithCookie(c.Name, fmt.Sprintf("forged-cookie-%d", i)).
			PostJSON("/api/v1/auth/login", map[string]string{
				"networkId":  devNetwork,
				"handle":     fmt.Sprintf("stranger-v4-%d", i),
				"credential": "wrong-password-xx",
			}).AssertStatus(http.StatusUnauthorized)
		client.NewBrowser().WithIP(fmt.Sprintf("2001:db8:cafe:7::%x", i+1)).
			WithCookie(c.Name, fmt.Sprintf("forged-v6-%d", i)).
			PostJSON("/api/v1/auth/login", map[string]string{
				"networkId":  devNetwork,
				"handle":     fmt.Sprintf("stranger-v6-%d", i),
				"credential": "wrong-password-xx",
			}).AssertStatus(http.StatusUnauthorized)
	}

	// Strangers without the real cookie are now rate-limited (429).
	client.NewBrowser().WithIP("198.51.100.44").
		PostJSON("/api/v1/auth/login", loginBody(devPassword)).
		AssertStatus(http.StatusTooManyRequests)
	client.NewBrowser().WithIP("2001:db8:cafe:7::99").
		PostJSON("/api/v1/auth/login", loginBody(devPassword)).
		AssertStatus(http.StatusTooManyRequests)

	// The owner's trusted browser with the valid pref cookie still logs in
	// cleanly from both the flooded IPv4 NAT and the flooded IPv6 /64.
	client.NewBrowser().WithIP("198.51.100.44").WithCookie(c.Name, c.Value).
		PostJSON("/api/v1/auth/login", loginBody(devPassword)).
		AssertStatus(http.StatusOK)
	client.NewBrowser().WithIP("2001:db8:cafe:7::99").WithCookie(c.Name, c.Value).
		PostJSON("/api/v1/auth/login", loginBody(devPassword)).
		AssertStatus(http.StatusOK)
}

func TestLoginStolenDeviceCookieCannotEnumerateHandleAfterIPLimit(t *testing.T) {
	client := newDeviceClient(t, map[string]string{
		"LOGIN_RATE_LIMIT_IP_PER_MINUTE": "3",
	})
	first := client.NewBrowser().WithIP("192.0.2.40").
		PostJSON("/api/v1/auth/login", loginBody(devPassword)).AssertStatus(http.StatusOK)
	c := setCookie(first.Header, authhandler.DeviceCookieName)
	if c == nil {
		t.Fatal("expected device cookie on login")
	}

	// Attacker from 198.51.100.77 exhausts the per-IP limit (3).
	for i := range 3 {
		client.NewBrowser().WithIP("198.51.100.77").
			PostJSON("/api/v1/auth/login", map[string]string{
				"networkId":  devNetwork,
				"handle":     fmt.Sprintf("probe-%d", i),
				"credential": "wrong-password-xx",
			}).AssertStatus(http.StatusUnauthorized)
	}

	// With the stolen pref cookie, probing a wrong handle and probing the real
	// cookie owner's handle produce identical 401 responses (no 401 vs 429 oracle),
	// and the cookie is capped at 5 attempts total across all handles and IPs.
	wrongRes := client.NewBrowser().WithIP("198.51.100.77").WithCookie(c.Name, c.Value).
		PostJSON("/api/v1/auth/login", map[string]string{
			"networkId":  devNetwork,
			"handle":     "not-the-owner",
			"credential": "wrong-password-xx",
		}).AssertStatus(http.StatusUnauthorized)

	ownerRes := client.NewBrowser().WithIP("198.51.100.77").WithCookie(c.Name, c.Value).
		PostJSON("/api/v1/auth/login", loginBody("wrong-password-xx")).
		AssertStatus(http.StatusUnauthorized)

	if wrongRes.Body != ownerRes.Body {
		t.Fatalf("handle enumeration mismatch:\nwrong=%s\nowner=%s", wrongRes.Body, ownerRes.Body)
	}

	for i := range 3 {
		client.NewBrowser().WithIP(fmt.Sprintf("198.51.100.%d", 80+i)).WithCookie(c.Name, c.Value).
			PostJSON("/api/v1/auth/login", map[string]string{
				"networkId":  devNetwork,
				"handle":     fmt.Sprintf("enum-%d", i),
				"credential": "wrong-password-xx",
			}).AssertStatus(http.StatusUnauthorized)
	}

	// 6th attempt with the stolen cookie is rejected with 429 for BOTH wrong
	// and real handles.
	client.NewBrowser().WithIP("198.51.100.90").WithCookie(c.Name, c.Value).
		PostJSON("/api/v1/auth/login", map[string]string{
			"networkId":  devNetwork,
			"handle":     "another-guess",
			"credential": "wrong-password-xx",
		}).AssertStatus(http.StatusTooManyRequests)
	client.NewBrowser().WithIP("198.51.100.91").WithCookie(c.Name, c.Value).
		PostJSON("/api/v1/auth/login", loginBody("wrong-password-xx")).
		AssertStatus(http.StatusTooManyRequests)
}

func TestLoginDefaultAccountRateLimitMatchesOpenAPI(t *testing.T) {
	// Default LOGIN_RATE_LIMIT_ACCOUNT_PER_MINUTE must be 5/min (not 60/min),
	// matching api/openapi.yaml even across distinct source IPs.
	client := newDeviceClient(t, nil)
	for i := range 5 {
		client.NewBrowser().WithIP(fmt.Sprintf("198.51.100.%d", 10+i)).
			PostJSON("/api/v1/auth/login", loginBody("wrong-password-xx")).
			AssertStatus(http.StatusUnauthorized)
	}
	client.NewBrowser().WithIP("198.51.100.99").
		PostJSON("/api/v1/auth/login", loginBody("wrong-password-xx")).
		AssertStatus(http.StatusTooManyRequests)
}

func TestLogoutRevokesOnlyPresentedOwnedDevice(t *testing.T) {
	const prefix = "/logout-test"
	client := newDeviceClient(t, map[string]string{bootstrap.PathPrefixEnv: prefix})
	ctx := client.Context()
	svc := services.From(ctx).Auth
	if _, err := svc.CreateOperator(ctx, auth.CreateOperatorInput{Handle: "second-op", Password: devPassword, Role: authz.RoleOwner, GrantNetworkID: devNetwork}); err != nil {
		t.Fatal(err)
	}
	login := func(handle string) auth.LoginResult {
		res, err := svc.Login(ctx, auth.LoginInput{Handle: handle, NetworkID: devNetwork, Credential: devPassword, RemoteIP: "192.0.2.90"})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	own, sibling, foreign := login(devHandle), login(devHandle), login("second-op")
	logout := func(token, cookie string) {
		res := client.NewBrowser().WithHeader("Authorization", "Bearer "+token).WithCookie("pref", cookie).Post(prefix+"/api/v1/auth/logout", nil).AssertStatus(http.StatusNoContent)
		c := setCookie(res.Header, "pref")
		if c == nil || c.Value != "" || c.Path != prefix+"/api/v1/auth" || c.MaxAge >= 0 || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode {
			t.Fatalf("missing secure cookie deletion: %+v", c)
		}
	}
	logout(own.Token, own.DeviceToken)
	logout(sibling.Token, foreign.DeviceToken)
	for token, revoked := range map[string]bool{own.DeviceToken: true, sibling.DeviceToken: false, foreign.DeviceToken: false} {
		dev, err := dbstore.AuthStore{}.FindDeviceByTokenHash(ctx, auth.HashToken(token))
		if err != nil || (dev.RevokedAt != nil) != revoked {
			t.Fatalf("device revoked=%v, want %v, err=%v", dev.RevokedAt != nil, revoked, err)
		}
	}
}
