package routes_test

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"meshvpn.local/admin-api/internal/adapter/clock"
	"meshvpn.local/admin-api/internal/adapter/dbstore"
	"meshvpn.local/admin-api/internal/adapter/hasher"
	"meshvpn.local/admin-api/internal/adapter/ratelimit"
	domainauth "meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/services"
)

// newAuthServiceWithPolicy mirrors services.New for the auth service so that
// the policy injected by a negative-test fixture also governs domain checks
// (session:revoke-any), not just the router middleware.
func newAuthServiceWithPolicy(pol *authz.Policy) *domainauth.Service {
	return domainauth.NewService(
		dbstore.TxRunner{},
		dbstore.AuthStore{},
		hasher.Bcrypt{},
		ratelimit.NewLoginLimiter(100000, 100000),
		pol,
		clock.LaravelClock{},
		12*time.Hour,
	)
}

// sessionRevokePath builds DELETE /api/v1/auth/sessions/{id}.
func sessionRevokePath(id int64) string {
	return "/api/v1/auth/sessions/" + strconv.FormatInt(id, 10)
}

// sessionIDOf resolves the operator_sessions id behind a "Bearer <token>" value.
func (f *negFixture) sessionIDOf(t *testing.T, bearer string) int64 {
	t.Helper()
	ctx := f.client.Context()
	p, err := services.From(ctx).Auth.AuthenticateToken(ctx, strings.TrimPrefix(bearer, "Bearer "))
	if err != nil {
		t.Fatal(err)
	}
	return p.SessionID
}

// TestNegativeSessionRevokeAuthentication covers requests without a valid bearer token.
func TestNegativeSessionRevokeAuthentication(t *testing.T) {
	f := newNegFixture(t, negOptions{})
	id := f.sessionIDOf(t, f.tokenB)

	cases := []negCase{
		{name: "no auth", method: http.MethodDelete, path: sessionRevokePath(id), want: 401, code: "unauthorized"},
		{name: "malformed bearer", method: http.MethodDelete, path: sessionRevokePath(id), auth: "Bearer not-a-token", want: 401, code: "unauthorized"},
		{name: "non-bearer scheme", method: http.MethodDelete, path: sessionRevokePath(id), auth: "Basic Zm9vOmJhcg==", want: 401, code: "unauthorized"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f.run(t, c)
		})
	}
	// The target session must be untouched by rejected requests.
	f.client.WithHeader("Authorization", f.tokenB).Get("/api/v1/auth/session").AssertStatus(http.StatusOK)
}

// TestNegativeSessionRevokeWithoutRevokeAny: an operator with session:revoke but
// not session:revoke-any may revoke only its own sessions. Foreign and unknown
// session IDs both answer 404.
func TestNegativeSessionRevokeWithoutRevokeAny(t *testing.T) {
	pol := authz.NewPolicy(map[authz.Role][]authz.Permission{
		authz.RoleOwner: {authz.PermSessionRead, authz.PermSessionRevoke},
	})
	f := newNegFixture(t, negOptions{policy: pol})
	foreignID := f.sessionIDOf(t, f.tokenB)

	cases := []negCase{
		{name: "foreign session", method: http.MethodDelete, path: sessionRevokePath(foreignID), auth: f.tokenA, want: 404, code: "not_found"},
		{name: "unknown session", method: http.MethodDelete, path: sessionRevokePath(987654), auth: f.tokenA, want: 404, code: "not_found"},
		{name: "zero id", method: http.MethodDelete, path: sessionRevokePath(0), auth: f.tokenA, want: 422, code: "validation_error"},
		{name: "non-numeric id", method: http.MethodDelete, path: "/api/v1/auth/sessions/abc", auth: f.tokenA, want: 422, code: "validation_error"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f.run(t, c)
		})
	}
	// Foreign session must still be live.
	f.client.WithHeader("Authorization", f.tokenB).Get("/api/v1/auth/session").AssertStatus(http.StatusOK)
}

// TestNegativeSessionRevokeWithoutPermission: a policy lacking session:revoke
// answers 403 for every target, own session included.
func TestNegativeSessionRevokeWithoutPermission(t *testing.T) {
	pol := authz.NewPolicy(map[authz.Role][]authz.Permission{
		authz.RoleOwner: {authz.PermSessionRead},
	})
	f := newNegFixture(t, negOptions{policy: pol})
	ownID := f.sessionIDOf(t, f.tokenA)

	f.run(t, negCase{name: "own session without session:revoke", method: http.MethodDelete, path: sessionRevokePath(ownID), auth: f.tokenA, want: 403, code: "forbidden"})
	f.client.WithHeader("Authorization", f.tokenA).Get("/api/v1/auth/session").AssertStatus(http.StatusOK)
}

// TestNegativeSessionRevokeCrossNetworkBlockedAndSameNetworkAdminAllowed:
// an owner on netA cannot revoke a session on netB (returns 404, tokenB stays
// live), while revoking another operator's session on shared netA succeeds,
// rejects replay, and answers 409 on repeat revoke.
func TestNegativeSessionRevokeAdminAnyAndReplay(t *testing.T) {
	f := newNegFixture(t, negOptions{})
	bID := f.sessionIDOf(t, f.tokenB)

	// Cross-network IDOR check: operator A (netA only) cannot revoke operator B's netB session.
	f.run(t, negCase{name: "cross-network foreign session is not_found", method: http.MethodDelete, path: sessionRevokePath(bID), auth: f.tokenA, want: 404, code: "not_found"})
	f.client.WithHeader("Authorization", f.tokenB).Get("/api/v1/auth/session").AssertStatus(http.StatusOK)

	// Same-network operator session can be revoked by netA owner.
	ctx := f.client.Context()
	if _, err := services.From(ctx).Auth.CreateOperator(ctx, domainauth.CreateOperatorInput{
		Handle:         "neg-owner-a2",
		Password:       "fake-test-password-123",
		Role:           authz.RoleOwner,
		GrantNetworkID: f.netA,
	}); err != nil {
		t.Fatal(err)
	}
	resA2, err := services.From(ctx).Auth.Login(ctx, domainauth.LoginInput{
		NetworkID:  f.netA,
		Handle:     "neg-owner-a2",
		Credential: "fake-test-password-123",
		RemoteIP:   "192.0.2.16",
	})
	if err != nil {
		t.Fatal(err)
	}
	tokA2 := "Bearer " + resA2.Token
	a2ID := f.sessionIDOf(t, tokA2)

	f.run(t, negCase{name: "admin revokes same-network session", method: http.MethodDelete, path: sessionRevokePath(a2ID), auth: f.tokenA, want: 204})
	f.client.WithHeader("Authorization", tokA2).Get("/api/v1/auth/session").AssertStatus(http.StatusUnauthorized)
	f.run(t, negCase{name: "repeat revoke is conflict", method: http.MethodDelete, path: sessionRevokePath(a2ID), auth: f.tokenA, want: 409, code: "conflict"})
	// The admin's own session is unaffected.
	f.client.WithHeader("Authorization", f.tokenA).Get("/api/v1/auth/session").AssertStatus(http.StatusOK)
}

// TestNegativeSessionRevokeRateLimit: the revoke bucket allows 30 requests per
// minute per operator; the 31st is refused with 429 before reaching the service.
func TestNegativeSessionRevokeRateLimit(t *testing.T) {
	f := newNegFixture(t, negOptions{})
	for i := 0; i < 30; i++ {
		f.run(t, negCase{name: "within limit", method: http.MethodDelete, path: sessionRevokePath(987654), auth: f.tokenA, want: 404})
	}
	f.run(t, negCase{name: "over limit", method: http.MethodDelete, path: sessionRevokePath(987654), auth: f.tokenA, want: 429, code: "rate_limited"})
}
