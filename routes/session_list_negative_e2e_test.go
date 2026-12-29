package routes_test

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"meshvpn.local/admin-api/internal/adapter/dbstore"
	domainauth "meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/services"
)

const sessionsListPath = "/api/v1/auth/sessions"

// operatorIDOf resolves the operator id behind a "Bearer <token>" value.
func (f *negFixture) operatorIDOf(t *testing.T, bearer string) int64 {
	t.Helper()
	ctx := f.client.Context()
	p, err := services.From(ctx).Auth.AuthenticateToken(ctx, strings.TrimPrefix(bearer, "Bearer "))
	if err != nil {
		t.Fatal(err)
	}
	return p.Subject.OperatorID
}

// listedSession mirrors the public fields of one GET /auth/sessions entry.
type listedSession struct {
	ID         int64   `json:"id"`
	OperatorID int64   `json:"operatorId"`
	NetworkID  string  `json:"networkId"`
	Current    bool    `json:"current"`
	CreatedIP  *string `json:"createdIp"`
}

func decodeSessionList(t *testing.T, body string) []listedSession {
	t.Helper()
	var items []listedSession
	if err := json.Unmarshal([]byte(body), &items); err != nil {
		t.Fatalf("decode session list: %v (body %s)", err, body)
	}
	return items
}

// TestNegativeSessionListAuthentication covers requests without a valid bearer token.
func TestNegativeSessionListAuthentication(t *testing.T) {
	f := newNegFixture(t, negOptions{})

	cases := []negCase{
		{name: "no auth", method: http.MethodGet, path: sessionsListPath, want: 401, code: "unauthorized"},
		{name: "malformed bearer", method: http.MethodGet, path: sessionsListPath, auth: "Bearer not-a-token", want: 401, code: "unauthorized"},
		{name: "non-bearer scheme", method: http.MethodGet, path: sessionsListPath, auth: "Basic Zm9vOmJhcg==", want: 401, code: "unauthorized"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f.run(t, c)
		})
	}
}

// TestNegativeSessionListWithoutSessionRead: a policy lacking session:read
// answers 403 even for the caller's own sessions.
func TestNegativeSessionListWithoutSessionRead(t *testing.T) {
	pol := authz.NewPolicy(map[authz.Role][]authz.Permission{
		authz.RoleOwner: {authz.PermSessionRevoke, authz.PermSessionRevokeAny},
	})
	f := newNegFixture(t, negOptions{policy: pol})

	f.run(t, negCase{name: "own sessions without session:read", method: http.MethodGet, path: sessionsListPath, auth: f.tokenA, want: 403, code: "forbidden"})
}

// TestNegativeSessionListForeignWithoutRevokeAny: without session:revoke-any a
// foreign operator id answers 404 so operator ids cannot be probed, while the
// caller's own listing keeps working.
func TestNegativeSessionListForeignWithoutRevokeAny(t *testing.T) {
	pol := authz.NewPolicy(map[authz.Role][]authz.Permission{
		authz.RoleOwner: {authz.PermSessionRead, authz.PermSessionRevoke},
	})
	f := newNegFixture(t, negOptions{policy: pol})
	foreignOp := strconv.FormatInt(f.operatorIDOf(t, f.tokenB), 10)

	f.run(t, negCase{name: "foreign operator without revoke-any", method: http.MethodGet, path: sessionsListPath + "?operatorId=" + foreignOp, auth: f.tokenA, want: 404, code: "not_found"})
	f.run(t, negCase{name: "own operator id is allowed", method: http.MethodGet, path: sessionsListPath + "?operatorId=" + strconv.FormatInt(f.operatorIDOf(t, f.tokenA), 10), auth: f.tokenA, want: 200})
}

// TestNegativeSessionListBadParameters covers malformed query parameters.
func TestNegativeSessionListBadParameters(t *testing.T) {
	f := newNegFixture(t, negOptions{})

	cases := []negCase{
		{name: "operatorId not numeric", method: http.MethodGet, path: sessionsListPath + "?operatorId=abc", auth: f.tokenA, want: 422, code: "validation_error"},
		{name: "operatorId zero", method: http.MethodGet, path: sessionsListPath + "?operatorId=0", auth: f.tokenA, want: 422, code: "validation_error"},
		{name: "operatorId negative", method: http.MethodGet, path: sessionsListPath + "?operatorId=-3", auth: f.tokenA, want: 422, code: "validation_error"},
		{name: "limit not numeric", method: http.MethodGet, path: sessionsListPath + "?limit=ten", auth: f.tokenA, want: 422, code: "validation_error"},
		{name: "limit zero", method: http.MethodGet, path: sessionsListPath + "?limit=0", auth: f.tokenA, want: 422, code: "validation_error"},
		{name: "limit above maximum", method: http.MethodGet, path: sessionsListPath + "?limit=101", auth: f.tokenA, want: 422, code: "validation_error"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f.run(t, c)
		})
	}
}

// TestNegativeSessionListBodyHasNoTokenMaterial lists sessions with the default
// policy, checks the body never carries bearer tokens or hashes, enforces
// cross-network isolation, and verifies that same-network admin listing filters
// out foreign-network sessions and drops revoked sessions.
func TestNegativeSessionListBodyHasNoTokenMaterial(t *testing.T) {
	f := newNegFixture(t, negOptions{})
	bOp := strconv.FormatInt(f.operatorIDOf(t, f.tokenB), 10)

	body := f.client.WithHeader("Authorization", f.tokenA).Get(sessionsListPath).AssertStatus(http.StatusOK).Body
	items := decodeSessionList(t, body)
	if len(items) == 0 {
		t.Fatal("expected at least the caller's own session")
	}
	current := 0
	for _, it := range items {
		if it.Current {
			current++
		}
	}
	if current != 1 {
		t.Fatalf("expected exactly one current session, got %d", current)
	}
	rawA := strings.TrimPrefix(f.tokenA, "Bearer ")
	rawB := strings.TrimPrefix(f.tokenB, "Bearer ")
	for _, forbidden := range []string{rawA, rawB, "tokenHash", "token_hash"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("session listing leaks %q", forbidden)
		}
	}

	// Cross-network IDOR check: operator A (netA only) must NOT list operator B (netB only).
	f.run(t, negCase{name: "foreign network operator returns not_found", method: http.MethodGet, path: sessionsListPath + "?operatorId=" + bOp, auth: f.tokenA, want: 404, code: "not_found"})

	// Grant operator B access to netA and create a session on netA as well;
	// operator A must see ONLY operator B's netA session (never netB).
	ctx := f.client.Context()
	bOpID := f.operatorIDOf(t, f.tokenB)
	if err := (dbstore.AuthStore{}).GrantNetworkAccess(ctx, bOpID, f.netA, authz.RoleOwner, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	bNetARes, err := services.From(ctx).Auth.Login(ctx, domainauth.LoginInput{
		NetworkID:  f.netA,
		Handle:     "neg-owner-b",
		Credential: "fake-test-password-123",
		RemoteIP:   "192.0.2.15",
	})
	if err != nil {
		t.Fatal(err)
	}
	bNetAToken := "Bearer " + bNetARes.Token
	bNetASessID := f.sessionIDOf(t, bNetAToken)

	shared := decodeSessionList(t, f.client.WithHeader("Authorization", f.tokenA).Get(sessionsListPath+"?operatorId="+bOp).AssertStatus(http.StatusOK).Body)
	if len(shared) != 1 || shared[0].ID != bNetASessID || shared[0].NetworkID != f.netA {
		t.Fatalf("unexpected shared-network listing (must exclude netB): %+v", shared)
	}

	// Once revoked, the netA session is no longer listed (and netB stays hidden).
	f.run(t, negCase{name: "admin revokes same-network foreign session", method: http.MethodDelete, path: sessionRevokePath(bNetASessID), auth: f.tokenA, want: 204})
	after := decodeSessionList(t, f.client.WithHeader("Authorization", f.tokenA).Get(sessionsListPath+"?operatorId="+bOp).AssertStatus(http.StatusOK).Body)
	if len(after) != 0 {
		t.Fatalf("revoked session still listed (or netB leaked): %+v", after)
	}
	// Operator B's netB session remains unaffected.
	f.client.WithHeader("Authorization", f.tokenB).Get("/api/v1/auth/session").AssertStatus(http.StatusOK)
}

// TestNegativeSessionListRateLimit: the list bucket allows 60 requests per
// minute per operator; the 61st is refused with 429.
func TestNegativeSessionListRateLimit(t *testing.T) {
	f := newNegFixture(t, negOptions{})
	for i := 0; i < 60; i++ {
		f.run(t, negCase{name: "within limit", method: http.MethodGet, path: sessionsListPath, auth: f.tokenA, want: 200})
	}
	f.run(t, negCase{name: "over limit", method: http.MethodGet, path: sessionsListPath, auth: f.tokenA, want: 429, code: "rate_limited"})
}
