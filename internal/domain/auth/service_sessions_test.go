package auth_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/fleet"
)

type sessionListFixture struct {
	svc   *auth.Service
	clk   *fixedClock
	store *memStore
	opA   int64
	opB   int64
	tokA1 string
	tokA2 string
	tokB1 string
}

func newSessionListFixture(t *testing.T, pol *authz.Policy) *sessionListFixture {
	t.Helper()
	store := newMemStore()
	clk := &fixedClock{now: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)}
	if pol == nil {
		pol = authz.NewDefaultPolicy()
	}
	svc := auth.NewService(&fakeTx{}, store, &fakeHasher{}, newFakeLimiter(50, 50), pol, clk, time.Hour)
	ctx := context.Background()

	a, err := svc.CreateOperator(ctx, auth.CreateOperatorInput{Handle: "op-a", Role: authz.RoleOwner, Password: "correct-horse-battery", GrantNetworkID: "net-eu-01"})
	if err != nil {
		t.Fatalf("create operator a: %v", err)
	}
	b, err := svc.CreateOperator(ctx, auth.CreateOperatorInput{Handle: "op-b", Role: authz.RoleOwner, Password: "correct-horse-battery", GrantNetworkID: "net-eu-01"})
	if err != nil {
		t.Fatalf("create operator b: %v", err)
	}
	login := func(handle string) string {
		t.Helper()
		res, err := svc.Login(ctx, auth.LoginInput{NetworkID: "net-eu-01", Handle: handle, Credential: "correct-horse-battery", RemoteIP: "192.0.2.10"})
		if err != nil {
			t.Fatalf("login %s: %v", handle, err)
		}
		return res.Token
	}
	return &sessionListFixture{
		svc:   svc,
		clk:   clk,
		store: store,
		opA:   a.ID,
		opB:   b.ID,
		tokA1: login("op-a"),
		tokA2: login("op-a"),
		tokB1: login("op-b"),
	}
}

func (f *sessionListFixture) principal(t *testing.T, token string) *auth.Principal {
	t.Helper()
	p, err := f.svc.AuthenticateToken(context.Background(), token)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	return p
}

func TestListOwnSessionsOmitsTokenMaterialAndMarksCurrent(t *testing.T) {
	f := newSessionListFixture(t, nil)
	p := f.principal(t, f.tokA1)

	items, err := f.svc.ListOperatorSessions(context.Background(), p, 0, auth.DefaultSessionListLimit)
	if err != nil {
		t.Fatalf("list own sessions: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 own active sessions, got %d", len(items))
	}
	if items[0].ID <= items[1].ID {
		t.Fatalf("expected newest first, got ids %d then %d", items[0].ID, items[1].ID)
	}
	current := 0
	for _, it := range items {
		if it.OperatorID != f.opA {
			t.Fatalf("foreign operator in own listing: %+v", it)
		}
		if it.Current {
			current++
			if it.ID != p.SessionID {
				t.Fatalf("current flag on wrong session: %+v", it)
			}
		}
	}
	if current != 1 {
		t.Fatalf("expected exactly one current session, got %d", current)
	}

	raw, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"token", f.tokA1, f.tokA2, auth.HashToken(f.tokA1), auth.HashToken(f.tokA2)} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("listing leaks token material %q: %s", forbidden, raw)
		}
	}
}

func TestListSessionsExcludesRevokedAndExpired(t *testing.T) {
	f := newSessionListFixture(t, nil)
	p := f.principal(t, f.tokA1)
	ctx := context.Background()

	if err := f.svc.RevokeOperatorSession(ctx, p, f.principal(t, f.tokA2).SessionID, "192.0.2.10"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	items, err := f.svc.ListOperatorSessions(ctx, p, 0, auth.DefaultSessionListLimit)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(items) != 1 || items[0].ID != p.SessionID {
		t.Fatalf("revoked session still listed: %+v", items)
	}

	f.clk.now = f.clk.now.Add(2 * time.Hour)
	items, err = f.svc.ListOperatorSessions(ctx, p, 0, auth.DefaultSessionListLimit)
	if err != nil {
		t.Fatalf("list after expiry: %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("expired session still listed: %+v", items)
	}
}

func TestListForeignSessionsRequiresRevokeAny(t *testing.T) {
	ctx := context.Background()

	t.Run("with revoke-any lists target operator", func(t *testing.T) {
		f := newSessionListFixture(t, nil)
		items, err := f.svc.ListOperatorSessions(ctx, f.principal(t, f.tokA1), f.opB, auth.DefaultSessionListLimit)
		if err != nil {
			t.Fatalf("list foreign: %v", err)
		}
		if len(items) != 1 || items[0].OperatorID != f.opB {
			t.Fatalf("unexpected foreign listing: %+v", items)
		}
		if items[0].Current {
			t.Fatal("foreign session must not be marked current")
		}
	})

	t.Run("without revoke-any answers not found", func(t *testing.T) {
		pol := authz.NewPolicy(map[authz.Role][]authz.Permission{
			authz.RoleOwner: {authz.PermSessionRead, authz.PermSessionRevoke},
		})
		f := newSessionListFixture(t, pol)
		_, err := f.svc.ListOperatorSessions(ctx, f.principal(t, f.tokA1), f.opB, auth.DefaultSessionListLimit)
		if !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("want ErrNotFound, got %v", err)
		}
		// Own listing still works without revoke-any.
		if _, err := f.svc.ListOperatorSessions(ctx, f.principal(t, f.tokA1), f.opA, auth.DefaultSessionListLimit); err != nil {
			t.Fatalf("own listing by explicit id: %v", err)
		}
	})
}

func TestListSessionsRejectsMissingPermissionAndBadInput(t *testing.T) {
	ctx := context.Background()

	t.Run("without session:read is forbidden", func(t *testing.T) {
		pol := authz.NewPolicy(map[authz.Role][]authz.Permission{
			authz.RoleOwner: {authz.PermSessionRevoke},
		})
		f := newSessionListFixture(t, pol)
		_, err := f.svc.ListOperatorSessions(ctx, f.principal(t, f.tokA1), 0, auth.DefaultSessionListLimit)
		if !errors.Is(err, domain.ErrForbidden) {
			t.Fatalf("want ErrForbidden, got %v", err)
		}
	})

	t.Run("nil principal is unauthorized", func(t *testing.T) {
		f := newSessionListFixture(t, nil)
		_, err := f.svc.ListOperatorSessions(ctx, nil, 0, auth.DefaultSessionListLimit)
		if !errors.Is(err, domain.ErrUnauthorized) {
			t.Fatalf("want ErrUnauthorized, got %v", err)
		}
	})

	t.Run("limit bounds", func(t *testing.T) {
		f := newSessionListFixture(t, nil)
		p := f.principal(t, f.tokA1)
		for _, limit := range []int{0, -1, auth.MaxSessionListLimit + 1} {
			_, err := f.svc.ListOperatorSessions(ctx, p, 0, limit)
			var ve *domain.ValidationError
			if !errors.As(err, &ve) || ve.Field != "limit" {
				t.Fatalf("limit %d: want validation error on limit, got %v", limit, err)
			}
		}
		items, err := f.svc.ListOperatorSessions(ctx, p, 0, 1)
		if err != nil || len(items) != 1 {
			t.Fatalf("limit 1: got %d items, err %v", len(items), err)
		}
	})

	t.Run("negative operator id", func(t *testing.T) {
		f := newSessionListFixture(t, nil)
		_, err := f.svc.ListOperatorSessions(ctx, f.principal(t, f.tokA1), -5, auth.DefaultSessionListLimit)
		var ve *domain.ValidationError
		if !errors.As(err, &ve) || ve.Field != "operatorId" {
			t.Fatalf("want validation error on operatorId, got %v", err)
		}
	})

	t.Run("unknown operator with revoke-any answers not found", func(t *testing.T) {
		f := newSessionListFixture(t, nil)
		_, err := f.svc.ListOperatorSessions(ctx, f.principal(t, f.tokA1), 987654, auth.DefaultSessionListLimit)
		if !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("want ErrNotFound, got %v", err)
		}
	})
}

func TestListForeignSessionsEnforcesNetworkIsolation(t *testing.T) {
	ctx := context.Background()
	f := newSessionListFixture(t, nil)
	f.store.networks["net-us-02"] = fleet.Network{ID: "net-us-02", Name: "US Secondary", AuthorityNode: "us-auth", Region: "US"}

	// Foreign-only operator on net-us-02: opA (net-eu-01 only) must receive ErrNotFound.
	foreignOp, err := f.svc.CreateOperator(ctx, auth.CreateOperatorInput{
		Handle: "op-foreign", Role: authz.RoleOwner, Password: "correct-horse-battery", GrantNetworkID: "net-us-02",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Login(ctx, auth.LoginInput{
		NetworkID: "net-us-02", Handle: "op-foreign", Credential: "correct-horse-battery", RemoteIP: "192.0.2.11",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.ListOperatorSessions(ctx, f.principal(t, f.tokA1), foreignOp.ID, auth.DefaultSessionListLimit); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("cross-network listing: got %v, want ErrNotFound", err)
	}

	// Operator granted both net-eu-01 and net-us-02: opA sees ONLY the net-eu-01 session.
	if err := f.store.GrantNetworkAccess(ctx, f.opB, "net-us-02", authz.RoleOwner, f.clk.now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Login(ctx, auth.LoginInput{
		NetworkID: "net-us-02", Handle: "op-b", Credential: "correct-horse-battery", RemoteIP: "192.0.2.12",
	}); err != nil {
		t.Fatal(err)
	}
	items, err := f.svc.ListOperatorSessions(ctx, f.principal(t, f.tokA1), f.opB, auth.DefaultSessionListLimit)
	if err != nil {
		t.Fatalf("shared-network listing: %v", err)
	}
	if len(items) != 1 || items[0].NetworkID != "net-eu-01" {
		t.Fatalf("expected only net-eu-01 session, got %+v", items)
	}

	// If opB's grant on net-eu-01 is deleted without revoking its session,
	// opA still sees that dangling net-eu-01 session (matching DELETE /sessions/{id})
	// while still never seeing opB's net-us-02 session.
	delete(f.store.grants[f.opB], "net-eu-01")
	itemsAfterGrantRemoval, err := f.svc.ListOperatorSessions(ctx, f.principal(t, f.tokA1), f.opB, auth.DefaultSessionListLimit)
	if err != nil {
		t.Fatalf("listing after target grant removal: %v", err)
	}
	if len(itemsAfterGrantRemoval) != 1 || itemsAfterGrantRemoval[0].NetworkID != "net-eu-01" {
		t.Fatalf("expected dangling net-eu-01 session after grant removal, got %+v", itemsAfterGrantRemoval)
	}

	// Once that dangling session is revoked, opB has neither grants nor active
	// sessions on net-eu-01, so opA receives ErrNotFound again.
	if err := f.svc.RevokeOperatorSession(ctx, f.principal(t, f.tokA1), itemsAfterGrantRemoval[0].ID, "192.0.2.10"); err != nil {
		t.Fatalf("revoke dangling session: %v", err)
	}
	if _, err := f.svc.ListOperatorSessions(ctx, f.principal(t, f.tokA1), f.opB, auth.DefaultSessionListLimit); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("listing after dangling session revoked: got %v, want ErrNotFound", err)
	}
}
