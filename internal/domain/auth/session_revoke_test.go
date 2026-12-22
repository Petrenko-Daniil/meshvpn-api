package auth_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
)

const revokeTestPassword = "fake-test-password-123"

// revokeFixture holds two operators on net-eu-01, each with one live session.
type revokeFixture struct {
	svc      *auth.Service
	store    *memStore
	alice    *auth.Principal // operator "alice-op", session A
	bob      *auth.Principal // operator "bob-op", session B
	aliceTok string
	bobTok   string
}

func newRevokeFixture(t *testing.T, pol *authz.Policy) *revokeFixture {
	t.Helper()
	ctx := context.Background()
	store := newMemStore()
	clk := &fixedClock{now: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)}
	svc := auth.NewService(&fakeTx{}, store, &fakeHasher{}, newFakeLimiter(50, 200), pol, clk, time.Hour)

	f := &revokeFixture{svc: svc, store: store}
	for _, handle := range []string{"alice-op", "bob-op"} {
		if _, err := svc.CreateOperator(ctx, auth.CreateOperatorInput{
			Handle:         handle,
			Password:       revokeTestPassword,
			Role:           authz.RoleOwner,
			GrantNetworkID: "net-eu-01",
		}); err != nil {
			t.Fatal(err)
		}
		res, err := svc.Login(ctx, auth.LoginInput{
			NetworkID:  "net-eu-01",
			Handle:     handle,
			Credential: revokeTestPassword,
			RemoteIP:   "192.0.2.20",
		})
		if err != nil {
			t.Fatal(err)
		}
		p, err := svc.AuthenticateToken(ctx, res.Token)
		if err != nil {
			t.Fatal(err)
		}
		if handle == "alice-op" {
			f.alice, f.aliceTok = p, res.Token
		} else {
			f.bob, f.bobTok = p, res.Token
		}
	}
	return f
}

func (f *revokeFixture) assertLive(t *testing.T, token string, live bool) {
	t.Helper()
	_, err := f.svc.AuthenticateToken(context.Background(), token)
	if live && err != nil {
		t.Fatalf("token should still be live, got %v", err)
	}
	if !live && !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("token should be revoked, got %v", err)
	}
}

func TestRevokeOwnSessionSucceedsAndAudits(t *testing.T) {
	f := newRevokeFixture(t, authz.NewDefaultPolicy())
	ctx := context.Background()

	if err := f.svc.RevokeOperatorSession(ctx, f.alice, f.alice.SessionID, "192.0.2.21"); err != nil {
		t.Fatalf("own revoke: %v", err)
	}
	f.assertLive(t, f.aliceTok, false)
	f.assertLive(t, f.bobTok, true)

	last := f.store.audits[len(f.store.audits)-1]
	if last.Action != "auth.session.revoked" || last.Details["admin_override"] != false {
		t.Fatalf("unexpected audit entry: %+v", last)
	}
}

func TestRevokeOtherOperatorSessionNeedsRevokeAny(t *testing.T) {
	f := newRevokeFixture(t, authz.NewDefaultPolicy())
	ctx := context.Background()

	// Owner holds session:revoke-any by default, so cross-operator revoke is an admin override.
	if err := f.svc.RevokeOperatorSession(ctx, f.alice, f.bob.SessionID, "192.0.2.21"); err != nil {
		t.Fatalf("admin revoke of other operator: %v", err)
	}
	f.assertLive(t, f.bobTok, false)
	last := f.store.audits[len(f.store.audits)-1]
	if last.Details["admin_override"] != true {
		t.Fatalf("admin override not recorded: %+v", last.Details)
	}
}

func TestRevokeOtherOperatorSessionWithoutRevokeAnyIsNotFound(t *testing.T) {
	pol := authz.NewPolicy(map[authz.Role][]authz.Permission{
		authz.RoleOwner: {authz.PermSessionRevoke},
	})
	f := newRevokeFixture(t, pol)
	ctx := context.Background()

	err := f.svc.RevokeOperatorSession(ctx, f.alice, f.bob.SessionID, "192.0.2.21")
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("got %v, want ErrNotFound so foreign session IDs are not revealed", err)
	}
	// Same answer for a session ID that does not exist: no enumeration oracle.
	err = f.svc.RevokeOperatorSession(ctx, f.alice, 987654, "192.0.2.21")
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unknown session: got %v, want ErrNotFound", err)
	}
	f.assertLive(t, f.bobTok, true)
}

func TestRevokeOwnSessionWithoutSessionRevokeIsForbidden(t *testing.T) {
	pol := authz.NewPolicy(map[authz.Role][]authz.Permission{
		authz.RoleOwner: {authz.PermSessionRead},
	})
	f := newRevokeFixture(t, pol)

	err := f.svc.RevokeOperatorSession(context.Background(), f.alice, f.alice.SessionID, "192.0.2.21")
	if !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("got %v, want ErrForbidden", err)
	}
	f.assertLive(t, f.aliceTok, true)
}

func TestRevokeAlreadyRevokedSessionIsConflict(t *testing.T) {
	f := newRevokeFixture(t, authz.NewDefaultPolicy())
	ctx := context.Background()

	if err := f.svc.RevokeOperatorSession(ctx, f.alice, f.alice.SessionID, "192.0.2.21"); err != nil {
		t.Fatal(err)
	}
	err := f.svc.RevokeOperatorSession(ctx, f.alice, f.alice.SessionID, "192.0.2.21")
	if !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("repeat revoke: got %v, want ErrConflict", err)
	}
}

func TestRevokeRejectsInvalidSessionIDAndNilPrincipal(t *testing.T) {
	f := newRevokeFixture(t, authz.NewDefaultPolicy())
	ctx := context.Background()

	for _, id := range []int64{0, -1} {
		var verr *domain.ValidationError
		err := f.svc.RevokeOperatorSession(ctx, f.alice, id, "192.0.2.21")
		if !errors.As(err, &verr) || verr.Field != "sessionId" {
			t.Fatalf("id %d: got %v, want sessionId ValidationError", id, err)
		}
	}
	if err := f.svc.RevokeOperatorSession(ctx, nil, f.alice.SessionID, ""); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("nil principal: got %v, want ErrUnauthorized", err)
	}
	f.assertLive(t, f.aliceTok, true)
	f.assertLive(t, f.bobTok, true)
}
