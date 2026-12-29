package auth_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/fleet"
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

func TestRevokeOtherOperatorSessionOnForeignNetworkIsNotFound(t *testing.T) {
	f := newRevokeFixture(t, authz.NewDefaultPolicy())
	ctx := context.Background()
	f.store.networks["net-us-02"] = fleet.Network{ID: "net-us-02", Name: "US Secondary", AuthorityNode: "us-auth", Region: "US"}

	if _, err := f.svc.CreateOperator(ctx, auth.CreateOperatorInput{
		Handle:         "carol-op",
		Password:       revokeTestPassword,
		Role:           authz.RoleOwner,
		GrantNetworkID: "net-us-02",
	}); err != nil {
		t.Fatal(err)
	}
	carolRes, err := f.svc.Login(ctx, auth.LoginInput{
		NetworkID:  "net-us-02",
		Handle:     "carol-op",
		Credential: revokeTestPassword,
		RemoteIP:   "192.0.2.25",
	})
	if err != nil {
		t.Fatal(err)
	}
	carolPrincipal, err := f.svc.AuthenticateToken(ctx, carolRes.Token)
	if err != nil {
		t.Fatal(err)
	}

	// Alice (owner on net-eu-01 only) must not revoke Carol's session on net-us-02.
	if err := f.svc.RevokeOperatorSession(ctx, f.alice, carolPrincipal.SessionID, "192.0.2.21"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("cross-network revoke: got %v, want ErrNotFound", err)
	}
	f.assertLive(t, carolRes.Token, true)

	// Even if Bob also holds a grant on net-us-02 and logs into net-us-02,
	// Alice (net-eu-01 only) must not revoke Bob's net-us-02 session.
	if err := f.store.GrantNetworkAccess(ctx, f.bob.Subject.OperatorID, "net-us-02", authz.RoleOwner, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	bobNet2Res, err := f.svc.Login(ctx, auth.LoginInput{
		NetworkID:  "net-us-02",
		Handle:     "bob-op",
		Credential: revokeTestPassword,
		RemoteIP:   "192.0.2.26",
	})
	if err != nil {
		t.Fatal(err)
	}
	bobNet2Principal, err := f.svc.AuthenticateToken(ctx, bobNet2Res.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.RevokeOperatorSession(ctx, f.alice, bobNet2Principal.SessionID, "192.0.2.21"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("shared operator foreign-network session revoke: got %v, want ErrNotFound", err)
	}
	f.assertLive(t, bobNet2Res.Token, true)
}

// A disable or password change that commits after the password check but
// before the session transaction must leave no new session or device.
func TestLoginRefusedWhenOperatorChangesMidway(t *testing.T) {
	cases := map[string]func(svc *auth.Service, operatorID int64) error{
		"operator_disabled": func(svc *auth.Service, _ int64) error {
			_, err := svc.DisableOperator(context.Background(), "alice-op")
			return err
		},
		"password_changed": func(svc *auth.Service, operatorID int64) error {
			return svc.ChangePassword(context.Background(), auth.ChangePasswordInput{
				OperatorID: operatorID, Current: revokeTestPassword, New: "fake-new-password-456",
			})
		},
	}
	for reason, change := range cases {
		t.Run(reason, func(t *testing.T) {
			ctx := context.Background()
			store, tx := newMemStore(), &fakeTx{}
			clk := &fixedClock{now: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)}
			svc := auth.NewService(tx, store, &fakeHasher{}, newFakeLimiter(50, 200), authz.NewDefaultPolicy(), clk, time.Hour)
			op, err := svc.CreateOperator(ctx, auth.CreateOperatorInput{
				Handle: "alice-op", Password: revokeTestPassword, GrantNetworkID: "net-eu-01",
			})
			if err != nil {
				t.Fatal(err)
			}
			tx.before = func() {
				if err := change(svc, op.ID); err != nil {
					t.Fatal(err)
				}
			}

			_, err = svc.Login(ctx, auth.LoginInput{
				NetworkID: "net-eu-01", Handle: "alice-op", Credential: revokeTestPassword, RemoteIP: "192.0.2.20",
			})
			if !errors.Is(err, domain.ErrInvalidCredentials) {
				t.Fatalf("got %v, want ErrInvalidCredentials", err)
			}
			if len(store.sessions) != 0 || len(store.devices) != 0 {
				t.Fatalf("got %d sessions and %d devices, want none", len(store.sessions), len(store.devices))
			}
			last := store.audits[len(store.audits)-1]
			if last.Action != "auth.login.failed" || last.Details["reason"] != reason {
				t.Fatalf("last audit = %s %v", last.Action, last.Details)
			}
		})
	}
}
