package auth_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
)

func (m *memStore) CreateDevice(_ context.Context, dev *auth.Device) error {
	if m.devices == nil {
		m.devices = map[string]auth.Device{}
	}
	dev.ID = int64(len(m.devices) + 1)
	m.devices[dev.TokenHash] = *dev
	return nil
}

func (m *memStore) FindDeviceByTokenHash(_ context.Context, tokenHash string) (auth.Device, error) {
	m.deviceLookupCalls++
	dev, ok := m.devices[tokenHash]
	if !ok {
		return auth.Device{}, domain.ErrNotFound
	}
	return dev, nil
}

func (m *memStore) TouchDevice(_ context.Context, deviceID int64, usedAt time.Time) error {
	for h, dev := range m.devices {
		if dev.ID == deviceID {
			dev.LastUsedAt = &usedAt
			m.devices[h] = dev
		}
	}
	return nil
}

func (m *memStore) RevokeOperatorDevices(_ context.Context, operatorID int64, revokedAt time.Time) error {
	for h, dev := range m.devices {
		if dev.OperatorID == operatorID && dev.RevokedAt == nil {
			dev.RevokedAt = &revokedAt
			m.devices[h] = dev
		}
	}
	return nil
}

func (m *memStore) RevokeOperatorSessions(_ context.Context, operatorID int64, revokedAt time.Time) error {
	for h, sess := range m.sessions {
		if sess.OperatorID == operatorID && sess.RevokedAt == nil {
			sess.RevokedAt = &revokedAt
			m.sessions[h] = sess
		}
	}
	return nil
}

type deviceFixture struct {
	store   *memStore
	limiter *fakeLimiter
	clk     *fixedClock
	svc     *auth.Service
}

func newDeviceFixture(t *testing.T) *deviceFixture {
	t.Helper()
	store := newMemStore()
	clk := &fixedClock{now: time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)}
	limiter := newFakeLimiter(1, 100)
	svc := auth.NewService(&fakeTx{}, store, &fakeHasher{}, limiter, authz.NewDefaultPolicy(), clk, time.Hour)
	for _, handle := range []string{"owner", "other"} {
		op := auth.Operator{Handle: handle, Role: authz.RoleOwner, PasswordHash: "hashed:correct-horse-battery"}
		if err := store.CreateOperator(context.Background(), &op); err != nil {
			t.Fatal(err)
		}
		if err := store.GrantNetworkAccess(context.Background(), op.ID, "net-eu-01", authz.RoleOwner, clk.now); err != nil {
			t.Fatal(err)
		}
	}
	return &deviceFixture{store: store, limiter: limiter, clk: clk, svc: svc}
}

func (f *deviceFixture) login(handle, password, device string) (auth.LoginResult, error) {
	return f.svc.Login(context.Background(), auth.LoginInput{
		NetworkID: "net-eu-01", Handle: handle, Credential: password,
		RemoteIP: "192.0.2.10", DeviceToken: device,
	})
}

func TestLoginIssuesDeviceTokenStoredOnlyAsHash(t *testing.T) {
	f := newDeviceFixture(t)
	res, err := f.login("owner", "correct-horse-battery", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.DeviceToken) < 32 {
		t.Fatalf("device token too short: %q", res.DeviceToken)
	}
	if res.DeviceToken == res.Token {
		t.Fatal("device token must differ from the session token")
	}
	if !res.DeviceExpiresAt.After(f.clk.now.Add(24 * time.Hour)) {
		t.Fatalf("device must be long-lived, expires %v", res.DeviceExpiresAt)
	}
	if len(f.store.devices) != 1 {
		t.Fatalf("stored devices = %d, want 1", len(f.store.devices))
	}
	for hash, dev := range f.store.devices {
		if hash != auth.HashToken(res.DeviceToken) || dev.TokenHash != hash {
			t.Fatal("device must be stored by hash of the token")
		}
		if strings.Contains(hash, res.DeviceToken) {
			t.Fatal("raw token stored")
		}
	}
}

func TestFailedLoginIssuesNoDevice(t *testing.T) {
	f := newDeviceFixture(t)
	if _, err := f.login("owner", "wrong-password-xx", ""); !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("got %v", err)
	}
	if len(f.store.devices) != 0 {
		t.Fatal("device issued after failed login")
	}
}

func TestKnownDeviceIsNotReissued(t *testing.T) {
	f := newDeviceFixture(t)
	first, _ := f.login("owner", "correct-horse-battery", "")
	second, err := f.login("owner", "correct-horse-battery", first.DeviceToken)
	if err != nil {
		t.Fatal(err)
	}
	if second.DeviceToken != "" {
		t.Fatal("valid device must not be reissued")
	}
	if len(f.store.devices) != 1 {
		t.Fatalf("devices = %d, want 1", len(f.store.devices))
	}
}

func TestValidDeviceBypassesStrangerLockoutButNotPassword(t *testing.T) {
	f := newDeviceFixture(t)
	first, err := f.login("owner", "correct-horse-battery", "")
	if err != nil {
		t.Fatal(err)
	}
	// A stranger exhausts the shared per-handle bucket (limit 1).
	var rl *domain.RateLimitedError
	_, _ = f.login("owner", "guess-guess-guess", "")
	if _, err := f.login("owner", "guess-guess-guess", ""); !errors.As(err, &rl) {
		t.Fatalf("stranger should be rate limited, got %v", err)
	}
	// The operator on a known browser still gets in.
	if _, err := f.login("owner", "correct-horse-battery", first.DeviceToken); err != nil {
		t.Fatalf("known device locked out: %v", err)
	}
	// The device never replaces the password.
	if _, err := f.login("owner", "wrong-password-xx", first.DeviceToken); !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("wrong password with device: got %v", err)
	}
	if _, err := f.login("owner", "", first.DeviceToken); err == nil {
		t.Fatal("empty password accepted with device")
	}
}

func TestDeviceBucketIsStrict(t *testing.T) {
	f := newDeviceFixture(t)
	first, _ := f.login("owner", "correct-horse-battery", "")
	var rl *domain.RateLimitedError
	for i := 0; i < f.limiter.maxDevice; i++ {
		if _, err := f.login("owner", "wrong-password-xx", first.DeviceToken); !errors.Is(err, domain.ErrInvalidCredentials) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, err := f.login("owner", "wrong-password-xx", first.DeviceToken); !errors.As(err, &rl) {
		t.Fatalf("device bucket not enforced, got %v", err)
	}
}

func TestDeviceOfAnotherHandleOrInvalidDoesNotBypass(t *testing.T) {
	f := newDeviceFixture(t)
	other, _ := f.login("other", "correct-horse-battery", "")
	_, _ = f.login("owner", "wrong-password-xx", "") // uses owner's single slot
	var rl *domain.RateLimitedError
	if _, err := f.login("owner", "correct-horse-battery", other.DeviceToken); !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("foreign device bypassed the bucket: %v", err)
	}
	if _, err := f.login("owner", "correct-horse-battery", "not-a-real-device"); !errors.As(err, &rl) {
		t.Fatalf("unknown device bypassed the bucket: %v", err)
	}
}

func TestExpiredOrRevokedDeviceDoesNotBypass(t *testing.T) {
	f := newDeviceFixture(t)
	first, _ := f.login("owner", "correct-horse-battery", "")
	var rl *domain.RateLimitedError
	_, _ = f.login("owner", "wrong-password-xx", "")

	f.clk.now = first.DeviceExpiresAt.Add(time.Second)
	if _, err := f.login("owner", "correct-horse-battery", first.DeviceToken); !errors.As(err, &rl) {
		t.Fatalf("expired device bypassed the bucket: %v", err)
	}

	g := newDeviceFixture(t)
	second, _ := g.login("owner", "correct-horse-battery", "")
	_, _ = g.login("owner", "wrong-password-xx", "")
	now := g.clk.now
	for h, dev := range g.store.devices {
		dev.RevokedAt = &now
		g.store.devices[h] = dev
	}
	if _, err := g.login("owner", "correct-horse-battery", second.DeviceToken); !errors.As(err, &rl) {
		t.Fatalf("revoked device bypassed the bucket: %v", err)
	}
}

func TestChangePasswordRevokesDevices(t *testing.T) {
	f := newDeviceFixture(t)
	first, _ := f.login("owner", "correct-horse-battery", "")
	other, _ := f.login("other", "correct-horse-battery", "")
	op, _ := f.store.FindOperatorByHandle(context.Background(), "owner")

	err := f.svc.ChangePassword(context.Background(), auth.ChangePasswordInput{
		OperatorID: op.ID, Current: "wrong-password-xx", New: "a-brand-new-passphrase", RemoteIP: "192.0.2.10",
	})
	if !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("wrong current password: %v", err)
	}
	if f.store.devices[auth.HashToken(first.DeviceToken)].RevokedAt != nil {
		t.Fatal("device revoked despite failed change")
	}

	if err := f.svc.ChangePassword(context.Background(), auth.ChangePasswordInput{
		OperatorID: op.ID, Current: "correct-horse-battery", New: "short", RemoteIP: "192.0.2.10",
	}); err == nil {
		t.Fatal("short new password accepted")
	}

	if err := f.svc.ChangePassword(context.Background(), auth.ChangePasswordInput{
		OperatorID: op.ID, Current: "correct-horse-battery", New: "a-brand-new-passphrase", RemoteIP: "192.0.2.10",
	}); err != nil {
		t.Fatal(err)
	}
	if f.store.devices[auth.HashToken(first.DeviceToken)].RevokedAt == nil {
		t.Fatal("owner device not revoked on password change")
	}
	if f.store.devices[auth.HashToken(other.DeviceToken)].RevokedAt != nil {
		t.Fatal("another operator's device was revoked")
	}
	if _, err := f.login("owner", "a-brand-new-passphrase", ""); err != nil {
		t.Fatalf("login with new password: %v", err)
	}
}

func TestDisabledOperatorDeviceDoesNotBypass(t *testing.T) {
	f := newDeviceFixture(t)
	first, _ := f.login("owner", "correct-horse-battery", "")
	op, _ := f.store.FindOperatorByHandle(context.Background(), "owner")
	now := f.clk.now
	op.DisabledAt = &now
	f.store.operators[op.ID] = op

	_, _ = f.login("owner", "wrong-password-xx", "")
	if _, err := f.login("owner", "correct-horse-battery", first.DeviceToken); !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("disabled operator's device bypassed the bucket: %v", err)
	}
}

func TestDeviceLoginDoesNotRefillSharedBucket(t *testing.T) {
	f := newDeviceFixture(t)
	first, _ := f.login("owner", "correct-horse-battery", "")
	_, _ = f.login("owner", "guess-guess-guess", "") // a stranger spends the only slot
	if _, err := f.login("owner", "correct-horse-battery", first.DeviceToken); err != nil {
		t.Fatal(err)
	}
	var rl *domain.RateLimitedError
	if _, err := f.login("owner", "guess-guess-guess", ""); !errors.As(err, &rl) {
		t.Fatalf("operator's login gave the stranger a fresh budget: %v", err)
	}
}

func (m *memStore) PruneOperatorDevices(context.Context, int64, time.Time, int) error {
	return nil // covered against the real store
}

func TestDisableOperatorRevokesOnlyItsDevices(t *testing.T) {
	f := newDeviceFixture(t)
	owner, _ := f.login("owner", "correct-horse-battery", "")
	other, _ := f.login("other", "correct-horse-battery", "")

	if _, err := f.svc.DisableOperator(context.Background(), "owner"); err != nil {
		t.Fatal(err)
	}
	if f.store.devices[auth.HashToken(owner.DeviceToken)].RevokedAt == nil {
		t.Fatal("disabled operator kept a live device")
	}
	if f.store.devices[auth.HashToken(other.DeviceToken)].RevokedAt != nil {
		t.Fatal("another operator's device was revoked")
	}
	if _, err := f.svc.DisableOperator(context.Background(), "nobody"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unknown handle: %v", err)
	}
}

func TestChangePasswordRevokesSessions(t *testing.T) {
	f := newDeviceFixture(t)
	owner, _ := f.login("owner", "correct-horse-battery", "")
	other, _ := f.login("other", "correct-horse-battery", "")
	op, _ := f.store.FindOperatorByHandle(context.Background(), "owner")

	if err := f.svc.ChangePassword(context.Background(), auth.ChangePasswordInput{
		OperatorID: op.ID, Current: "correct-horse-battery", New: "a-brand-new-passphrase",
	}); err != nil {
		t.Fatal(err)
	}
	if f.store.sessions[auth.HashToken(owner.Token)].RevokedAt == nil {
		t.Fatal("owner session survived password change")
	}
	if f.store.sessions[auth.HashToken(other.Token)].RevokedAt != nil {
		t.Fatal("another operator's session was revoked")
	}
}

func TestDisableOperatorSessionsStayRevokedAfterReEnable(t *testing.T) {
	f := newDeviceFixture(t)
	owner, _ := f.login("owner", "correct-horse-battery", "")
	other, _ := f.login("other", "correct-horse-battery", "")

	if _, err := f.svc.DisableOperator(context.Background(), "owner"); err != nil {
		t.Fatal(err)
	}
	if f.store.sessions[auth.HashToken(owner.Token)].RevokedAt == nil {
		t.Fatal("disabled operator kept a live session")
	}
	if f.store.sessions[auth.HashToken(other.Token)].RevokedAt != nil {
		t.Fatal("another operator's session was revoked")
	}

	op, _ := f.store.FindOperatorByHandle(context.Background(), "owner")
	op.DisabledAt = nil
	f.store.operators[op.ID] = op
	if _, err := f.svc.AuthenticateToken(context.Background(), owner.Token); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("re-enabled operator revived an old session: %v", err)
	}
}

func TestLoginBlockedOrIPLimitedSkipsDeviceDBLookup(t *testing.T) {
	f := newDeviceFixture(t)
	first, err := f.login("owner", "correct-horse-battery", "")
	if err != nil {
		t.Fatal(err)
	}
	f.limiter.blockedIPs["203.0.113.9"] = true
	f.limiter.maxIP = 2

	f.store.deviceLookupCalls = 0
	f.store.operatorLookupCalls = 0

	// Blocked IP sending either an arbitrary or valid device cookie must fail before any DB lookup.
	var rl *domain.RateLimitedError
	for _, tok := range []string{"arbitrary-random-cookie-value", first.DeviceToken} {
		if _, err := f.svc.Login(context.Background(), auth.LoginInput{
			NetworkID: "net-eu-01", Handle: "owner", Credential: "correct-horse-battery",
			RemoteIP: "203.0.113.9", DeviceToken: tok,
		}); !errors.As(err, &rl) {
			t.Fatalf("blocked IP: got %v, want RateLimitedError", err)
		}
	}
	if f.store.deviceLookupCalls != 0 || f.store.operatorLookupCalls != 0 {
		t.Fatalf("blocked IP performed DB lookups: device=%d operator=%d", f.store.deviceLookupCalls, f.store.operatorLookupCalls)
	}

	// Exhaust per-IP limit (2) from 198.51.100.20, then send arbitrary forged cookie:
	// must fail with RateLimitedError and ZERO DB lookups.
	for range 2 {
		_, _ = f.svc.Login(context.Background(), auth.LoginInput{
			NetworkID: "net-eu-01", Handle: "other", Credential: "wrong-password-xx",
			RemoteIP: "198.51.100.20",
		})
	}
	f.store.deviceLookupCalls = 0
	f.store.operatorLookupCalls = 0
	if _, err := f.svc.Login(context.Background(), auth.LoginInput{
		NetworkID: "net-eu-01", Handle: "owner", Credential: "correct-horse-battery",
		RemoteIP: "198.51.100.20", DeviceToken: "arbitrary-random-cookie-value",
	}); !errors.As(err, &rl) {
		t.Fatalf("IP-limited caller with forged cookie: got %v, want RateLimitedError", err)
	}
	if f.store.deviceLookupCalls != 0 || f.store.operatorLookupCalls != 0 {
		t.Fatalf("IP-limited caller with forged cookie performed DB lookups: device=%d operator=%d", f.store.deviceLookupCalls, f.store.operatorLookupCalls)
	}

	// From the EXACT SAME exhausted IP (shared NAT), the owner's valid device
	// cookie still succeeds and is never locked out by strangers' failures.
	if _, err := f.svc.Login(context.Background(), auth.LoginInput{
		NetworkID: "net-eu-01", Handle: "owner", Credential: "correct-horse-battery",
		RemoteIP: "198.51.100.20", DeviceToken: first.DeviceToken,
	}); err != nil {
		t.Fatalf("valid device cookie locked out by strangers' IP exhaustion: %v", err)
	}
}

func TestLiveDeviceDoesNotRevealOwnerThroughExhaustedAccounts(t *testing.T) {
	f := newDeviceFixture(t)
	owner, err := f.login("owner", "correct-horse-battery", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, handle := range []string{"owner", "other"} {
		_, _ = f.login(handle, "bad", "")
		if _, err := f.login(handle, "bad", owner.DeviceToken); !errors.Is(err, domain.ErrInvalidCredentials) {
			t.Fatalf("%s: expected uniform rejection, got %v", handle, err)
		}
	}
	if _, err := f.login("owner", "correct-horse-battery", owner.DeviceToken); err != nil {
		t.Fatal(err)
	}
}

func TestPasswordChangeRechecksLockedHash(t *testing.T) {
	f := newDeviceFixture(t)
	op, err := f.store.FindOperatorByHandle(t.Context(), "owner")
	if err != nil {
		t.Fatal(err)
	}
	tx := &fakeTx{before: func() {
		op.PasswordHash = "hashed:other-change"
		f.store.operators[op.ID] = op
	}}
	svc := auth.NewService(tx, f.store, &fakeHasher{}, f.limiter, authz.NewDefaultPolicy(), f.clk, time.Hour)
	err = svc.ChangePassword(t.Context(), auth.ChangePasswordInput{OperatorID: op.ID, Current: "correct-horse-battery", New: "another-fake-password"})
	if !errors.Is(err, domain.ErrInvalidCredentials) || f.store.operators[op.ID].PasswordHash != op.PasswordHash || len(f.store.audits) != 0 {
		t.Fatalf("stale password change committed: %v", err)
	}
}
