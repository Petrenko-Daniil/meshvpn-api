package auth_test

import (
	"context"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/audit"
	"meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/fleet"
)

type fixedClock struct{ now time.Time }

func (c *fixedClock) NowUTC(context.Context) time.Time { return c.now.UTC() }

type fakeTx struct {
	txCount int
	// before, when set, runs once ahead of the next transaction, standing in
	// for a concurrent commit.
	before func()
}

func (f *fakeTx) InTx(ctx context.Context, fn func(ctx context.Context) error) error {
	f.txCount++
	if hook := f.before; hook != nil {
		f.before = nil
		hook()
	}
	return fn(ctx)
}

type fakeHasher struct {
	checkCalls  int
	needsRehash bool
}

func (h *fakeHasher) Make(_ context.Context, plain string) (string, error) {
	return "hashed:" + plain, nil
}

func (h *fakeHasher) Check(plain, hashed string) bool {
	h.checkCalls++
	return hashed == "hashed:"+plain
}

func (h *fakeHasher) NeedsRehash(_ context.Context, _ string) bool {
	return h.needsRehash
}

type fakeLimiter struct {
	accountCounts     map[string]int
	ipCounts          map[string]int
	blockedIPs        map[string]bool
	maxAccount        int
	maxIP             int
	deviceCounts      map[string]int
	deviceTokenCounts map[string]int
	maxDevice         int
}

func newFakeLimiter(maxAccount, maxIP int) *fakeLimiter {
	return &fakeLimiter{
		accountCounts:     map[string]int{},
		ipCounts:          map[string]int{},
		blockedIPs:        map[string]bool{},
		maxAccount:        maxAccount,
		maxIP:             maxIP,
		deviceCounts:      map[string]int{},
		deviceTokenCounts: map[string]int{},
		maxDevice:         3,
	}
}

func (l *fakeLimiter) CheckBlocked(ipKey string) error {
	if l.blockedIPs[ipKey] {
		return &domain.RateLimitedError{}
	}
	return nil
}

func (l *fakeLimiter) AllowDeviceToken(_ context.Context, tokenHash string) error {
	l.deviceTokenCounts[tokenHash]++
	if l.deviceTokenCounts[tokenHash] > l.maxDevice {
		return &domain.RateLimitedError{RetryAfter: 30 * time.Second}
	}
	return nil
}

func (l *fakeLimiter) AllowLogin(ctx context.Context, accountKey, ipKey string) error {
	if err := l.CheckBlocked(ipKey); err != nil {
		return err
	}
	l.ipCounts[ipKey]++
	if l.ipCounts[ipKey] > l.maxIP {
		return &domain.RateLimitedError{RetryAfter: 30 * time.Second}
	}
	return l.AllowAccountLogin(ctx, accountKey, ipKey)
}

// AllowDeviceBucket models the strict bucket of a handle presenting a valid
// device: it never touches the shared IP or account counters.
func (l *fakeLimiter) AllowDeviceBucket(_ context.Context, accountKey string) error {
	l.deviceCounts[accountKey]++
	if l.deviceCounts[accountKey] > l.maxDevice {
		return &domain.RateLimitedError{RetryAfter: 30 * time.Second}
	}
	return nil
}

func (l *fakeLimiter) AllowAccountLogin(_ context.Context, accountKey, _ string) error {
	l.accountCounts[accountKey]++
	if l.accountCounts[accountKey] > l.maxAccount {
		return &domain.RateLimitedError{RetryAfter: 30 * time.Second}
	}
	return nil
}

func (l *fakeLimiter) ClearAccount(_ context.Context, accountKey string) error {
	delete(l.accountCounts, accountKey)
	return nil
}

type memStore struct {
	nextOpID            int64
	nextSessID          int64
	nextLeaseID         int64
	operators           map[int64]auth.Operator
	networks            map[string]fleet.Network
	grants              map[int64]map[string]authz.Role
	sessions            map[string]auth.Session
	devices             map[string]auth.Device
	leases              map[int64]auth.RealtimeLease
	audits              []audit.Entry
	deviceLookupCalls   int
	operatorLookupCalls int
}

func newMemStore() *memStore {
	return &memStore{
		nextOpID:    1,
		nextSessID:  1,
		nextLeaseID: 1,
		operators:   map[int64]auth.Operator{},
		networks: map[string]fleet.Network{
			"net-eu-01": {ID: "net-eu-01", Name: "EU Primary", AuthorityNode: "se-auth", Region: "EU"},
		},
		grants:   map[int64]map[string]authz.Role{},
		sessions: map[string]auth.Session{},
		leases:   map[int64]auth.RealtimeLease{},
	}
}

func (m *memStore) FindOperatorByHandle(_ context.Context, handle string) (auth.Operator, error) {
	m.operatorLookupCalls++
	for _, op := range m.operators {
		if op.Handle == handle {
			return op, nil
		}
	}
	return auth.Operator{}, domain.ErrNotFound
}

func (m *memStore) FindOperatorByID(_ context.Context, id int64) (auth.Operator, error) {
	op, ok := m.operators[id]
	if !ok {
		return auth.Operator{}, domain.ErrNotFound
	}
	return op, nil
}

func (m *memStore) CreateOperator(_ context.Context, op *auth.Operator) error {
	for _, existing := range m.operators {
		if existing.Handle == op.Handle {
			return domain.ErrConflict
		}
	}
	op.ID = m.nextOpID
	m.nextOpID++
	m.operators[op.ID] = *op
	return nil
}

func (m *memStore) LockOperator(ctx context.Context, id int64) (auth.Operator, error) {
	return m.FindOperatorByID(ctx, id)
}

func (m *memStore) UpdateOperatorPasswordHash(_ context.Context, operatorID int64, passwordHash string, updatedAt time.Time) error {
	op := m.operators[operatorID]
	op.PasswordHash = passwordHash
	op.UpdatedAt = updatedAt
	m.operators[operatorID] = op
	return nil
}

func (m *memStore) ListOperatorNetworkGrants(_ context.Context, operatorID int64) (map[string]authz.Role, error) {
	out := map[string]authz.Role{}
	for netID, role := range m.grants[operatorID] {
		out[netID] = role
	}
	return out, nil
}

func (m *memStore) GetNetworkForOperator(_ context.Context, operatorID int64, networkID string) (fleet.Network, error) {
	role, ok := m.grants[operatorID][networkID]
	if !ok {
		return fleet.Network{}, domain.ErrNotFound
	}
	n, ok := m.networks[networkID]
	if !ok {
		return fleet.Network{}, domain.ErrNotFound
	}
	n.Role = role
	return n, nil
}

func (m *memStore) GrantNetworkAccess(_ context.Context, operatorID int64, networkID string, role authz.Role, _ time.Time) error {
	if _, ok := m.networks[networkID]; !ok {
		return domain.ErrNotFound
	}
	if m.grants[operatorID] == nil {
		m.grants[operatorID] = map[string]authz.Role{}
	}
	m.grants[operatorID][networkID] = role
	return nil
}

func (m *memStore) CreateSession(_ context.Context, sess *auth.Session) error {
	sess.ID = m.nextSessID
	m.nextSessID++
	m.sessions[sess.TokenHash] = *sess
	return nil
}

func (m *memStore) FindSessionByTokenHash(_ context.Context, tokenHash string) (auth.Session, error) {
	sess, ok := m.sessions[tokenHash]
	if !ok {
		return auth.Session{}, domain.ErrNotFound
	}
	return sess, nil
}

func (m *memStore) RevokeSession(_ context.Context, sessionID int64, revokedAt time.Time) error {
	for h, sess := range m.sessions {
		if sess.ID == sessionID {
			sess.RevokedAt = &revokedAt
			m.sessions[h] = sess
			return nil
		}
	}
	return domain.ErrNotFound
}

func (m *memStore) AppendAudit(_ context.Context, entry audit.Entry) error {
	m.audits = append(m.audits, entry)
	return nil
}

func (m *memStore) FindRealtimeLease(_ context.Context, sessionID int64, networkID, socketID string) (auth.RealtimeLease, error) {
	for _, l := range m.leases {
		if l.SessionID == sessionID && l.NetworkID == networkID && l.SocketID == socketID {
			return l, nil
		}
	}
	return auth.RealtimeLease{}, domain.ErrNotFound
}

func (m *memStore) CreateRealtimeLease(_ context.Context, lease *auth.RealtimeLease) error {
	if m.leases == nil {
		m.leases = map[int64]auth.RealtimeLease{}
	}
	lease.ID = m.nextLeaseID
	m.nextLeaseID++
	m.leases[lease.ID] = *lease
	return nil
}

func (m *memStore) RevokeRealtimeLeasesForSession(_ context.Context, sessionID int64, revokedAt, retainUntil time.Time) ([]string, error) {
	var out []string
	for id, l := range m.leases {
		if l.SessionID == sessionID {
			out = append(out, l.MemberID)
			if l.RevokedAt == nil {
				r := revokedAt.UTC()
				u := retainUntil.UTC()
				l.RevokedAt = &r
				l.RetainUntil = &u
				m.leases[id] = l
			}
		}
	}
	return out, nil
}

func (m *memStore) RevokeRealtimeLeasesForOperator(_ context.Context, operatorID int64, revokedAt, retainUntil time.Time) ([]string, error) {
	var out []string
	for id, l := range m.leases {
		if l.OperatorID == operatorID {
			out = append(out, l.MemberID)
			if l.RevokedAt == nil {
				r := revokedAt.UTC()
				u := retainUntil.UTC()
				l.RevokedAt = &r
				l.RetainUntil = &u
				m.leases[id] = l
			}
		}
	}
	return out, nil
}

func (m *memStore) ListRealtimeLeases(_ context.Context, afterID int64, limit int) ([]auth.RealtimeLease, error) {
	out := make([]auth.RealtimeLease, 0, len(m.leases))
	for _, l := range m.leases {
		if l.ID > afterID {
			out = append(out, l)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *memStore) MarkRealtimeLeaseRevoked(_ context.Context, leaseID int64, revokedAt, retainUntil time.Time) error {
	l, ok := m.leases[leaseID]
	if !ok {
		return nil
	}
	if l.RevokedAt == nil {
		r := revokedAt.UTC()
		u := retainUntil.UTC()
		l.RevokedAt = &r
		l.RetainUntil = &u
		m.leases[leaseID] = l
	}
	return nil
}

func (m *memStore) DeleteRealtimeLease(_ context.Context, leaseID int64) error {
	delete(m.leases, leaseID)
	return nil
}

func TestUnknownUserStillRunsHasherAndWritesAudit(t *testing.T) {
	store := newMemStore()
	tx := &fakeTx{}
	hasher := &fakeHasher{}
	clk := &fixedClock{now: time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)}
	svc := auth.NewService(tx, store, hasher, newFakeLimiter(5, 20), authz.NewDefaultPolicy(), clk, time.Hour)

	_, err := svc.Login(context.Background(), auth.LoginInput{ //nolint:gosec // fake credential fixture for unknown-user test
		NetworkID:  "net-eu-01",
		Handle:     "nobody",
		Credential: "FAKE-CREDENTIAL-123",
		RemoteIP:   "192.0.2.10",
	})
	if !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("got %v, want ErrInvalidCredentials", err)
	}
	if hasher.checkCalls != 1 {
		t.Fatalf("expected hasher.Check to be invoked once for unknown operator, got %d", hasher.checkCalls)
	}
	if len(store.audits) != 1 || store.audits[0].Action != "auth.login.failed" {
		t.Fatalf("expected 1 failed login audit entry, got %+v", store.audits)
	}
}

func TestLoginTokenHashedOnlyExpiryAndRevocation(t *testing.T) {
	store := newMemStore()
	tx := &fakeTx{}
	hasher := &fakeHasher{}
	clk := &fixedClock{now: time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)}
	svc := auth.NewService(tx, store, hasher, newFakeLimiter(5, 20), authz.NewDefaultPolicy(), clk, time.Hour)

	op, err := svc.CreateOperator(context.Background(), auth.CreateOperatorInput{
		Handle:         "op-admin",
		Role:           authz.RoleOwner,
		Password:       "correct-horse-battery",
		GrantNetworkID: "net-eu-01",
	})
	if err != nil {
		t.Fatalf("create operator: %v", err)
	}
	if op.ID <= 0 {
		t.Fatalf("expected operator id > 0")
	}

	res, err := svc.Login(context.Background(), auth.LoginInput{
		NetworkID:  "net-eu-01",
		Handle:     "op-admin",
		Credential: "correct-horse-battery",
		RemoteIP:   "192.0.2.10",
	})
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}
	if res.Token == "" {
		t.Fatal("expected non-empty opaque token")
	}
	if _, storedPlain := store.sessions[res.Token]; storedPlain {
		t.Fatal("raw token must never be stored as key/hash")
	}
	if _, storedHash := store.sessions[auth.HashToken(res.Token)]; !storedHash {
		t.Fatal("expected SHA-256 hash of token to be stored")
	}

	principal, err := svc.AuthenticateToken(context.Background(), res.Token)
	if err != nil {
		t.Fatalf("authenticate token failed: %v", err)
	}

	// Logout revokes the token immediately.
	if err := svc.Logout(context.Background(), principal, "192.0.2.10", ""); err != nil {
		t.Fatalf("logout failed: %v", err)
	}
	if _, err := svc.AuthenticateToken(context.Background(), res.Token); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected revoked token to fail with ErrUnauthorized, got %v", err)
	}

	// Login again and verify expiry.
	res2, err := svc.Login(context.Background(), auth.LoginInput{
		NetworkID:  "net-eu-01",
		Handle:     "op-admin",
		Credential: "correct-horse-battery",
		RemoteIP:   "192.0.2.10",
	})
	if err != nil {
		t.Fatalf("second login failed: %v", err)
	}
	clk.now = clk.now.Add(2 * time.Hour)
	if _, err := svc.AuthenticateToken(context.Background(), res2.Token); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected expired token to fail with ErrUnauthorized, got %v", err)
	}
}

func TestLoginRejectsOversizedInputsBeforeHasherLimiterOrAudit(t *testing.T) {
	store := newMemStore()
	tx := &fakeTx{}
	hasher := &fakeHasher{}
	limiter := newFakeLimiter(5, 20)
	clk := &fixedClock{now: time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)}
	svc := auth.NewService(tx, store, hasher, limiter, authz.NewDefaultPolicy(), clk, time.Hour)

	cases := []struct {
		name string
		in   auth.LoginInput
	}{
		{
			name: "oversized networkId",
			in: auth.LoginInput{
				NetworkID:  strings.Repeat("n", 129),
				Handle:     "op-admin",
				Credential: "valid-pass",
				RemoteIP:   "192.0.2.10",
			},
		},
		{
			name: "oversized handle",
			in: auth.LoginInput{
				NetworkID:  "net-eu-01",
				Handle:     strings.Repeat("h", 129),
				Credential: "valid-pass",
				RemoteIP:   "192.0.2.10",
			},
		},
		{
			name: "oversized credential",
			in: auth.LoginInput{
				NetworkID:  "net-eu-01",
				Handle:     "op-admin",
				Credential: strings.Repeat("p", auth.MaxPasswordBytes+1),
				RemoteIP:   "192.0.2.10",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := svc.Login(context.Background(), tc.in)
			if !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("got %v, want ErrInvalidInput", err)
			}
			if hasher.checkCalls != 0 {
				t.Fatalf("hasher.Check called %d times, want 0", hasher.checkCalls)
			}
			if len(limiter.accountCounts) != 0 || len(limiter.ipCounts) != 0 {
				t.Fatalf("limiter mutated for oversized input: account=%v ip=%v", limiter.accountCounts, limiter.ipCounts)
			}
			if len(store.audits) != 0 {
				t.Fatalf("audit written for oversized input: %+v", store.audits)
			}
		})
	}
}

func (m *memStore) FindSessionByID(_ context.Context, sessionID int64) (auth.Session, error) {
	for _, sess := range m.sessions {
		if sess.ID == sessionID {
			return sess, nil
		}
	}
	return auth.Session{}, domain.ErrNotFound
}

func (m *memStore) ListActiveOperatorSessions(_ context.Context, operatorID int64, now time.Time, limit int) ([]auth.Session, error) {
	var out []auth.Session
	for _, sess := range m.sessions {
		if sess.OperatorID != operatorID || sess.RevokedAt != nil || !sess.ExpiresAt.After(now) {
			continue
		}
		out = append(out, sess)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *memStore) ListActiveOperatorSessionsForNetworks(_ context.Context, operatorID int64, networkIDs []string, now time.Time, limit int) ([]auth.Session, error) {
	allowed := make(map[string]struct{}, len(networkIDs))
	for _, id := range networkIDs {
		allowed[id] = struct{}{}
	}
	var out []auth.Session
	for _, sess := range m.sessions {
		if sess.OperatorID != operatorID || sess.RevokedAt != nil || !sess.ExpiresAt.After(now) {
			continue
		}
		if _, ok := allowed[sess.NetworkID]; !ok {
			continue
		}
		out = append(out, sess)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// A flood of rate-limited login attempts must not grow audit_logs: each
// rejected request is answered with 429 and writes no audit row.
func TestRateLimitedLoginWritesNoAuditRow(t *testing.T) {
	store := newMemStore()
	tx := &fakeTx{}
	hasher := &fakeHasher{}
	limiter := newFakeLimiter(1, 20)
	clk := &fixedClock{now: time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)}
	svc := auth.NewService(tx, store, hasher, limiter, authz.NewDefaultPolicy(), clk, time.Hour)

	in := auth.LoginInput{NetworkID: "net-1", Handle: "owner", Credential: "wrong-password", RemoteIP: "192.0.2.10"}
	_, _ = svc.Login(context.Background(), in) // consumes the single allowed attempt
	store.audits = nil

	for i := 0; i < 50; i++ {
		_, err := svc.Login(context.Background(), in)
		var rlErr *domain.RateLimitedError
		if !errors.As(err, &rlErr) {
			t.Fatalf("attempt %d: got %v, want RateLimitedError", i, err)
		}
	}
	if len(store.audits) != 0 {
		t.Fatalf("rate-limited attempts wrote %d audit rows, want 0", len(store.audits))
	}
}

func (m *memStore) DisableOperator(_ context.Context, operatorID int64, disabledAt time.Time) error {
	op := m.operators[operatorID]
	if op.DisabledAt == nil {
		op.DisabledAt = &disabledAt
		m.operators[operatorID] = op
	}
	return nil
}

func TestTokenPrecheckRequiresCanonicalTagsAndHonorsRotation(t *testing.T) {
	f := newDeviceFixture(t)
	old, next := auth.DeriveTokenMACKey("test-old"), auth.DeriveTokenMACKey("test-next")
	f.svc.SetTokenMACKeys(old)
	login, err := f.login("owner", "correct-horse-battery", "")
	if err != nil {
		t.Fatal(err)
	}
	f.svc.SetTokenMACKeys(next, old)
	if !f.svc.VerifySessionTokenSignature(login.Token) || !f.svc.VerifyDeviceTokenSignature(login.DeviceToken) ||
		f.svc.VerifySessionTokenSignature(login.DeviceToken) || f.svc.VerifyDeviceTokenSignature(login.Token) {
		t.Fatal("incorrect token scope or rotation")
	}
	for _, raw := range []string{login.Token, login.DeviceToken} {
		const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		last := strings.IndexByte(alphabet, raw[len(raw)-1])
		alias := raw[:len(raw)-1] + alphabet[last+1:last+2]
		if f.svc.VerifySessionTokenSignature(alias) || f.svc.VerifyDeviceTokenSignature(alias) {
			t.Fatal("precheck accepted non-canonical tag")
		}
	}
	f.svc.SetTokenMACKeys(next)
	if f.svc.VerifySessionTokenSignature(login.Token) || f.svc.VerifyDeviceTokenSignature(login.DeviceToken) {
		t.Fatal("retired key still accepted")
	}
}

func (m *memStore) RevokeDevice(_ context.Context, operatorID int64, hash string, now time.Time) error {
	if dev, ok := m.devices[hash]; ok && dev.OperatorID == operatorID && dev.RevokedAt == nil {
		dev.RevokedAt = &now
		m.devices[hash] = dev
	}
	return nil
}
