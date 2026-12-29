package users_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"strings"
	gosync "sync"
	"testing"
	"time"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/audit"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/signing"
	"meshvpn.local/admin-api/internal/domain/users"
	"meshvpn.local/core/chain"
	meshcrypto "meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

type fixedClock struct{ t time.Time }

func (c fixedClock) NowUTC(context.Context) time.Time { return c.t }

type seqReader byte

func (r *seqReader) Read(p []byte) (int, error) {
	*r++
	for i := range p {
		p[i] = byte(*r)
	}
	return len(p), nil
}

type fakeAuditStore struct {
	mu      gosync.Mutex
	entries []audit.Entry
}

func (a *fakeAuditStore) AppendAudit(_ context.Context, entry audit.Entry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entries = append(a.entries, entry)
	return nil
}

type fakeUsersStore struct {
	mu        gosync.Mutex
	users     map[string]users.User
	devices   map[string]users.Device
	resvs     map[string]users.DeviceSlotReservation
	watermark *controlplane.ProjectionWatermark
}

func newFakeUsersStore() *fakeUsersStore {
	return &fakeUsersStore{
		users:   make(map[string]users.User),
		devices: make(map[string]users.Device),
		resvs:   make(map[string]users.DeviceSlotReservation),
	}
}

func (f *fakeUsersStore) ListUsers(_ context.Context, _, statusFilter string) ([]users.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []users.User
	for _, u := range f.users {
		if statusFilter != "" && u.Status != statusFilter {
			continue
		}
		out = append(out, u)
	}
	return out, nil
}

func (f *fakeUsersStore) GetUser(_ context.Context, _, userID string) (users.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok {
		return users.User{}, domain.ErrNotFound
	}
	return u, nil
}

func (f *fakeUsersStore) ListDevices(_ context.Context, _, userID string) ([]users.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []users.Device
	for _, d := range f.devices {
		if d.UserID == userID {
			out = append(out, d)
		}
	}
	return out, nil
}

func (f *fakeUsersStore) GetDevice(_ context.Context, _, deviceID string) (users.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.devices[deviceID]
	if !ok {
		return users.Device{}, domain.ErrNotFound
	}
	return d, nil
}

func (f *fakeUsersStore) GetProjectionWatermark(_ context.Context, _ string) (*controlplane.ProjectionWatermark, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.watermark == nil {
		return nil, nil
	}
	cp := *f.watermark
	cp.OpsDigest = bytes.Clone(f.watermark.OpsDigest)
	cp.Authors = append([]sync.AuthorFrontier(nil), f.watermark.Authors...)
	cp.OpHashes = append([]oplog.Hash(nil), f.watermark.OpHashes...)
	return &cp, nil
}

func (f *fakeUsersStore) ApplyProjection(_ context.Context, _ string, proj *users.Projection) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	wm := proj.Watermark
	wm.OpsDigest = bytes.Clone(proj.Watermark.OpsDigest)
	wm.Authors = append([]sync.AuthorFrontier(nil), proj.Watermark.Authors...)
	wm.OpHashes = append([]oplog.Hash(nil), proj.Watermark.OpHashes...)
	f.watermark = &wm
	newUsers := make(map[string]users.User, len(proj.Users)+len(proj.RevokedUsers))
	for _, u := range proj.Users {
		newUsers[u.ID] = u
	}
	for _, u := range proj.RevokedUsers {
		newUsers[u.ID] = u
	}
	newDevices := make(map[string]users.Device, len(proj.Devices)+len(proj.RevokedDevices))
	doneDevs := make(map[string]struct{}, len(proj.Devices)+len(proj.RevokedDevices)+len(proj.RevokedDeviceIDs))
	for _, d := range proj.Devices {
		newDevices[d.ID] = d
		doneDevs[d.ID] = struct{}{}
	}
	for _, d := range proj.RevokedDevices {
		newDevices[d.ID] = d
		doneDevs[d.ID] = struct{}{}
	}
	for _, id := range proj.RevokedDeviceIDs {
		doneDevs[id] = struct{}{}
	}
	revUsers := make(map[string]struct{}, len(proj.RevokedUserIDs))
	for _, id := range proj.RevokedUserIDs {
		revUsers[id] = struct{}{}
	}
	f.users = newUsers
	f.devices = newDevices
	for devID, r := range f.resvs {
		if _, ok := doneDevs[devID]; ok {
			delete(f.resvs, devID)
			continue
		}
		if _, ok := revUsers[r.UserID]; ok {
			delete(f.resvs, devID)
		}
	}
	return nil
}

func (f *fakeUsersStore) ReserveDeviceSlot(_ context.Context, _, userID, deviceID string, reservedAt int64) (users.DeviceSlotReservation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[userID]
	if !ok {
		return users.DeviceSlotReservation{}, domain.ErrNotFound
	}
	if u.Revoked {
		return users.DeviceSlotReservation{}, domain.ErrConflict
	}
	var next uint64
	for _, d := range f.devices {
		if d.UserID == userID && d.Slot+1 > next {
			next = d.Slot + 1
		}
	}
	for _, r := range f.resvs {
		if r.UserID == userID && r.Slot+1 > next {
			next = r.Slot + 1
		}
	}
	r := users.DeviceSlotReservation{DeviceID: deviceID, UserID: userID, Slot: next, ReservedAt: reservedAt}
	f.resvs[deviceID] = r
	return r, nil
}

func (f *fakeUsersStore) ReleaseDeviceSlotReservation(_ context.Context, _, deviceID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.resvs, deviceID)
	return nil
}

type memSignerStore struct {
	mu    gosync.Mutex
	state controlplane.SignerState
}

func newMemSignerStore(st controlplane.SignerState) *memSignerStore {
	return &memSignerStore{state: st}
}

func (m *memSignerStore) GetSigner(_ context.Context, netID string) (controlplane.SignerState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state.NetworkID != netID {
		return controlplane.SignerState{}, domain.ErrNotFound
	}
	cp := m.state
	if m.state.PendingOp != nil {
		p := *m.state.PendingOp
		p.Op = bytes.Clone(p.Op)
		cp.PendingOp = &p
	}
	return cp, nil
}

func (m *memSignerStore) SaveSigner(_ context.Context, st controlplane.SignerState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state = st
	return nil
}

func (m *memSignerStore) ReservePendingOp(_ context.Context, _ string, inc, lastSeq uint64, p controlplane.PendingOp) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state.Incarnation != inc || m.state.LastSeq != lastSeq {
		return controlplane.ErrChainConflict
	}
	if m.state.PendingOp != nil {
		return controlplane.ErrPendingOpExists
	}
	cp := p
	cp.Op = bytes.Clone(p.Op)
	m.state.PendingOp = &cp
	return nil
}

func (m *memSignerStore) CommitPendingOp(_ context.Context, _ string, inc, seq uint64, opHash string, updatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state.PendingOp == nil || m.state.PendingOp.Incarnation != inc || m.state.PendingOp.Seq != seq || m.state.PendingOp.OpHash != opHash {
		return controlplane.ErrChainConflict
	}
	m.state.PendingOp = nil
	m.state.LastSeq = seq
	m.state.PrevOpHash = opHash
	m.state.UpdatedAt = updatedAt
	return nil
}

func (m *memSignerStore) ClearPendingOp(_ context.Context, _ string, inc, seq uint64, opHash string, updatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state.PendingOp == nil || m.state.PendingOp.Incarnation != inc || m.state.PendingOp.Seq != seq || m.state.PendingOp.OpHash != opHash {
		return controlplane.ErrChainConflict
	}
	m.state.PendingOp = nil
	m.state.UpdatedAt = updatedAt
	return nil
}

func (m *memSignerStore) UpdateChainHead(_ context.Context, _ string, inc, expectedLastSeq, newSeq uint64, prevOpHash string, updatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state.Incarnation != inc || m.state.LastSeq != expectedLastSeq {
		return controlplane.ErrChainConflict
	}
	m.state.LastSeq = newSeq
	m.state.PrevOpHash = prevOpHash
	m.state.UpdatedAt = updatedAt
	return nil
}

func (m *memSignerStore) StartNewIncarnation(_ context.Context, _ string, inc uint64, updatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.Incarnation = inc
	m.state.LastSeq = 0
	m.state.PrevOpHash = ""
	m.state.PendingOp = nil
	m.state.UpdatedAt = updatedAt
	return nil
}

type localAuthorityHarness struct {
	t           *testing.T
	netID       chain.Hash
	netHex      string
	head        chain.Hash
	chain       *chain.Chain
	chainState  *chain.State
	rootKey     meshcrypto.PrivateKey
	rootKID     chain.KeyID
	authStore   *sync.MemStore
	authority   *sync.Authority
	signerStore *memSignerStore
	submitter   *controlplane.Submitter
	rootSeq     uint64
	rootPrev    oplog.Hash
	now         time.Time

	mu                 gosync.Mutex
	unreachable        bool
	dropNextSubmitResp bool
	beforeSubmitFn     func(req *sync.SubmitOpRequest)
	afterSubmitFn      func(req *sync.SubmitOpRequest, resp *sync.SubmitOpResponse)
	syncErr            error
}

func newLocalAuthorityHarness(t *testing.T, role uint8, scopes ...string) *localAuthorityHarness {
	t.Helper()
	now := time.Unix(1_700_000_000, 0).UTC()
	nowHLC := hlc.New(now.UnixMilli(), 0)
	rootKey, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, meshcrypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	delKey, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{0x22}, meshcrypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	keyDef := func(k meshcrypto.PrivateKey, r uint8, w uint16, sc ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: r, Weight: w, Scopes: sc}
	}
	c := chain.New()
	genesis := &chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     keyDef(rootKey, chain.RoleRoot, 100, chain.ScopeChain, "users:write"),
		Params:  &chain.Params{NetworkName: "users-test-net", ChainThreshold: 100},
		Created: nowHLC.Uint64(),
	}
	if err := genesis.Sign(rootKey); err != nil {
		t.Fatal(err)
	}
	gRaw, err := genesis.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Add(gRaw); err != nil {
		t.Fatal(err)
	}
	netID, err := genesis.Hash()
	if err != nil {
		t.Fatal(err)
	}
	var weight uint16
	if role == chain.RoleAdmin {
		weight = 10
	}
	addKey := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    netID[:],
		Key:     keyDef(delKey, role, weight, scopes...),
		Created: nowHLC.Uint64() + 1,
	}
	if err := addKey.Sign(rootKey); err != nil {
		t.Fatal(err)
	}
	aRaw, err := addKey.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Add(aRaw); err != nil {
		t.Fatal(err)
	}
	head, err := addKey.Hash()
	if err != nil {
		t.Fatal(err)
	}
	chainState, ok := c.State(head)
	if !ok {
		t.Fatal("missing chain state")
	}

	authStore := sync.NewMemStore()
	if _, err := authStore.AddAUMsAtomic([][]byte{gRaw, aRaw}); err != nil {
		t.Fatal(err)
	}
	authority := sync.NewAuthority(sync.AuthorityConfig{
		NetworkID:   netID,
		AuthorityID: [32]byte{0x09},
		Store:       authStore,
		Clock:       fixedSyncClock(now.UnixMilli() + 60_000),
	})

	del, err := signing.NewDelegatedSigner(chainState, netID, head, delKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	netHex := hex.EncodeToString(netID[:])
	kid := del.KeyID()
	signerStore := newMemSignerStore(controlplane.SignerState{
		NetworkID:   netHex,
		KeyID:       hex.EncodeToString(kid[:]),
		KeyRole:     roleName(role),
		Incarnation: 1,
	})
	rootPub := rootKey.Public()
	h := &localAuthorityHarness{
		t:           t,
		netID:       netID,
		netHex:      netHex,
		head:        head,
		chain:       c,
		chainState:  chainState,
		rootKey:     rootKey,
		rootKID:     chain.KeyIDOf(chain.KeyTypeEd25519, rootPub[:]),
		authStore:   authStore,
		authority:   authority,
		signerStore: signerStore,
		now:         now,
	}
	caller := sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}
	client := &localAuthClient{h: h, caller: caller}
	signer, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := controlplane.NewSubmitter(signer, signerStore, client, fixedClock{t: now})
	if err != nil {
		t.Fatal(err)
	}
	h.submitter = sub
	return h
}

func roleName(r uint8) string {
	if r == chain.RoleService {
		return "service"
	}
	return "admin"
}

type fixedSyncClock int64

func (c fixedSyncClock) Now() int64                        { return int64(c) }
func (c fixedSyncClock) AfterFunc(int64, func()) env.Timer { return noopTimer{} }

type noopTimer struct{}

func (noopTimer) Stop() bool { return false }

type localAuthClient struct {
	h      *localAuthorityHarness
	caller sync.Caller
}

func (c *localAuthClient) SubmitOp(_ context.Context, req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
	c.h.mu.Lock()
	unreach := c.h.unreachable
	before := c.h.beforeSubmitFn
	after := c.h.afterSubmitFn
	c.h.mu.Unlock()
	if unreach {
		return nil, errors.New("dial tcp: authority unreachable")
	}
	if before != nil {
		before(req)
	}
	resp, err := c.h.authority.SubmitOp(c.caller, req)
	if err != nil {
		return nil, err
	}
	if after != nil {
		after(req, resp)
	}
	c.h.mu.Lock()
	drop := c.h.dropNextSubmitResp
	c.h.dropNextSubmitResp = false
	c.h.mu.Unlock()
	if drop {
		return nil, errors.New("read tcp: connection reset after authority accepted op")
	}
	return resp, nil
}

func (c *localAuthClient) SyncDigest(_ context.Context, req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
	c.h.mu.Lock()
	unreach := c.h.unreachable
	errOverride := c.h.syncErr
	c.h.mu.Unlock()
	if unreach {
		return nil, errors.New("dial tcp: authority unreachable")
	}
	if errOverride != nil {
		return nil, errOverride
	}
	return c.h.authority.SyncDigest(c.caller, req)
}

func (c *localAuthClient) SyncOps(_ context.Context, req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
	c.h.mu.Lock()
	unreach := c.h.unreachable
	errOverride := c.h.syncErr
	c.h.mu.Unlock()
	if unreach {
		return nil, errors.New("dial tcp: authority unreachable")
	}
	if errOverride != nil {
		return nil, errOverride
	}
	return c.h.authority.SyncOps(c.caller, req)
}

func (h *localAuthorityHarness) submitRootOp(op oplog.Op) oplog.Hash {
	h.t.Helper()
	h.mu.Lock()
	h.rootSeq++
	op.Version = 1
	op.Network = bytes.Clone(h.netID[:])
	op.Author = oplog.SignerID{Key: bytes.Clone(h.rootKID[:]), Incarnation: 1}
	op.Seq = h.rootSeq
	if h.rootSeq > 1 {
		op.PrevByAuthor = bytes.Clone(h.rootPrev[:])
	}
	op.TrustHead = bytes.Clone(h.head[:])
	if err := op.Sign(h.rootKey); err != nil {
		h.mu.Unlock()
		h.t.Fatal(err)
	}
	oh, err := op.Hash()
	if err != nil {
		h.mu.Unlock()
		h.t.Fatal(err)
	}
	h.rootPrev = oh
	h.mu.Unlock()

	raw, err := op.Encode()
	if err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.authority.SubmitOp(sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(h.rootKID[:])}, &sync.SubmitOpRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: bytes.Clone(h.netID[:]),
		Op:        raw,
	}); err != nil {
		h.t.Fatalf("meshctl SubmitOp: %v", err)
	}
	return oh
}

func ownerSubject(netID string) *authz.Subject {
	return &authz.Subject{
		OperatorID:   1,
		Handle:       "owner",
		GlobalRole:   authz.RoleOwner,
		NetworkRoles: map[string]authz.Role{netID: authz.RoleOwner},
	}
}

func TestServiceUsersCreateScopeLifecycleAndBoundaries(t *testing.T) {
	h := newLocalAuthorityHarness(t, chain.RoleService, "users:create")
	store := newFakeUsersStore()
	auditor := &fakeAuditStore{}
	rng := seqReader(1)
	svc := users.NewService(
		store,
		auditor,
		func(context.Context, string) (users.Submitter, error) { return h.submitter, nil },
		authz.NewDefaultPolicy(),
		fixedClock{t: h.now},
		&rng,
	)

	ctx := context.Background()
	op := ownerSubject(h.netHex)

	// users:create-only key rejects setting or clearing User groups or tags before submitting.
	for _, tc := range []struct {
		name string
		in   users.CreateUserInput
	}{
		{"tags", users.CreateUserInput{DisplayName: "alice", Tags: []string{"team:z", "env:prod"}}},
		{"empty tags", users.CreateUserInput{DisplayName: "alice", Tags: []string{}}},
		{"groups", users.CreateUserInput{DisplayName: "alice", Groups: []string{strings.Repeat("01", 16)}}},
		{"empty groups", users.CreateUserInput{DisplayName: "alice", Groups: []string{}}},
	} {
		if _, err := svc.CreateUser(ctx, op, h.netHex, tc.in, "192.0.2.1"); !errors.Is(err, domain.ErrInvalidInput) || !domain.IsBeforeMutation(err) {
			t.Fatalf("CreateUser with %s under users:create: got %v, want BeforeMutation(ErrInvalidInput)", tc.name, err)
		}
	}
	if len(auditor.entries) != 0 {
		t.Fatalf("expected no audit entries on rejected create, got %+v", auditor.entries)
	}

	// Create user without groups or tags.
	u, err := svc.CreateUser(ctx, op, h.netHex, users.CreateUserInput{
		DisplayName: "alice",
	}, "192.0.2.1")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if u.Status != users.UserStatusActive || len(u.Tags) != 0 || len(u.Groups) != 0 {
		t.Fatalf("unexpected user: %+v", u)
	}

	// Amending groups or tags (including clearing) is also rejected under users:create.
	for _, tc := range []struct {
		name string
		in   users.UpdateUserInput
	}{
		{"tags", users.UpdateUserInput{Tags: &[]string{"vip"}}},
		{"clear tags", users.UpdateUserInput{Tags: &[]string{}}},
		{"groups", users.UpdateUserInput{Groups: &[]string{strings.Repeat("01", 16)}}},
		{"clear groups", users.UpdateUserInput{Groups: &[]string{}}},
	} {
		if _, err := svc.UpdateUser(ctx, op, h.netHex, u.ID, tc.in, "192.0.2.1"); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("UpdateUser with %s under users:create: got %v, want ErrInvalidInput", tc.name, err)
		}
	}
	if len(auditor.entries) != 1 {
		t.Fatalf("expected no audit entries on rejected update, got %+v", auditor.entries)
	}

	// Suspend self-created user works under users:create.
	suspended := users.UserStatusSuspended
	u2, err := svc.UpdateUser(ctx, op, h.netHex, u.ID, users.UpdateUserInput{Status: &suspended}, "192.0.2.1")
	if err != nil {
		t.Fatalf("UpdateUser suspend: %v", err)
	}
	if u2.Status != users.UserStatusSuspended {
		t.Fatalf("expected suspended, got %+v", u2)
	}

	// Foreign user created out of band by root (meshctl) cannot be amended by users:create key.
	foreignID := bytes.Repeat([]byte{0x99}, 16)
	foreignName := "other"
	foreignOp, err := controlplane.BuildUserPutOp(controlplane.UserPut{
		UserID:      foreignID,
		DisplayName: &foreignName,
		Status:      controlplane.UserStatusActive,
		Time:        hlc.New(h.now.UnixMilli()+50, 0).Uint64(),
	})
	if err != nil {
		t.Fatal(err)
	}
	h.submitRootOp(foreignOp)
	foreignHex := hex.EncodeToString(foreignID)
	if _, err := svc.UpdateUser(ctx, op, h.netHex, foreignHex, users.UpdateUserInput{Status: &suspended}, "192.0.2.1"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("amend foreign user with users:create: got %v, want ErrUnavailable", err)
	}

	// Create native and manual devices on self-created user.
	bk := strings.Repeat("55", 32)
	d0, err := svc.CreateDevice(ctx, op, h.netHex, u.ID, users.CreateDeviceInput{
		Kind:   users.DeviceKindLinux,
		Label:  "laptop",
		BoxKey: &bk,
	}, "192.0.2.1")
	if err != nil || d0.Slot != 0 || d0.BoxKey == nil || *d0.BoxKey != bk {
		t.Fatalf("CreateDevice native: %+v err=%v", d0, err)
	}
	d1, err := svc.CreateDevice(ctx, op, h.netHex, u.ID, users.CreateDeviceInput{
		Kind:   users.DeviceKindAndroid,
		Label:  "manual-slot",
		Manual: true,
	}, "192.0.2.1")
	if err != nil || d1.Slot != 1 || d1.BoxKey != nil || !d1.Manual {
		t.Fatalf("CreateDevice manual: %+v err=%v", d1, err)
	}

	// Adding device to foreign user under users:create fails closed.
	if _, err := svc.CreateDevice(ctx, op, h.netHex, foreignHex, users.CreateDeviceInput{
		Kind:   users.DeviceKindLinux,
		Label:  "blocked",
		Manual: true,
	}, "192.0.2.1"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("device on foreign user with users:create: got %v, want ErrUnavailable", err)
	}

	// Revoke user / revoke device fail closed under users:create-only key.
	if err := svc.RevokeUser(ctx, op, h.netHex, u.ID, "192.0.2.1"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("RevokeUser with users:create: got %v, want ErrUnavailable", err)
	}
	if err := svc.RevokeDevice(ctx, op, h.netHex, d0.ID, users.RevokeDeviceInput{}, "192.0.2.1"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("RevokeDevice with users:create: got %v, want ErrUnavailable", err)
	}

	// Audit captured user.created, user.suspended, device.created (x2).
	if len(auditor.entries) != 4 || auditor.entries[1].Action != "user.suspended" {
		t.Fatalf("unexpected audit entries: %+v", auditor.entries)
	}
}

func TestServiceValidationAndAuthzFailures(t *testing.T) {
	h := newLocalAuthorityHarness(t, chain.RoleAdmin, "users:write")
	otherNet := strings.Repeat("bb", 32)
	store := newFakeUsersStore()
	readOnlyPolicy := authz.NewPolicy(map[authz.Role][]authz.Permission{
		authz.Role("viewer"): {authz.PermUsersRead, authz.PermDevicesRead},
		authz.RoleOwner:      {authz.PermUsersRead, authz.PermUsersCreate, authz.PermUsersUpdate, authz.PermUsersRevoke, authz.PermDevicesRead, authz.PermDevicesCreate, authz.PermDevicesRevoke},
	})
	rng := seqReader(10)
	svc := users.NewService(
		store,
		&fakeAuditStore{},
		func(context.Context, string) (users.Submitter, error) { return h.submitter, nil },
		readOnlyPolicy,
		fixedClock{t: h.now},
		&rng,
	)

	ctx := context.Background()
	owner := ownerSubject(h.netHex)
	viewer := &authz.Subject{
		OperatorID:   2,
		Handle:       "viewer",
		GlobalRole:   authz.Role("viewer"),
		NetworkRoles: map[string]authz.Role{h.netHex: authz.Role("viewer")},
	}

	// Foreign network -> ErrNotFound.
	if _, err := svc.ListUsers(ctx, owner, otherNet, ""); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("foreign network ListUsers: got %v, want ErrNotFound", err)
	}
	// Missing write perm -> ErrForbidden.
	if _, err := svc.CreateUser(ctx, viewer, h.netHex, users.CreateUserInput{DisplayName: "nope"}, ""); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("viewer CreateUser: got %v, want ErrForbidden", err)
	}
	// Validation errors.
	if _, err := svc.CreateUser(ctx, owner, h.netHex, users.CreateUserInput{DisplayName: "   "}, ""); err == nil {
		t.Fatal("expected blank displayName error")
	}
	if _, err := svc.CreateUser(ctx, owner, h.netHex, users.CreateUserInput{DisplayName: "bad", Tags: []string{"UPPERCASE"}}, ""); err == nil {
		t.Fatal("expected invalid tag error")
	}
	if _, err := svc.CreateUser(ctx, owner, h.netHex, users.CreateUserInput{DisplayName: "bad", Tags: []string{"a", "a"}}, ""); err == nil {
		t.Fatal("expected duplicate tag error")
	}
	if _, err := svc.CreateUser(ctx, owner, h.netHex, users.CreateUserInput{DisplayName: "bad", Groups: []string{"deadbeef"}}, ""); err == nil {
		t.Fatal("expected short group id error")
	}
	if _, err := svc.UpdateUser(ctx, owner, h.netHex, strings.Repeat("11", 16), users.UpdateUserInput{}, ""); err == nil {
		t.Fatal("expected empty update error")
	}
	grace := uint64(60)
	if _, err := svc.UpdateUser(ctx, owner, h.netHex, strings.Repeat("11", 16), users.UpdateUserInput{CredGraceSec: &grace}, ""); err == nil {
		t.Fatal("expected credGraceSec without bumpCredGen error")
	}
	if _, err := svc.CreateDevice(ctx, owner, h.netHex, strings.Repeat("11", 16), users.CreateDeviceInput{
		Kind: users.DeviceKindLinux, Label: "no-key",
	}, ""); err == nil {
		t.Fatal("expected native device missing boxKey error")
	}
	bk := strings.Repeat("22", 32)
	if _, err := svc.CreateDevice(ctx, owner, h.netHex, strings.Repeat("11", 16), users.CreateDeviceInput{
		Kind: users.DeviceKindLinux, Label: "bad-manual", Manual: true, BoxKey: &bk,
	}, ""); err == nil {
		t.Fatal("expected manual device with boxKey error")
	}
	if _, err := svc.CreateDevice(ctx, owner, h.netHex, strings.Repeat("11", 16), users.CreateDeviceInput{
		Kind: users.DeviceKindLinux, Label: "zero-key", BoxKey: strPtr(strings.Repeat("00", 32)),
	}, ""); err == nil {
		t.Fatal("expected all-zero boxKey error")
	}
	if err := svc.RevokeDevice(ctx, owner, h.netHex, strings.Repeat("11", 16), users.RevokeDeviceInput{Mode: "bogus"}, ""); err == nil {
		t.Fatal("expected invalid revoke mode error")
	}

	// Nil resolver -> reads succeed, mutations return ErrUnavailable, unknown user returns ErrNotFound.
	noResSvc := users.NewService(store, nil, nil, readOnlyPolicy, fixedClock{t: h.now}, &rng)
	if _, err := noResSvc.ListUsers(ctx, owner, h.netHex, ""); err != nil {
		t.Fatalf("ListUsers with nil resolver: %v", err)
	}
	if _, err := noResSvc.CreateUser(ctx, owner, h.netHex, users.CreateUserInput{DisplayName: "alice"}, ""); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("CreateUser with nil resolver: got %v, want ErrUnavailable", err)
	}
	if _, err := noResSvc.UpdateUser(ctx, owner, h.netHex, strings.Repeat("ab", 16), users.UpdateUserInput{DisplayName: strPtr("x")}, ""); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("UpdateUser unknown user with nil resolver: got %v, want ErrNotFound", err)
	}
}

func TestLateUpdateAcceptedAfterRevoke(t *testing.T) {
	h := newLocalAuthorityHarness(t, chain.RoleAdmin, "users:write")
	store := newFakeUsersStore()
	auditor := &fakeAuditStore{}
	rng := seqReader(20)
	svc := users.NewService(
		store,
		auditor,
		func(context.Context, string) (users.Submitter, error) { return h.submitter, nil },
		authz.NewDefaultPolicy(),
		fixedClock{t: h.now},
		&rng,
	)
	ctx := context.Background()
	op := ownerSubject(h.netHex)

	// Case 1: User tombstoned while an UpdateUser op is in flight with a lower HLC.
	alice, err := svc.CreateUser(ctx, op, h.netHex, users.CreateUserInput{DisplayName: "alice"}, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	aliceIDBytes, _ := hex.DecodeString(alice.ID)
	tombOp, err := controlplane.BuildUserTombstoneOp(controlplane.UserTombstone{
		UserID: aliceIDBytes,
		Time:   alice.OpTime + 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.beforeSubmitFn = func(*sync.SubmitOpRequest) {
		// Simulate out-of-band revoke winning at a higher HLC right before the
		// late UpdateUser lands on the authority.
		h.submitRootOp(tombOp)
	}
	h.mu.Unlock()

	_, err = svc.UpdateUser(ctx, op, h.netHex, alice.ID, users.UpdateUserInput{DisplayName: strPtr("alice-late")}, "192.0.2.1")
	h.mu.Lock()
	h.beforeSubmitFn = nil
	h.mu.Unlock()

	if !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("late UpdateUser accepted after user tombstone: got %v, want ErrConflict", err)
	}
	gotAlice, err := svc.GetUser(ctx, op, h.netHex, alice.ID)
	if err != nil || !gotAlice.Revoked {
		t.Fatalf("revoked alice must NOT be resurrected: %+v err=%v", gotAlice, err)
	}
	// Verify evaluator state matches: alice is absent from Entities.
	snapAfterAlice, err := h.submitter.SyncOplog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ostAlice := oplog.NewEvaluator(snapAfterAlice.Chain, snapAfterAlice.Set, hlc.New(h.now.UnixMilli()+10_000, 0)).State()
	if _, visible := ostAlice.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: string(aliceIDBytes)}]; visible {
		t.Fatal("alice must be hidden by tombstone in oplog.Evaluator state")
	}

	// Case 2: Device permanently revoked; a late DevicePut with a HIGHER HLC is
	// accepted by the authority. Permanent revoke is monotone in core/oplog, so
	// the device stays revoked and is NEVER resurrected.
	bob, err := svc.CreateUser(ctx, op, h.netHex, users.CreateUserInput{DisplayName: "bob"}, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	dev, err := svc.CreateDevice(ctx, op, h.netHex, bob.ID, users.CreateDeviceInput{
		Kind: users.DeviceKindLinux, Label: "laptop", Manual: true,
	}, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RevokeDevice(ctx, op, h.netHex, dev.ID, users.RevokeDeviceInput{Mode: users.RevokeModeRevoke}, "192.0.2.1"); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	devIDBytes, _ := hex.DecodeString(dev.ID)
	lateLabel := "resurrected-laptop"
	lateDevOp, err := controlplane.BuildDevicePutOp(controlplane.DevicePut{
		DeviceID: devIDBytes,
		Label:    &lateLabel,
		Time:     hlc.New(h.now.UnixMilli()+50_000, 0).Uint64(),
	})
	if err != nil {
		t.Fatal(err)
	}
	h.submitRootOp(lateDevOp)

	if _, err := svc.ProjectNetwork(ctx, h.netHex); err != nil {
		t.Fatalf("ProjectNetwork: %v", err)
	}
	gotDev, err := store.GetDevice(ctx, h.netHex, dev.ID)
	if err != nil || !gotDev.Revoked || gotDev.Label != "laptop" {
		t.Fatalf("permanently revoked device must NOT be resurrected even by higher-HLC Put: %+v err=%v", gotDev, err)
	}
}

func TestSubmitReportedFailedButAccepted(t *testing.T) {
	h := newLocalAuthorityHarness(t, chain.RoleAdmin, "users:write")
	store := newFakeUsersStore()
	rng := seqReader(30)
	svc := users.NewService(
		store,
		&fakeAuditStore{},
		func(context.Context, string) (users.Submitter, error) { return h.submitter, nil },
		authz.NewDefaultPolicy(),
		fixedClock{t: h.now},
		&rng,
	)
	ctx := context.Background()
	op := ownerSubject(h.netHex)

	alice, err := svc.CreateUser(ctx, op, h.netHex, users.CreateUserInput{DisplayName: "alice"}, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}

	// Simulate transport failure AFTER the authority accepted UpdateUser.
	h.mu.Lock()
	h.dropNextSubmitResp = true
	h.mu.Unlock()
	if _, err := svc.UpdateUser(ctx, op, h.netHex, alice.ID, users.UpdateUserInput{
		DisplayName: strPtr("alice-accepted-despite-error"),
		Status:      strPtr(users.UserStatusSuspended),
	}, "192.0.2.1"); err == nil {
		t.Fatal("expected error when submit response was dropped")
	}

	// DB was NOT written optimistically by the failed handler.
	beforeProj, err := store.GetUser(ctx, h.netHex, alice.ID)
	if err != nil || beforeProj.DisplayName != "alice" || beforeProj.Status != users.UserStatusActive {
		t.Fatalf("failed handler must not write unprojected state: %+v err=%v", beforeProj, err)
	}

	// Projector converges the DB to the accepted oplog state with NO stale
	// mutation reservation blocking anything.
	if _, err := svc.ProjectNetwork(ctx, h.netHex); err != nil {
		t.Fatalf("ProjectNetwork: %v", err)
	}
	afterProj, err := store.GetUser(ctx, h.netHex, alice.ID)
	if err != nil || afterProj.DisplayName != "alice-accepted-despite-error" || afterProj.Status != users.UserStatusSuspended {
		t.Fatalf("expected DB converged after projection: %+v err=%v", afterProj, err)
	}

	// Next mutation (emergency RevokeUser) resends PendingOp (SubmitDuplicate),
	// commits the chain cursor, and revokes cleanly.
	if err := svc.RevokeUser(ctx, op, h.netHex, alice.ID, "192.0.2.1"); err != nil {
		t.Fatalf("RevokeUser after ambiguous submit convergence: %v", err)
	}
	revokedAlice, err := store.GetUser(ctx, h.netHex, alice.ID)
	if err != nil || !revokedAlice.Revoked {
		t.Fatalf("expected alice revoked: %+v err=%v", revokedAlice, err)
	}

	// Same scenario for CreateDevice: slot reservation is kept during the
	// ambiguous failure so no concurrent create reuses slot 0, then cleared
	// automatically when the projector observes the accepted device.
	bob, err := svc.CreateUser(ctx, op, h.netHex, users.CreateUserInput{DisplayName: "bob"}, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.dropNextSubmitResp = true
	h.mu.Unlock()
	if _, err := svc.CreateDevice(ctx, op, h.netHex, bob.ID, users.CreateDeviceInput{
		Kind: users.DeviceKindLinux, Label: "ambiguous-dev", Manual: true,
	}, "192.0.2.1"); err == nil {
		t.Fatal("expected error on dropped CreateDevice response")
	}
	if len(store.resvs) != 1 {
		t.Fatalf("expected slot reservation retained during ambiguous CreateDevice, got %d", len(store.resvs))
	}
	if _, err := svc.ProjectNetwork(ctx, h.netHex); err != nil {
		t.Fatalf("ProjectNetwork after ambiguous CreateDevice: %v", err)
	}
	if len(store.resvs) != 0 {
		t.Fatalf("expected slot reservation cleared once projector observed device, got %+v", store.resvs)
	}
	bobDevs, err := store.ListDevices(ctx, h.netHex, bob.ID)
	if err != nil || len(bobDevs) != 1 || bobDevs[0].Slot != 0 || bobDevs[0].Label != "ambiguous-dev" {
		t.Fatalf("expected ambiguous device projected at slot 0: %+v err=%v", bobDevs, err)
	}
	// Next CreateDevice safely gets slot 1.
	d1, err := svc.CreateDevice(ctx, op, h.netHex, bob.ID, users.CreateDeviceInput{
		Kind: users.DeviceKindAndroid, Label: "second-dev", Manual: true,
	}, "192.0.2.1")
	if err != nil || d1.Slot != 1 {
		t.Fatalf("expected next device at slot 1: %+v err=%v", d1, err)
	}
}

func TestMeshctlOriginatedChangesAndLWWProjection(t *testing.T) {
	h := newLocalAuthorityHarness(t, chain.RoleAdmin, "users:write")
	store := newFakeUsersStore()
	rng := seqReader(40)
	svc := users.NewService(
		store,
		&fakeAuditStore{},
		func(context.Context, string) (users.Submitter, error) { return h.submitter, nil },
		authz.NewDefaultPolicy(),
		fixedClock{t: h.now},
		&rng,
	)
	ctx := context.Background()
	op := ownerSubject(h.netHex)

	// 1. meshctl creates a user with only display_name and tags (partial Put).
	cliUID := bytes.Repeat([]byte{0x77}, 16)
	cliUIDHex := hex.EncodeToString(cliUID)
	cliName := "cli-alice"
	put1, err := controlplane.BuildUserPutOp(controlplane.UserPut{
		UserID:      cliUID,
		DisplayName: &cliName,
		SetTags:     true,
		Tags:        []string{"env:lab"},
		Time:        hlc.New(h.now.UnixMilli()+10, 0).Uint64(),
	})
	if err != nil {
		t.Fatal(err)
	}
	h.submitRootOp(put1)

	// 2. meshctl creates a device on slot 0 for that user.
	cliDevID := bytes.Repeat([]byte{0x88}, 16)
	cliDevHex := hex.EncodeToString(cliDevID)
	cliLabel := "cli-router"
	slot0 := uint64(0)
	slotGen0 := uint64(0)
	manualTrue := true
	devPut, err := controlplane.BuildDevicePutOp(controlplane.DevicePut{
		DeviceID: cliDevID,
		UserID:   cliUID,
		Kind:     controlplane.DeviceKindOpenWrt,
		Label:    &cliLabel,
		Slot:     &slot0,
		SlotGen:  &slotGen0,
		Manual:   &manualTrue,
		Time:     hlc.New(h.now.UnixMilli()+20, 0).Uint64(),
	})
	if err != nil {
		t.Fatal(err)
	}
	h.submitRootOp(devPut)

	// Projection discovers both meshctl entities and defaults omitted status to active.
	if _, err := svc.ProjectNetwork(ctx, h.netHex); err != nil {
		t.Fatalf("ProjectNetwork: %v", err)
	}
	// Idempotent second projection.
	if _, err := svc.ProjectNetwork(ctx, h.netHex); err != nil {
		t.Fatalf("second ProjectNetwork: %v", err)
	}
	u, err := svc.GetUser(ctx, op, h.netHex, cliUIDHex)
	if err != nil || u.DisplayName != cliName || u.Status != users.UserStatusActive || len(u.Tags) != 1 || u.Tags[0] != "env:lab" {
		t.Fatalf("unexpected projected meshctl user: %+v err=%v", u, err)
	}
	devs, err := svc.ListDevices(ctx, op, h.netHex, cliUIDHex)
	if err != nil || len(devs.Items) != 1 || devs.Items[0].ID != cliDevHex || devs.Items[0].Slot != 0 {
		t.Fatalf("unexpected projected meshctl devices: %+v err=%v", devs, err)
	}

	// API CreateDevice sees meshctl's slot 0 and allocates slot 1 safely.
	apiDev, err := svc.CreateDevice(ctx, op, h.netHex, cliUIDHex, users.CreateDeviceInput{
		Kind: users.DeviceKindLinux, Label: "api-laptop", Manual: true,
	}, "192.0.2.1")
	if err != nil || apiDev.Slot != 1 {
		t.Fatalf("expected API device allocated on slot 1 after meshctl slot 0, got %+v err=%v", apiDev, err)
	}

	// 3. Concurrent meshctl update with higher HLC beats API update on display_name,
	// while API update still wins status -> response returns the EXACT merged LWW winner.
	winnerName := "meshctl-wins-name"
	putName, err := controlplane.BuildUserPutOp(controlplane.UserPut{
		UserID:      cliUID,
		DisplayName: &winnerName,
		Time:        hlc.New(h.now.UnixMilli()+50_000, 0).Uint64(),
	})
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.beforeSubmitFn = func(*sync.SubmitOpRequest) {
		h.submitRootOp(putName)
	}
	h.mu.Unlock()
	merged, err := svc.UpdateUser(ctx, op, h.netHex, cliUIDHex, users.UpdateUserInput{
		DisplayName: strPtr("api-loses-name"),
		Status:      strPtr(users.UserStatusSuspended),
	}, "192.0.2.1")
	h.mu.Lock()
	h.beforeSubmitFn = nil
	h.mu.Unlock()
	if err != nil {
		t.Fatalf("partial LWW winning UpdateUser failed: %v", err)
	}
	if merged.DisplayName != winnerName || merged.Status != users.UserStatusSuspended {
		t.Fatalf("UpdateUser must return evaluated LWW winner, got %+v", merged)
	}

	// 4. API update where EVERY touched field loses LWW returns ErrConflict.
	winnerName2 := "meshctl-wins-all"
	putName2, err := controlplane.BuildUserPutOp(controlplane.UserPut{
		UserID:      cliUID,
		DisplayName: &winnerName2,
		Time:        hlc.New(h.now.UnixMilli()+100_000, 0).Uint64(),
	})
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.beforeSubmitFn = func(*sync.SubmitOpRequest) {
		h.submitRootOp(putName2)
	}
	h.mu.Unlock()
	_, err = svc.UpdateUser(ctx, op, h.netHex, cliUIDHex, users.UpdateUserInput{
		DisplayName: strPtr("api-loses-all"),
	}, "192.0.2.1")
	h.mu.Lock()
	h.beforeSubmitFn = nil
	h.mu.Unlock()
	if !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("UpdateUser losing all fields must return ErrConflict, got %v", err)
	}
	afterLose, _ := svc.GetUser(ctx, op, h.netHex, cliUIDHex)
	if afterLose.DisplayName != winnerName2 {
		t.Fatalf("DB diverged from LWW winner: got %+v", afterLose)
	}

	// 5. meshctl revokes user; subsequent API UpdateUser refuses without writing.
	tombOp, err := controlplane.BuildUserTombstoneOp(controlplane.UserTombstone{
		UserID: cliUID,
		Time:   hlc.New(h.now.UnixMilli()+200_000, 0).Uint64(),
	})
	if err != nil {
		t.Fatal(err)
	}
	h.submitRootOp(tombOp)
	if _, err := svc.UpdateUser(ctx, op, h.netHex, cliUIDHex, users.UpdateUserInput{
		Status: strPtr(users.UserStatusActive),
	}, "192.0.2.1"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("UpdateUser after meshctl revoke: got %v, want ErrConflict", err)
	}
	gotRev, _ := svc.GetUser(ctx, op, h.netHex, cliUIDHex)
	if !gotRev.Revoked {
		t.Fatalf("expected user projected as revoked after meshctl tombstone: %+v", gotRev)
	}
}

func TestAuthorityUnreachablePreservesProjectionAndFailsClosed(t *testing.T) {
	h := newLocalAuthorityHarness(t, chain.RoleAdmin, "users:write")
	store := newFakeUsersStore()
	rng := seqReader(50)
	svc := users.NewService(
		store,
		&fakeAuditStore{},
		func(context.Context, string) (users.Submitter, error) { return h.submitter, nil },
		authz.NewDefaultPolicy(),
		fixedClock{t: h.now},
		&rng,
	)
	svc.SetNetworkLister(func(context.Context) ([]string, error) {
		return []string{h.netHex}, nil
	})
	ctx := context.Background()
	op := ownerSubject(h.netHex)

	alice, err := svc.CreateUser(ctx, op, h.netHex, users.CreateUserInput{DisplayName: "alice"}, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}

	h.mu.Lock()
	h.unreachable = true
	h.mu.Unlock()

	// Reads continue to serve the last projected DB state.
	got, err := svc.GetUser(ctx, op, h.netHex, alice.ID)
	if err != nil || got.DisplayName != "alice" || got.Revoked {
		t.Fatalf("GetUser while authority unreachable: %+v err=%v", got, err)
	}
	list, err := svc.ListUsers(ctx, op, h.netHex, "")
	if err != nil || len(list.Items) != 1 {
		t.Fatalf("ListUsers while authority unreachable: %+v err=%v", list, err)
	}

	// Mutations fail closed with ErrUnavailable.
	if _, err := svc.CreateUser(ctx, op, h.netHex, users.CreateUserInput{DisplayName: "bob"}, "192.0.2.1"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("CreateUser while unreachable: got %v, want ErrUnavailable", err)
	}
	if _, err := svc.UpdateUser(ctx, op, h.netHex, alice.ID, users.UpdateUserInput{DisplayName: strPtr("x")}, "192.0.2.1"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("UpdateUser while unreachable: got %v, want ErrUnavailable", err)
	}
	if err := svc.RevokeUser(ctx, op, h.netHex, alice.ID, "192.0.2.1"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("RevokeUser while unreachable: got %v, want ErrUnavailable", err)
	}

	// ProjectAllNetworks reports error and preserves existing projected rows untouched.
	rep := svc.ProjectAllNetworks(ctx)
	if rep.Networks != 1 || rep.Failed != 1 || rep.Projected != 0 || len(rep.Errors) != 1 {
		t.Fatalf("unexpected ProjectReport while unreachable: %+v", rep)
	}
	after, err := store.GetUser(ctx, h.netHex, alice.ID)
	if err != nil || after.DisplayName != "alice" || after.Revoked {
		t.Fatalf("projection must remain intact while authority unreachable: %+v err=%v", after, err)
	}
}

func TestEvaluateProjectionGraceFieldsFromWinningGenOp(t *testing.T) {
	h := newLocalAuthorityHarness(t, chain.RoleAdmin, "users:write")
	uid := bytes.Repeat([]byte{0xa1}, 16)
	name := "grace-user"
	gen1 := uint64(1)
	grace60 := uint64(60)
	gen2 := uint64(2)

	put1, err := controlplane.BuildUserPutOp(controlplane.UserPut{
		UserID:      uid,
		DisplayName: &name,
		Status:      controlplane.UserStatusActive,
		CredGen:     &gen1,
		CredGrace:   &grace60,
		Time:        hlc.New(h.now.UnixMilli()+10, 0).Uint64(),
	})
	if err != nil {
		t.Fatal(err)
	}
	h.submitRootOp(put1)

	snap1, err := h.submitter.SyncOplog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	proj1, err := users.EvaluateProjection(snap1, h.now)
	if err != nil {
		t.Fatal(err)
	}
	u1, ok := proj1.ActiveUser(hex.EncodeToString(uid))
	if !ok || u1.CredGen != 1 || u1.CredGraceSec == nil || *u1.CredGraceSec != 60 {
		t.Fatalf("expected cred_gen=1 grace=60, got %+v ok=%v", u1, ok)
	}

	// Second cred_gen bump omits grace -> grace clears to nil (matching compile.MetaFromOplog).
	put2, err := controlplane.BuildUserPutOp(controlplane.UserPut{
		UserID:  uid,
		CredGen: &gen2,
		Time:    hlc.New(h.now.UnixMilli()+20, 0).Uint64(),
	})
	if err != nil {
		t.Fatal(err)
	}
	h.submitRootOp(put2)

	snap2, err := h.submitter.SyncOplog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	proj2, err := users.EvaluateProjection(snap2, h.now)
	if err != nil {
		t.Fatal(err)
	}
	u2, ok := proj2.ActiveUser(hex.EncodeToString(uid))
	if !ok || u2.CredGen != 2 || u2.CredGraceSec != nil {
		t.Fatalf("expected cred_gen=2 grace=nil, got %+v ok=%v", u2, ok)
	}
}

func strPtr(s string) *string { return &s }

type raceFakeUsersStore struct {
	*fakeUsersStore
	mu          gosync.Mutex
	onApplyHook func(proj *users.Projection) error
}

func (r *raceFakeUsersStore) ApplyProjection(ctx context.Context, networkID string, proj *users.Projection) error {
	r.mu.Lock()
	fn := r.onApplyHook
	r.mu.Unlock()
	if fn != nil {
		if err := fn(proj); err != nil {
			return err
		}
	}
	return r.fakeUsersStore.ApplyProjection(ctx, networkID, proj)
}

func TestPostSubmitProjectionRaceDeterministic(t *testing.T) {
	ctx := context.Background()
	op := func(netHex string) *authz.Subject { return ownerSubject(netHex) }

	// Subtest A: ApplyProjection loses to a concurrent projector on EVERY post-submit
	// attempt (exhausting maxProjectionAttempts), while the concurrent projector has
	// already applied the accepted op into Store. None of the 5 mutations may return
	// ErrConflict or any error.
	t.Run("all_attempts_exhausted_store_already_projected", func(t *testing.T) {
		h := newLocalAuthorityHarness(t, chain.RoleAdmin, "users:write")
		base := newFakeUsersStore()
		store := &raceFakeUsersStore{fakeUsersStore: base}
		auditor := &fakeAuditStore{}
		rng := seqReader(70)
		svc := users.NewService(
			store,
			auditor,
			func(context.Context, string) (users.Submitter, error) { return h.submitter, nil },
			authz.NewDefaultPolicy(),
			fixedClock{t: h.now},
			&rng,
		)
		owner := op(h.netHex)

		var staleEnabled bool
		var staleCount int
		enablePostSubmitStale := func() {
			store.mu.Lock()
			staleEnabled = true
			staleCount = 0
			store.mu.Unlock()
		}
		disablePostSubmitStale := func() int {
			store.mu.Lock()
			staleEnabled = false
			c := staleCount
			store.mu.Unlock()
			return c
		}
		store.mu.Lock()
		store.onApplyHook = func(proj *users.Projection) error {
			store.mu.Lock()
			on := staleEnabled
			if on {
				staleCount++
			}
			store.mu.Unlock()
			if !on {
				return nil
			}
			// Apply proj into base so Store has the projected state, then fail with
			// ErrStaleProjection to simulate another instance winning the DB race first.
			if err := base.ApplyProjection(ctx, h.netHex, proj); err != nil {
				return err
			}
			return users.ErrStaleProjection
		}
		store.mu.Unlock()

		// 1. CreateUser
		h.mu.Lock()
		h.afterSubmitFn = func(*sync.SubmitOpRequest, *sync.SubmitOpResponse) { enablePostSubmitStale() }
		h.mu.Unlock()
		alice, err := svc.CreateUser(ctx, owner, h.netHex, users.CreateUserInput{DisplayName: "alice"}, "192.0.2.1")
		if c := disablePostSubmitStale(); err != nil || c < 5 {
			t.Fatalf("CreateUser under exhausted ErrStaleProjection: user=%+v err=%v staleCalls=%d", alice, err, c)
		}

		// 2. UpdateUser
		enablePostSubmitStale()
		h.mu.Lock()
		h.afterSubmitFn = nil
		h.mu.Unlock()
		disablePostSubmitStale()
		h.mu.Lock()
		h.afterSubmitFn = func(*sync.SubmitOpRequest, *sync.SubmitOpResponse) { enablePostSubmitStale() }
		h.mu.Unlock()
		updated, err := svc.UpdateUser(ctx, owner, h.netHex, alice.ID, users.UpdateUserInput{DisplayName: strPtr("alice-v2")}, "192.0.2.1")
		if c := disablePostSubmitStale(); err != nil || updated.DisplayName != "alice-v2" || c < 5 {
			t.Fatalf("UpdateUser under exhausted ErrStaleProjection: user=%+v err=%v staleCalls=%d", updated, err, c)
		}

		// 3. CreateDevice
		dev, err := svc.CreateDevice(ctx, owner, h.netHex, alice.ID, users.CreateDeviceInput{
			Kind: users.DeviceKindLinux, Label: "laptop", Manual: true,
		}, "192.0.2.1")
		if c := disablePostSubmitStale(); err != nil || dev.Slot != 0 || c < 5 {
			t.Fatalf("CreateDevice under exhausted ErrStaleProjection: dev=%+v err=%v staleCalls=%d", dev, err, c)
		}

		// 4. RevokeDevice
		err = svc.RevokeDevice(ctx, owner, h.netHex, dev.ID, users.RevokeDeviceInput{Mode: users.RevokeModeRevoke}, "192.0.2.1")
		if c := disablePostSubmitStale(); err != nil || c < 5 {
			t.Fatalf("RevokeDevice under exhausted ErrStaleProjection: err=%v staleCalls=%d", err, c)
		}

		// 5. RevokeUser
		err = svc.RevokeUser(ctx, owner, h.netHex, alice.ID, "192.0.2.1")
		if c := disablePostSubmitStale(); err != nil || c < 5 {
			t.Fatalf("RevokeUser under exhausted ErrStaleProjection: err=%v staleCalls=%d", err, c)
		}

		h.mu.Lock()
		h.afterSubmitFn = nil
		h.mu.Unlock()
		if len(auditor.entries) != 5 {
			t.Fatalf("expected 5 audit entries, got %d", len(auditor.entries))
		}
		for i, e := range auditor.entries {
			if e.Outcome != audit.OutcomeSuccess {
				t.Fatalf("audit entry %d outcome=%s, want success", i, e.Outcome)
			}
		}
	})

	// Subtest B: ApplyProjection rejects post-submit projection with ErrStaleProjection on
	// EVERY attempt WITHOUT writing the entity into Store (simulating a concurrent
	// projector winning the DB watermark race before projecting this op). All 5 operations
	// must still succeed without returning ErrConflict, and CreateDevice must keep its slot
	// reservation so the next CreateDevice allocates slot 1 (no slot duplication).
	t.Run("all_attempts_exhausted_store_not_yet_projected", func(t *testing.T) {
		h := newLocalAuthorityHarness(t, chain.RoleAdmin, "users:write")
		base := newFakeUsersStore()
		store := &raceFakeUsersStore{fakeUsersStore: base}
		auditor := &fakeAuditStore{}
		rng := seqReader(80)
		svc := users.NewService(
			store,
			auditor,
			func(context.Context, string) (users.Submitter, error) { return h.submitter, nil },
			authz.NewDefaultPolicy(),
			fixedClock{t: h.now},
			&rng,
		)
		owner := op(h.netHex)

		var rejectPost bool
		var rejectCount int
		setReject := func(v bool) int {
			store.mu.Lock()
			rejectPost = v
			c := rejectCount
			if v {
				rejectCount = 0
			}
			store.mu.Unlock()
			return c
		}
		store.mu.Lock()
		store.onApplyHook = func(*users.Projection) error {
			store.mu.Lock()
			rej := rejectPost
			if rej {
				rejectCount++
			}
			store.mu.Unlock()
			if rej {
				return users.ErrStaleProjection
			}
			return nil
		}
		store.mu.Unlock()

		// 1. CreateUser (postProj rejects without storing in base).
		h.mu.Lock()
		h.afterSubmitFn = func(*sync.SubmitOpRequest, *sync.SubmitOpResponse) { setReject(true) }
		h.mu.Unlock()
		alice, err := svc.CreateUser(ctx, owner, h.netHex, users.CreateUserInput{DisplayName: "alice"}, "192.0.2.1")
		if c := setReject(false); err != nil || alice.DisplayName != "alice" || c < 5 {
			t.Fatalf("CreateUser without Store apply: user=%+v err=%v rejects=%d", alice, err, c)
		}
		// Let prep projection sync alice cleanly on next call, then reject postProj again.
		// 2. UpdateUser
		updated, err := svc.UpdateUser(ctx, owner, h.netHex, alice.ID, users.UpdateUserInput{DisplayName: strPtr("alice-v2")}, "192.0.2.1")
		if c := setReject(false); err != nil || updated.DisplayName != "alice-v2" || c < 5 {
			t.Fatalf("UpdateUser without Store apply: user=%+v err=%v rejects=%d", updated, err, c)
		}

		// 3. CreateDevice (slot 0 reservation MUST be retained when ApplyProjection fails).
		dev0, err := svc.CreateDevice(ctx, owner, h.netHex, alice.ID, users.CreateDeviceInput{
			Kind: users.DeviceKindLinux, Label: "dev0", Manual: true,
		}, "192.0.2.1")
		if c := setReject(false); err != nil || dev0.Slot != 0 || c < 5 {
			t.Fatalf("CreateDevice dev0 without Store apply: dev=%+v err=%v rejects=%d", dev0, err, c)
		}
		if _, reserved := base.resvs[dev0.ID]; !reserved {
			t.Fatalf("slot reservation for dev0 must be retained when ApplyProjection failed")
		}

		// Subsequent CreateDevice sees dev0 via preProj (or slot reservation) and gets slot 1.
		dev1, err := svc.CreateDevice(ctx, owner, h.netHex, alice.ID, users.CreateDeviceInput{
			Kind: users.DeviceKindAndroid, Label: "dev1", Manual: true,
		}, "192.0.2.1")
		if c := setReject(false); err != nil || dev1.Slot != 1 || c < 5 {
			t.Fatalf("CreateDevice dev1: dev=%+v err=%v rejects=%d", dev1, err, c)
		}

		// 4. RevokeDevice
		err = svc.RevokeDevice(ctx, owner, h.netHex, dev0.ID, users.RevokeDeviceInput{Mode: users.RevokeModeTombstone}, "192.0.2.1")
		if c := setReject(false); err != nil || c < 5 {
			t.Fatalf("RevokeDevice without Store apply: err=%v rejects=%d", err, c)
		}

		// 5. RevokeUser
		err = svc.RevokeUser(ctx, owner, h.netHex, alice.ID, "192.0.2.1")
		if c := setReject(false); err != nil || c < 5 {
			t.Fatalf("RevokeUser without Store apply: err=%v rejects=%d", err, c)
		}
		h.mu.Lock()
		h.afterSubmitFn = nil
		h.mu.Unlock()
	})

	// Subtest C: Negative safety invariants still return ErrConflict / ErrUnavailable
	// even when ApplyProjection returns ErrStaleProjection.
	t.Run("negative_invariants_preserved", func(t *testing.T) {
		h := newLocalAuthorityHarness(t, chain.RoleAdmin, "users:write")
		base := newFakeUsersStore()
		store := &raceFakeUsersStore{fakeUsersStore: base}
		rng := seqReader(90)
		svc := users.NewService(
			store,
			&fakeAuditStore{},
			func(context.Context, string) (users.Submitter, error) { return h.submitter, nil },
			authz.NewDefaultPolicy(),
			fixedClock{t: h.now},
			&rng,
		)
		owner := op(h.netHex)

		alice, err := svc.CreateUser(ctx, owner, h.netHex, users.CreateUserInput{DisplayName: "alice"}, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}

		// Case 1: Concurrent LWW loss on UpdateUser + ErrStaleProjection (even with
		// the winner already in Store) still returns ErrConflict, never false success.
		aliceBytes, _ := hex.DecodeString(alice.ID)
		higherName := "root-wins"
		higherOp, err := controlplane.BuildUserPutOp(controlplane.UserPut{
			UserID: aliceBytes, DisplayName: &higherName, Time: alice.OpTime + 50_000,
		})
		if err != nil {
			t.Fatal(err)
		}
		var rejectPost bool
		var applyWinnerOnStale bool
		store.mu.Lock()
		store.onApplyHook = func(proj *users.Projection) error {
			store.mu.Lock()
			rej := rejectPost
			applyWin := applyWinnerOnStale
			store.mu.Unlock()
			if rej {
				if applyWin {
					_ = base.ApplyProjection(ctx, h.netHex, proj)
				}
				return users.ErrStaleProjection
			}
			return nil
		}
		store.mu.Unlock()

		h.mu.Lock()
		h.beforeSubmitFn = func(*sync.SubmitOpRequest) { h.submitRootOp(higherOp) }
		h.afterSubmitFn = func(*sync.SubmitOpRequest, *sync.SubmitOpResponse) {
			store.mu.Lock()
			rejectPost = true
			applyWinnerOnStale = true
			store.mu.Unlock()
		}
		h.mu.Unlock()

		_, err = svc.UpdateUser(ctx, owner, h.netHex, alice.ID, users.UpdateUserInput{DisplayName: strPtr("api-loses")}, "192.0.2.1")
		store.mu.Lock()
		rejectPost = false
		applyWinnerOnStale = false
		store.mu.Unlock()
		h.mu.Lock()
		h.beforeSubmitFn = nil
		h.afterSubmitFn = nil
		h.mu.Unlock()
		if !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("LWW loss during ErrStaleProjection: got %v, want ErrConflict", err)
		}

		// Case 2: Concurrent user revoke + ErrStaleProjection on CreateDevice (without
		// parent revocation projected in Store yet) still returns ErrConflict via fresh
		// authority sync and releases the slot reservation.
		tombOp, err := controlplane.BuildUserTombstoneOp(controlplane.UserTombstone{
			UserID: aliceBytes, Time: alice.OpTime + 60_000,
		})
		if err != nil {
			t.Fatal(err)
		}
		h.mu.Lock()
		h.beforeSubmitFn = func(*sync.SubmitOpRequest) {
			h.submitRootOp(tombOp)
		}
		h.afterSubmitFn = func(*sync.SubmitOpRequest, *sync.SubmitOpResponse) {
			store.mu.Lock()
			rejectPost = true
			store.mu.Unlock()
		}
		h.mu.Unlock()

		_, err = svc.CreateDevice(ctx, owner, h.netHex, alice.ID, users.CreateDeviceInput{
			Kind: users.DeviceKindLinux, Label: "blocked-dev", Manual: true,
		}, "192.0.2.1")
		store.mu.Lock()
		rejectPost = false
		store.mu.Unlock()
		h.mu.Lock()
		h.beforeSubmitFn = nil
		h.afterSubmitFn = nil
		h.mu.Unlock()
		if !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("CreateDevice on concurrently revoked user: got %v, want ErrConflict", err)
		}
		if len(base.resvs) != 0 {
			t.Fatalf("expected slot reservation released on revoked user conflict, got %+v", base.resvs)
		}

		// Case 3: Accepted CreateDevice whose op is not yet visible in a lagging
		// snapshot during ErrStaleProjection returns ErrOutcomeUnconfirmed / ErrUnavailable
		// (never ErrConflict) and retains the slot reservation.
		bob, err := svc.CreateUser(ctx, owner, h.netHex, users.CreateUserInput{DisplayName: "bob"}, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		staleSnap, err := h.submitter.SyncOplog(ctx)
		if err != nil {
			t.Fatal(err)
		}
		lagSub := &laggingSyncSubmitter{Submitter: h.submitter, staleSnap: staleSnap}
		lagSvc := users.NewService(
			store,
			&fakeAuditStore{},
			func(context.Context, string) (users.Submitter, error) { return lagSub, nil },
			authz.NewDefaultPolicy(),
			fixedClock{t: h.now},
			&rng,
		)
		lagSub.onSubmitDevice = func() {
			store.mu.Lock()
			rejectPost = true
			store.mu.Unlock()
		}
		_, err = lagSvc.CreateDevice(ctx, owner, h.netHex, bob.ID, users.CreateDeviceInput{
			Kind: users.DeviceKindLinux, Label: "lagging-dev", Manual: true,
		}, "192.0.2.1")
		store.mu.Lock()
		rejectPost = false
		store.mu.Unlock()
		if !errors.Is(err, users.ErrOutcomeUnconfirmed) || !errors.Is(err, domain.ErrUnavailable) || errors.Is(err, domain.ErrConflict) {
			t.Fatalf("unprojected lagging snapshot during ErrStaleProjection: got %v, want ErrOutcomeUnconfirmed/ErrUnavailable (not ErrConflict)", err)
		}
		if len(base.resvs) != 1 {
			t.Fatalf("expected slot reservation retained when accepted device op not yet visible, got %+v", base.resvs)
		}

		// Case 4: Fresh sync fails after ErrStaleProjection -> returns ErrOutcomeUnconfirmed
		// (503, not 409) and retains the slot reservation.
		syncCalls := 0
		failFreshSub := &failAfterKSyncSubmitter{
			Submitter: h.submitter,
			onSync: func() error {
				syncCalls++
				// preProj succeeds (call 1), postProj retries fail ApplyProjection (calls 2..6),
				// then fresh sync (call 7) fails.
				if syncCalls >= 7 {
					return errors.New("authority unreachable on fresh sync")
				}
				return nil
			},
		}
		failFreshSvc := users.NewService(
			store,
			&fakeAuditStore{},
			func(context.Context, string) (users.Submitter, error) { return failFreshSub, nil },
			authz.NewDefaultPolicy(),
			fixedClock{t: h.now},
			&rng,
		)
		h.mu.Lock()
		h.afterSubmitFn = func(*sync.SubmitOpRequest, *sync.SubmitOpResponse) {
			store.mu.Lock()
			rejectPost = true
			store.mu.Unlock()
		}
		h.mu.Unlock()
		_, err = failFreshSvc.CreateDevice(ctx, owner, h.netHex, bob.ID, users.CreateDeviceInput{
			Kind: users.DeviceKindAndroid, Label: "sync-fail-dev", Manual: true,
		}, "192.0.2.1")
		store.mu.Lock()
		rejectPost = false
		store.mu.Unlock()
		h.mu.Lock()
		h.afterSubmitFn = nil
		h.mu.Unlock()
		if !errors.Is(err, users.ErrOutcomeUnconfirmed) || !errors.Is(err, domain.ErrUnavailable) || errors.Is(err, domain.ErrConflict) {
			t.Fatalf("fresh sync failure after ErrStaleProjection: got %v, want ErrOutcomeUnconfirmed", err)
		}
		if len(base.resvs) != 1 {
			t.Fatalf("expected slot reservation retained on fresh sync failure, got %+v", base.resvs)
		}

		// Case 5: RevokeUser tombstone beaten by a newer Put + ErrStaleProjection
		// (even when DB already holds Revoked=true) returns ErrConflict, never false success.
		carol, err := svc.CreateUser(ctx, owner, h.netHex, users.CreateUserInput{DisplayName: "carol"}, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		carolBytes, _ := hex.DecodeString(carol.ID)
		newerName := "carol-resurrected"
		newerPut, err := controlplane.BuildUserPutOp(controlplane.UserPut{
			UserID: carolBytes, DisplayName: &newerName, Status: controlplane.UserStatusActive, Time: carol.OpTime + 500_000,
		})
		if err != nil {
			t.Fatal(err)
		}
		store.mu.Lock()
		store.onApplyHook = func(*users.Projection) error {
			store.mu.Lock()
			rej := rejectPost
			store.mu.Unlock()
			if rej {
				return users.ErrStaleProjection
			}
			return nil
		}
		store.mu.Unlock()
		h.mu.Lock()
		h.afterSubmitFn = func(*sync.SubmitOpRequest, *sync.SubmitOpResponse) {
			// Simulate concurrent newer Put winning over the tombstone on the authority,
			// while Store keeps Revoked=true (causing ApplyProjection -> ErrStaleProjection).
			h.submitRootOp(newerPut)
			store.mu.Lock()
			u := base.users[carol.ID]
			u.Revoked = true
			base.users[carol.ID] = u
			rejectPost = true
			store.mu.Unlock()
		}
		h.mu.Unlock()
		err = svc.RevokeUser(ctx, owner, h.netHex, carol.ID, "192.0.2.1")
		store.mu.Lock()
		rejectPost = false
		store.mu.Unlock()
		h.mu.Lock()
		h.afterSubmitFn = nil
		h.mu.Unlock()
		if !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("RevokeUser tombstone beaten by newer Put: got %v, want ErrConflict", err)
		}

		// Case 6: RevokeDevice tombstone beaten by a newer Put + ErrStaleProjection
		// returns ErrConflict, never false success.
		dave, err := svc.CreateUser(ctx, owner, h.netHex, users.CreateUserInput{DisplayName: "dave"}, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		daveDev, err := svc.CreateDevice(ctx, owner, h.netHex, dave.ID, users.CreateDeviceInput{
			Kind: users.DeviceKindLinux, Label: "dave-dev", Manual: true,
		}, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		daveDevBytes, _ := hex.DecodeString(daveDev.ID)
		newerLabel := "dave-dev-resurrected"
		newerDevPut, err := controlplane.BuildDevicePutOp(controlplane.DevicePut{
			DeviceID: daveDevBytes, Label: &newerLabel, Time: daveDev.OpTime + 500_000,
		})
		if err != nil {
			t.Fatal(err)
		}
		h.mu.Lock()
		h.afterSubmitFn = func(*sync.SubmitOpRequest, *sync.SubmitOpResponse) {
			h.submitRootOp(newerDevPut)
			store.mu.Lock()
			d := base.devices[daveDev.ID]
			d.Revoked = true
			base.devices[daveDev.ID] = d
			rejectPost = true
			store.mu.Unlock()
		}
		h.mu.Unlock()
		err = svc.RevokeDevice(ctx, owner, h.netHex, daveDev.ID, users.RevokeDeviceInput{Mode: users.RevokeModeTombstone}, "192.0.2.1")
		store.mu.Lock()
		rejectPost = false
		store.mu.Unlock()
		h.mu.Lock()
		h.afterSubmitFn = nil
		h.mu.Unlock()
		if !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("RevokeDevice tombstone beaten by newer Put: got %v, want ErrConflict", err)
		}
	})
}

func TestCreateDeviceSlotReleaseOnCancelAndProjectionBackoff(t *testing.T) {
	ctx := context.Background()
	ownerFn := func(netHex string) *authz.Subject { return ownerSubject(netHex) }

	t.Run("cancel_before_reserve_pending_releases_slot", func(t *testing.T) {
		h := newLocalAuthorityHarness(t, chain.RoleAdmin, "users:write")
		store := &cancelRejectingUsersStore{fakeUsersStore: newFakeUsersStore()}
		rng := seqReader(110)
		reqCtx, cancel := context.WithCancel(ctx)
		sub := &preReserveCancelSubmitter{
			Submitter: h.submitter,
			onSubmit:  func() { cancel() },
		}
		svc := users.NewService(
			store,
			&fakeAuditStore{},
			func(context.Context, string) (users.Submitter, error) { return sub, nil },
			authz.NewDefaultPolicy(),
			fixedClock{t: h.now},
			&rng,
		)
		alice, err := svc.CreateUser(ctx, ownerFn(h.netHex), h.netHex, users.CreateUserInput{DisplayName: "alice"}, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		sub.cancelNext = true
		_, err = svc.CreateDevice(reqCtx, ownerFn(h.netHex), h.netHex, alice.ID, users.CreateDeviceInput{
			Kind: users.DeviceKindLinux, Label: "canceled-dev", Manual: true,
		}, "192.0.2.1")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if len(store.resvs) != 0 {
			t.Fatalf("expected slot reservation released on pre-reserve cancel, got %+v", store.resvs)
		}
	})

	t.Run("submit_rejected_with_canceled_ctx_releases_slot", func(t *testing.T) {
		h := newLocalAuthorityHarness(t, chain.RoleAdmin, "users:write")
		store := &cancelRejectingUsersStore{fakeUsersStore: newFakeUsersStore()}
		rng := seqReader(120)
		reqCtx, cancel := context.WithCancel(ctx)
		sub := &rejectWithCancelSubmitter{
			Submitter: h.submitter,
			onSubmit:  func() { cancel() },
		}
		svc := users.NewService(
			store,
			&fakeAuditStore{},
			func(context.Context, string) (users.Submitter, error) { return sub, nil },
			authz.NewDefaultPolicy(),
			fixedClock{t: h.now},
			&rng,
		)
		alice, err := svc.CreateUser(ctx, ownerFn(h.netHex), h.netHex, users.CreateUserInput{DisplayName: "alice"}, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		sub.rejectNext = true
		_, err = svc.CreateDevice(reqCtx, ownerFn(h.netHex), h.netHex, alice.ID, users.CreateDeviceInput{
			Kind: users.DeviceKindLinux, Label: "rejected-dev", Manual: true,
		}, "192.0.2.1")
		if !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("expected ErrConflict on SubmitRejected, got %v", err)
		}
		if len(store.resvs) != 0 {
			t.Fatalf("expected slot reservation released on SubmitRejected even with canceled ctx, got %+v", store.resvs)
		}
	})

	t.Run("projection_retry_backoff_respects_ctx_done", func(t *testing.T) {
		h := newLocalAuthorityHarness(t, chain.RoleAdmin, "users:write")
		base := newFakeUsersStore()
		store := &raceFakeUsersStore{fakeUsersStore: base}
		rng := seqReader(130)
		svc := users.NewService(
			store,
			&fakeAuditStore{},
			func(context.Context, string) (users.Submitter, error) { return h.submitter, nil },
			authz.NewDefaultPolicy(),
			fixedClock{t: h.now},
			&rng,
		)
		owner := ownerFn(h.netHex)
		alice, err := svc.CreateUser(ctx, owner, h.netHex, users.CreateUserInput{DisplayName: "alice"}, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}

		reqCtx, cancel := context.WithCancel(ctx)
		var attempts []int
		var delays []time.Duration
		users.SetRetryWaitForTest(svc, func(c context.Context, attempt int, d time.Duration) error {
			attempts = append(attempts, attempt)
			delays = append(delays, d)
			if attempt == 1 {
				cancel()
			}
			return c.Err()
		})

		var rejectPost bool
		store.mu.Lock()
		store.onApplyHook = func(*users.Projection) error {
			store.mu.Lock()
			rej := rejectPost
			store.mu.Unlock()
			if rej {
				return users.ErrStaleProjection
			}
			return nil
		}
		store.mu.Unlock()
		h.mu.Lock()
		h.afterSubmitFn = func(*sync.SubmitOpRequest, *sync.SubmitOpResponse) {
			store.mu.Lock()
			rejectPost = true
			store.mu.Unlock()
		}
		h.mu.Unlock()

		_, err = svc.CreateDevice(reqCtx, owner, h.netHex, alice.ID, users.CreateDeviceInput{
			Kind: users.DeviceKindLinux, Label: "backoff-dev", Manual: true,
		}, "192.0.2.1")
		if !errors.Is(err, users.ErrOutcomeUnconfirmed) || !errors.Is(err, context.Canceled) {
			t.Fatalf("expected ErrOutcomeUnconfirmed wrapping context.Canceled, got %v", err)
		}
		if len(attempts) != 2 || delays[0] <= 0 || delays[1] <= 0 {
			t.Fatalf("expected 2 backoff waits, got attempts=%v delays=%v", attempts, delays)
		}
		if len(base.resvs) != 1 {
			t.Fatalf("expected post-submit slot reservation preserved on ctx cancel, got %+v", base.resvs)
		}
	})
}

type failAfterKSyncSubmitter struct {
	*controlplane.Submitter
	onSync func() error
}

func (f *failAfterKSyncSubmitter) SyncOplog(ctx context.Context) (*controlplane.OplogSnapshot, error) {
	if f.onSync != nil {
		if err := f.onSync(); err != nil {
			return nil, err
		}
	}
	return f.Submitter.SyncOplog(ctx)
}

func (f *failAfterKSyncSubmitter) SyncOplogWithWatermark(ctx context.Context, wm *controlplane.ProjectionWatermark) (*controlplane.OplogSnapshot, error) {
	if f.onSync != nil {
		if err := f.onSync(); err != nil {
			return nil, err
		}
	}
	return f.Submitter.SyncOplogWithWatermark(ctx, wm)
}

type cancelRejectingUsersStore struct {
	*fakeUsersStore
}

func (c *cancelRejectingUsersStore) ReleaseDeviceSlotReservation(ctx context.Context, networkID, deviceID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.fakeUsersStore.ReleaseDeviceSlotReservation(ctx, networkID, deviceID)
}

type preReserveCancelSubmitter struct {
	*controlplane.Submitter
	cancelNext bool
	onSubmit   func()
}

func (p *preReserveCancelSubmitter) SubmitDevicePut(ctx context.Context, in controlplane.DevicePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	if p.cancelNext {
		p.cancelNext = false
		if p.onSubmit != nil {
			p.onSubmit()
		}
		return nil, oplog.Hash{}, context.Canceled
	}
	return p.Submitter.SubmitDevicePut(ctx, in)
}

type rejectWithCancelSubmitter struct {
	*controlplane.Submitter
	rejectNext bool
	onSubmit   func()
}

func (r *rejectWithCancelSubmitter) SubmitDevicePut(ctx context.Context, in controlplane.DevicePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	if r.rejectNext {
		r.rejectNext = false
		if r.onSubmit != nil {
			r.onSubmit()
		}
		return &sync.SubmitOpResponse{
			Version: sync.ProtocolVersion,
			Status:  sync.SubmitRejected,
			Reason:  "rejected",
		}, oplog.Hash{0x01}, nil
	}
	return r.Submitter.SubmitDevicePut(ctx, in)
}

type laggingSyncSubmitter struct {
	*controlplane.Submitter
	staleSnap      *controlplane.OplogSnapshot
	useStale       bool
	onSubmitDevice func()
}

func (l *laggingSyncSubmitter) SyncOplog(ctx context.Context) (*controlplane.OplogSnapshot, error) {
	if l.useStale {
		return l.staleSnap, nil
	}
	return l.Submitter.SyncOplog(ctx)
}

func (l *laggingSyncSubmitter) SyncOplogWithWatermark(ctx context.Context, wm *controlplane.ProjectionWatermark) (*controlplane.OplogSnapshot, error) {
	if l.useStale {
		return l.staleSnap, nil
	}
	return l.Submitter.SyncOplogWithWatermark(ctx, wm)
}

func (l *laggingSyncSubmitter) SubmitDevicePut(ctx context.Context, in controlplane.DevicePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	resp, oh, err := l.Submitter.SubmitDevicePut(ctx, in)
	if err == nil {
		l.useStale = true
		if l.onSubmitDevice != nil {
			l.onSubmitDevice()
		}
	}
	return resp, oh, err
}
