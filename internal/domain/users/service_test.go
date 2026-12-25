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
	"meshvpn.local/admin-api/internal/domain/users"
	"meshvpn.local/core/chain"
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
	mu         gosync.Mutex
	nextResvID int64
	users      map[string]users.User
	devices    map[string]users.Device
	resvs      map[string]users.DeviceSlotReservation
	userMuts   map[string]users.UserMutationReservation
	deviceMuts map[string]users.DeviceMutationReservation
}

func newFakeUsersStore() *fakeUsersStore {
	return &fakeUsersStore{
		users:      make(map[string]users.User),
		devices:    make(map[string]users.Device),
		resvs:      make(map[string]users.DeviceSlotReservation),
		userMuts:   make(map[string]users.UserMutationReservation),
		deviceMuts: make(map[string]users.DeviceMutationReservation),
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

func (f *fakeUsersStore) SaveUser(_ context.Context, _ string, u users.User) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, exists := f.users[u.ID]; exists {
		return domain.ErrConflict
	}
	f.users[u.ID] = u
	return nil
}

func (f *fakeUsersStore) ReserveUserMutation(_ context.Context, _, userID, action string, reservedAt int64) (users.UserMutationReservation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cur, ok := f.users[userID]
	if !ok {
		return users.UserMutationReservation{}, domain.ErrNotFound
	}
	if cur.Revoked {
		return users.UserMutationReservation{}, domain.ErrConflict
	}
	if _, exists := f.userMuts[userID]; exists {
		return users.UserMutationReservation{}, domain.ErrConflict
	}
	if action == users.MutationActionRevoke {
		for _, r := range f.resvs {
			if r.UserID == userID {
				return users.UserMutationReservation{}, domain.ErrConflict
			}
		}
	}
	f.nextResvID++
	resv := users.UserMutationReservation{
		ID:             f.nextResvID,
		User:           cur,
		Action:         action,
		ExpectedOpHash: cur.OpHash,
		ExpectedOpTime: cur.OpTime,
		ReservedAt:     reservedAt,
	}
	f.userMuts[userID] = resv
	return resv, nil
}

func (f *fakeUsersStore) CommitUserUpdate(_ context.Context, _ string, resv users.UserMutationReservation, u users.User) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	held, ok := f.userMuts[u.ID]
	if !ok || held.ID != resv.ID || held.Action != users.MutationActionUpdate || held.ExpectedOpHash != resv.ExpectedOpHash || held.ExpectedOpTime != resv.ExpectedOpTime {
		return domain.ErrConflict
	}
	cur, ok := f.users[u.ID]
	if !ok {
		return domain.ErrNotFound
	}
	if cur.Revoked || cur.OpHash != resv.ExpectedOpHash || cur.OpTime != resv.ExpectedOpTime {
		return domain.ErrConflict
	}
	if u.OpTime <= resv.ExpectedOpTime && (u.OpTime > 0 || resv.ExpectedOpTime > 0) {
		return domain.ErrConflict
	}
	delete(f.userMuts, u.ID)
	f.users[u.ID] = u
	return nil
}

func (f *fakeUsersStore) CommitUserRevoke(_ context.Context, _ string, resv users.UserMutationReservation, opHash string, opTime uint64, updatedAt int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	held, ok := f.userMuts[resv.User.ID]
	if !ok || held.ID != resv.ID || held.Action != users.MutationActionRevoke || held.ExpectedOpHash != resv.ExpectedOpHash || held.ExpectedOpTime != resv.ExpectedOpTime {
		return domain.ErrConflict
	}
	cur, ok := f.users[resv.User.ID]
	if !ok {
		return domain.ErrNotFound
	}
	if cur.Revoked || cur.OpHash != resv.ExpectedOpHash || cur.OpTime != resv.ExpectedOpTime {
		return domain.ErrConflict
	}
	if opTime <= resv.ExpectedOpTime && (opTime > 0 || resv.ExpectedOpTime > 0) {
		return domain.ErrConflict
	}
	delete(f.userMuts, resv.User.ID)
	cur.Revoked = true
	cur.OpHash = opHash
	cur.OpTime = opTime
	cur.UpdatedAt = updatedAt
	f.users[resv.User.ID] = cur
	return nil
}

func (f *fakeUsersStore) ReleaseUserMutationReservation(_ context.Context, _, userID string, reservationID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if held, ok := f.userMuts[userID]; ok && held.ID == reservationID {
		delete(f.userMuts, userID)
	}
	return nil
}

func (f *fakeUsersStore) UpdateUser(_ context.Context, _, expectedOpHash string, u users.User) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cur, ok := f.users[u.ID]
	if !ok {
		return domain.ErrNotFound
	}
	if cur.Revoked || cur.OpHash != expectedOpHash {
		return domain.ErrConflict
	}
	if _, reserved := f.userMuts[u.ID]; reserved {
		return domain.ErrConflict
	}
	if u.OpTime <= cur.OpTime && (u.OpTime > 0 || cur.OpTime > 0) {
		return domain.ErrConflict
	}
	f.users[u.ID] = u
	return nil
}

func (f *fakeUsersStore) MarkUserRevoked(_ context.Context, _, userID, expectedOpHash, opHash string, opTime uint64, updatedAt int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cur, ok := f.users[userID]
	if !ok {
		return domain.ErrNotFound
	}
	if cur.Revoked || cur.OpHash != expectedOpHash {
		return domain.ErrConflict
	}
	if _, reserved := f.userMuts[userID]; reserved {
		return domain.ErrConflict
	}
	if opTime <= cur.OpTime && (opTime > 0 || cur.OpTime > 0) {
		return domain.ErrConflict
	}
	cur.Revoked = true
	cur.OpHash = opHash
	cur.OpTime = opTime
	cur.UpdatedAt = updatedAt
	f.users[userID] = cur
	return nil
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
	if _, exists := f.userMuts[userID]; exists {
		return users.DeviceSlotReservation{}, domain.ErrConflict
	}
	var next uint64
	found := false
	for _, d := range f.devices {
		if d.UserID == userID && (!found || d.Slot >= next) {
			next = d.Slot + 1
			found = true
		}
	}
	for _, r := range f.resvs {
		if r.UserID == userID && (!found || r.Slot >= next) {
			next = r.Slot + 1
			found = true
		}
	}
	resv := users.DeviceSlotReservation{DeviceID: deviceID, UserID: userID, Slot: next, ReservedAt: reservedAt}
	f.resvs[deviceID] = resv
	return resv, nil
}

func (f *fakeUsersStore) CommitDeviceSlot(_ context.Context, _ string, dev users.Device) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[dev.UserID]
	if !ok {
		return domain.ErrNotFound
	}
	if u.Revoked {
		return domain.ErrConflict
	}
	if _, ok := f.resvs[dev.ID]; !ok {
		return domain.ErrConflict
	}
	delete(f.resvs, dev.ID)
	f.devices[dev.ID] = dev
	return nil
}

func (f *fakeUsersStore) ReleaseDeviceSlotReservation(_ context.Context, _, deviceID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.resvs, deviceID)
	return nil
}

func (f *fakeUsersStore) ReserveDeviceMutation(_ context.Context, _, deviceID, action string, reservedAt int64) (users.DeviceMutationReservation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cur, ok := f.devices[deviceID]
	if !ok {
		return users.DeviceMutationReservation{}, domain.ErrNotFound
	}
	if cur.Revoked {
		return users.DeviceMutationReservation{}, domain.ErrConflict
	}
	if _, exists := f.deviceMuts[deviceID]; exists {
		return users.DeviceMutationReservation{}, domain.ErrConflict
	}
	f.nextResvID++
	resv := users.DeviceMutationReservation{
		ID:             f.nextResvID,
		Device:         cur,
		Action:         action,
		ExpectedOpHash: cur.OpHash,
		ExpectedOpTime: cur.OpTime,
		ReservedAt:     reservedAt,
	}
	f.deviceMuts[deviceID] = resv
	return resv, nil
}

func (f *fakeUsersStore) CommitDeviceRevoke(_ context.Context, _ string, resv users.DeviceMutationReservation, opHash string, opTime uint64, updatedAt int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	held, ok := f.deviceMuts[resv.Device.ID]
	if !ok || held.ID != resv.ID || held.Action != resv.Action || held.ExpectedOpHash != resv.ExpectedOpHash || held.ExpectedOpTime != resv.ExpectedOpTime {
		return domain.ErrConflict
	}
	cur, ok := f.devices[resv.Device.ID]
	if !ok {
		return domain.ErrNotFound
	}
	if cur.Revoked || cur.OpHash != resv.ExpectedOpHash || cur.OpTime != resv.ExpectedOpTime {
		return domain.ErrConflict
	}
	if opTime <= resv.ExpectedOpTime && (opTime > 0 || resv.ExpectedOpTime > 0) {
		return domain.ErrConflict
	}
	delete(f.deviceMuts, resv.Device.ID)
	cur.Revoked = true
	cur.OpHash = opHash
	cur.OpTime = opTime
	cur.UpdatedAt = updatedAt
	f.devices[resv.Device.ID] = cur
	return nil
}

func (f *fakeUsersStore) ReleaseDeviceMutationReservation(_ context.Context, _, deviceID string, reservationID int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if held, ok := f.deviceMuts[deviceID]; ok && held.ID == reservationID {
		delete(f.deviceMuts, deviceID)
	}
	return nil
}

func (f *fakeUsersStore) MarkDeviceRevoked(_ context.Context, _, deviceID, expectedOpHash, opHash string, opTime uint64, updatedAt int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cur, ok := f.devices[deviceID]
	if !ok {
		return domain.ErrNotFound
	}
	if cur.Revoked || cur.OpHash != expectedOpHash {
		return domain.ErrConflict
	}
	if _, reserved := f.deviceMuts[deviceID]; reserved {
		return domain.ErrConflict
	}
	if opTime <= cur.OpTime && (opTime > 0 || cur.OpTime > 0) {
		return domain.ErrConflict
	}
	cur.Revoked = true
	cur.OpHash = opHash
	cur.OpTime = opTime
	cur.UpdatedAt = updatedAt
	f.devices[deviceID] = cur
	return nil
}

type fakeSubmitter struct {
	mu      gosync.Mutex
	kid     chain.KeyID
	kd      chain.KeyDef
	seq     byte
	puts    int
	tombs   int
	revokes int
	err     error
	errHash oplog.Hash
	status  uint8
}

func (s *fakeSubmitter) nextHash() oplog.Hash {
	s.seq++
	return oplog.Hash(bytes.Repeat([]byte{s.seq}, 32))
}

func (s *fakeSubmitter) KeyID() chain.KeyID   { return s.kid }
func (s *fakeSubmitter) KeyDef() chain.KeyDef { return s.kd }

func (s *fakeSubmitter) result() (*sync.SubmitOpResponse, oplog.Hash, error) {
	if s.err != nil {
		return nil, s.errHash, s.err
	}
	st := s.status
	if st == 0 {
		st = sync.SubmitAccepted
	}
	h := s.nextHash()
	return &sync.SubmitOpResponse{Status: st, OpHash: h[:]}, h, nil
}

func (s *fakeSubmitter) SubmitUserPut(context.Context, controlplane.UserPut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.puts++
	return s.result()
}
func (s *fakeSubmitter) SubmitUserTombstone(context.Context, controlplane.UserTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tombs++
	return s.result()
}
func (s *fakeSubmitter) SubmitDevicePut(context.Context, controlplane.DevicePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.puts++
	return s.result()
}
func (s *fakeSubmitter) SubmitDeviceTombstone(context.Context, controlplane.DeviceTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tombs++
	return s.result()
}
func (s *fakeSubmitter) SubmitDeviceRevoke(context.Context, controlplane.DeviceRevoke) (*sync.SubmitOpResponse, oplog.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revokes++
	return s.result()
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
	netID := strings.Repeat("aa", 32)
	store := newFakeUsersStore()
	auditor := &fakeAuditStore{}
	kid := chain.KeyID(bytes.Repeat([]byte{0x42}, 32))
	sub := &fakeSubmitter{
		kid: kid,
		kd:  chain.KeyDef{Role: chain.RoleService, Scopes: []string{"users:create"}},
	}
	rng := seqReader(1)
	svc := users.NewService(
		store,
		auditor,
		func(context.Context, string) (users.Submitter, error) { return sub, nil },
		authz.NewDefaultPolicy(),
		fixedClock{t: time.Unix(1_700_000_000, 0).UTC()},
		&rng,
	)

	ctx := context.Background()
	op := ownerSubject(netID)

	// Create user.
	u, err := svc.CreateUser(ctx, op, netID, users.CreateUserInput{
		DisplayName: "alice",
		Tags:        []string{"team:z", "env:prod"},
	}, "192.0.2.1")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if u.Status != users.UserStatusActive || len(u.Tags) != 2 || u.Tags[0] != "env:prod" {
		t.Fatalf("unexpected user: %+v", u)
	}

	// Suspend self-created user works under users:create.
	suspended := users.UserStatusSuspended
	u2, err := svc.UpdateUser(ctx, op, netID, u.ID, users.UpdateUserInput{Status: &suspended}, "192.0.2.1")
	if err != nil {
		t.Fatalf("UpdateUser suspend: %v", err)
	}
	if u2.Status != users.UserStatusSuspended {
		t.Fatalf("expected suspended, got %+v", u2)
	}

	// Foreign user (created by another key) cannot be amended by users:create key.
	foreignID := strings.Repeat("99", 16)
	store.users[foreignID] = users.User{
		ID:          foreignID,
		DisplayName: "other",
		Status:      users.UserStatusActive,
		CreatorKey:  strings.Repeat("01", 32),
		IDNonce:     strings.Repeat("02", 16),
	}
	if _, err := svc.UpdateUser(ctx, op, netID, foreignID, users.UpdateUserInput{Status: &suspended}, "192.0.2.1"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("amend foreign user with users:create: got %v, want ErrUnavailable", err)
	}

	// Create native and manual devices on self-created user.
	bk := strings.Repeat("55", 32)
	d0, err := svc.CreateDevice(ctx, op, netID, u.ID, users.CreateDeviceInput{
		Kind:   users.DeviceKindLinux,
		Label:  "laptop",
		BoxKey: &bk,
	}, "192.0.2.1")
	if err != nil || d0.Slot != 0 || d0.BoxKey == nil || *d0.BoxKey != bk {
		t.Fatalf("CreateDevice native: %+v err=%v", d0, err)
	}
	d1, err := svc.CreateDevice(ctx, op, netID, u.ID, users.CreateDeviceInput{
		Kind:   users.DeviceKindAndroid,
		Label:  "manual-slot",
		Manual: true,
	}, "192.0.2.1")
	if err != nil || d1.Slot != 1 || d1.BoxKey != nil || !d1.Manual {
		t.Fatalf("CreateDevice manual: %+v err=%v", d1, err)
	}

	// Adding device to foreign user under users:create fails closed.
	if _, err := svc.CreateDevice(ctx, op, netID, foreignID, users.CreateDeviceInput{
		Kind:   users.DeviceKindLinux,
		Label:  "blocked",
		Manual: true,
	}, "192.0.2.1"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("device on foreign user with users:create: got %v, want ErrUnavailable", err)
	}

	// Revoke user / revoke device fail closed under users:create-only key.
	if err := svc.RevokeUser(ctx, op, netID, u.ID, "192.0.2.1"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("RevokeUser with users:create: got %v, want ErrUnavailable", err)
	}
	if err := svc.RevokeDevice(ctx, op, netID, d0.ID, users.RevokeDeviceInput{}, "192.0.2.1"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("RevokeDevice with users:create: got %v, want ErrUnavailable", err)
	}

	// Audit captured user.created, user.suspended, device.created (x2).
	if len(auditor.entries) != 4 || auditor.entries[1].Action != "user.suspended" {
		t.Fatalf("unexpected audit entries: %+v", auditor.entries)
	}
}

func TestServiceValidationAndAuthzFailures(t *testing.T) {
	netID := strings.Repeat("aa", 32)
	otherNet := strings.Repeat("bb", 32)
	store := newFakeUsersStore()
	kid := chain.KeyID(bytes.Repeat([]byte{0x44}, 32))
	sub := &fakeSubmitter{
		kid: kid,
		kd:  chain.KeyDef{Role: chain.RoleAdmin, Scopes: []string{"users:write"}},
	}
	readOnlyPolicy := authz.NewPolicy(map[authz.Role][]authz.Permission{
		authz.Role("viewer"): {authz.PermUsersRead, authz.PermDevicesRead},
		authz.RoleOwner:      {authz.PermUsersRead, authz.PermUsersCreate, authz.PermUsersUpdate, authz.PermUsersRevoke, authz.PermDevicesRead, authz.PermDevicesCreate, authz.PermDevicesRevoke},
	})
	rng := seqReader(10)
	svc := users.NewService(
		store,
		&fakeAuditStore{},
		func(context.Context, string) (users.Submitter, error) { return sub, nil },
		readOnlyPolicy,
		fixedClock{t: time.Unix(1_700_000_000, 0).UTC()},
		&rng,
	)

	ctx := context.Background()
	owner := ownerSubject(netID)
	viewer := &authz.Subject{
		OperatorID:   2,
		Handle:       "viewer",
		GlobalRole:   authz.Role("viewer"),
		NetworkRoles: map[string]authz.Role{netID: authz.Role("viewer")},
	}

	// Unauthenticated -> ErrUnauthorized.
	if _, err := svc.ListUsers(ctx, nil, netID, ""); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("nil subject: got %v, want ErrUnauthorized", err)
	}
	// Foreign network -> ErrNotFound (404, not 403).
	if _, err := svc.ListUsers(ctx, owner, otherNet, ""); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("foreign network: got %v, want ErrNotFound", err)
	}
	// Viewer denied mutations with ErrForbidden (403).
	if _, err := svc.CreateUser(ctx, viewer, netID, users.CreateUserInput{DisplayName: "x"}, ""); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("viewer CreateUser: got %v, want ErrForbidden", err)
	}
	// Validation errors.
	if _, err := svc.CreateUser(ctx, owner, netID, users.CreateUserInput{DisplayName: "   "}, ""); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("blank displayName: got %v, want ErrInvalidInput", err)
	}
	if _, err := svc.CreateUser(ctx, owner, netID, users.CreateUserInput{DisplayName: "a", Tags: []string{"BAD_TAG"}}, ""); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("bad tag: got %v, want ErrInvalidInput", err)
	}
	u, err := svc.CreateUser(ctx, owner, netID, users.CreateUserInput{DisplayName: "bob"}, "")
	if err != nil {
		t.Fatal(err)
	}
	// ADR-0036: native device without boxKey rejected; manual device with boxKey rejected; all-zero boxKey rejected.
	if _, err := svc.CreateDevice(ctx, owner, netID, u.ID, users.CreateDeviceInput{Kind: users.DeviceKindLinux, Label: "no-key"}, ""); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("native without boxKey: got %v, want ErrInvalidInput", err)
	}
	bk := strings.Repeat("ab", 32)
	if _, err := svc.CreateDevice(ctx, owner, netID, u.ID, users.CreateDeviceInput{Kind: users.DeviceKindLinux, Label: "manual-key", Manual: true, BoxKey: &bk}, ""); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("manual with boxKey: got %v, want ErrInvalidInput", err)
	}
	zeroBK := hex.EncodeToString(make([]byte, 32))
	if _, err := svc.CreateDevice(ctx, owner, netID, u.ID, users.CreateDeviceInput{Kind: users.DeviceKindLinux, Label: "zero-key", BoxKey: &zeroBK}, ""); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("zero boxKey: got %v, want ErrInvalidInput", err)
	}

	// Revoke user & device succeed with RoleAdmin users:write key.
	dev, err := svc.CreateDevice(ctx, owner, netID, u.ID, users.CreateDeviceInput{Kind: users.DeviceKindWindows, Label: "pc", BoxKey: &bk}, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RevokeDevice(ctx, owner, netID, dev.ID, users.RevokeDeviceInput{Mode: users.RevokeModeRevoke}, ""); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	if err := svc.RevokeDevice(ctx, owner, netID, dev.ID, users.RevokeDeviceInput{Mode: users.RevokeModeRevoke}, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("duplicate RevokeDevice: got %v, want ErrConflict", err)
	}
	if err := svc.RevokeUser(ctx, owner, netID, u.ID, ""); err != nil {
		t.Fatalf("RevokeUser: %v", err)
	}
	if err := svc.RevokeUser(ctx, owner, netID, u.ID, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("duplicate RevokeUser: got %v, want ErrConflict", err)
	}
}

func TestMutationReservationRetentionAndRelease(t *testing.T) {
	netID := strings.Repeat("aa", 32)
	store := newFakeUsersStore()
	kid := chain.KeyID(bytes.Repeat([]byte{0x44}, 32))
	sub := &fakeSubmitter{
		kid: kid,
		kd:  chain.KeyDef{Role: chain.RoleAdmin, Scopes: []string{"users:write"}},
	}
	rng := seqReader(20)
	svc := users.NewService(
		store,
		&fakeAuditStore{},
		func(context.Context, string) (users.Submitter, error) { return sub, nil },
		authz.NewDefaultPolicy(),
		fixedClock{t: time.Unix(1_700_000_000, 0).UTC()},
		&rng,
	)

	ctx := context.Background()
	owner := ownerSubject(netID)
	u, err := svc.CreateUser(ctx, owner, netID, users.CreateUserInput{DisplayName: "alice"}, "")
	if err != nil {
		t.Fatal(err)
	}
	dev, err := svc.CreateDevice(ctx, owner, netID, u.ID, users.CreateDeviceInput{
		Kind: users.DeviceKindLinux, Label: "box", Manual: true,
	}, "")
	if err != nil {
		t.Fatal(err)
	}

	// Pre-sign failure (zero opHash, ErrPendingOpExists) releases reservation so retry works.
	suspended := users.UserStatusSuspended
	sub.err = controlplane.ErrPendingOpExists
	sub.errHash = oplog.Hash{}
	if _, err := svc.UpdateUser(ctx, owner, netID, u.ID, users.UpdateUserInput{Status: &suspended}, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("pre-sign UpdateUser failure: got %v, want ErrConflict", err)
	}
	if err := svc.RevokeDevice(ctx, owner, netID, dev.ID, users.RevokeDeviceInput{Mode: users.RevokeModeTombstone}, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("pre-sign RevokeDevice failure: got %v, want ErrConflict", err)
	}
	sub.err = nil

	// Definitive authority rejection releases reservation so subsequent update succeeds.
	sub.status = sync.SubmitRejected
	if _, err := svc.UpdateUser(ctx, owner, netID, u.ID, users.UpdateUserInput{Status: &suspended}, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("rejected UpdateUser: got %v, want ErrConflict", err)
	}
	if err := svc.RevokeDevice(ctx, owner, netID, dev.ID, users.RevokeDeviceInput{Mode: users.RevokeModeRevoke}, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("rejected RevokeDevice: got %v, want ErrConflict", err)
	}
	sub.status = sync.SubmitAccepted

	if _, err := svc.UpdateUser(ctx, owner, netID, u.ID, users.UpdateUserInput{Status: &suspended}, ""); err != nil {
		t.Fatalf("UpdateUser after release: %v", err)
	}

	// Ambiguous submit (non-zero opHash / ErrAmbiguousSubmit) keeps the reservation so
	// no conflicting op can be signed for the same entity.
	sub.err = controlplane.ErrAmbiguousSubmit
	sub.errHash = oplog.Hash(bytes.Repeat([]byte{0x91}, 32))
	active := users.UserStatusActive
	if _, err := svc.UpdateUser(ctx, owner, netID, u.ID, users.UpdateUserInput{Status: &active}, ""); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("ambiguous UpdateUser: got %v, want ErrUnavailable", err)
	}
	if err := svc.RevokeDevice(ctx, owner, netID, dev.ID, users.RevokeDeviceInput{Mode: users.RevokeModeRevoke}, ""); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("ambiguous RevokeDevice: got %v, want ErrUnavailable", err)
	}

	sub.err = nil
	sub.errHash = oplog.Hash{}
	putsBefore := sub.puts
	tombsBefore := sub.tombs
	revokesBefore := sub.revokes
	if _, err := svc.UpdateUser(ctx, owner, netID, u.ID, users.UpdateUserInput{Status: &active}, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("UpdateUser while ambiguous reservation held: got %v, want ErrConflict", err)
	}
	if err := svc.RevokeUser(ctx, owner, netID, u.ID, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("RevokeUser while ambiguous reservation held: got %v, want ErrConflict", err)
	}
	if err := svc.RevokeDevice(ctx, owner, netID, dev.ID, users.RevokeDeviceInput{Mode: users.RevokeModeTombstone}, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("RevokeDevice while ambiguous reservation held: got %v, want ErrConflict", err)
	}
	if sub.puts != putsBefore || sub.tombs != tombsBefore || sub.revokes != revokesBefore {
		t.Fatalf("submitter must not be called while ambiguous reservation is held: puts=%d/%d tombs=%d/%d revokes=%d/%d",
			sub.puts, putsBefore, sub.tombs, tombsBefore, sub.revokes, revokesBefore)
	}
}
