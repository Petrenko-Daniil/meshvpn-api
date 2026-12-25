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
	muts       map[string]users.MutationReservation // key: entityType + ":" + entityID
}

func newFakeUsersStore() *fakeUsersStore {
	return &fakeUsersStore{
		users:   make(map[string]users.User),
		devices: make(map[string]users.Device),
		resvs:   make(map[string]users.DeviceSlotReservation),
		muts:    make(map[string]users.MutationReservation),
	}
}

func mutKey(entityType, entityID string) string { return entityType + ":" + entityID }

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

func (f *fakeUsersStore) ReserveUserMutation(_ context.Context, networkID, userID string, in users.ReserveMutationInput) (users.UserMutationReservation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cur, ok := f.users[userID]
	if !ok {
		return users.UserMutationReservation{}, domain.ErrNotFound
	}
	if cur.Revoked {
		return users.UserMutationReservation{}, domain.ErrConflict
	}
	pendingOpTime := in.CandidateOpTime
	if pendingOpTime <= cur.OpTime {
		pendingOpTime = cur.OpTime + 1
	}
	k := mutKey(users.EntityTypeUser, userID)
	if existing, exists := f.muts[k]; exists {
		if in.SupersedeUpdateResvID > 0 && in.Action == users.MutationActionRevoke &&
			existing.ID == in.SupersedeUpdateResvID && existing.Action == users.MutationActionUpdate {
			if existing.PendingOpTime >= pendingOpTime {
				pendingOpTime = existing.PendingOpTime + 1
			}
			delete(f.muts, k)
		} else {
			return users.UserMutationReservation{}, domain.ErrConflict
		}
	} else if in.SupersedeUpdateResvID > 0 {
		return users.UserMutationReservation{}, domain.ErrConflict
	}
	f.nextResvID++
	f.muts[k] = users.MutationReservation{
		ID:               f.nextResvID,
		NetworkID:        networkID,
		EntityType:       users.EntityTypeUser,
		EntityID:         userID,
		Action:           in.Action,
		State:            users.ReservationStatePending,
		ExpectedOpHash:   cur.OpHash,
		ExpectedOpTime:   cur.OpTime,
		PendingOpTime:    pendingOpTime,
		PendingAuthorKey: in.AuthorKey,
		PendingUpdatedAt: in.ReservedAt,
		CreatedAt:        in.ReservedAt,
		UpdatedAt:        in.ReservedAt,
	}
	return users.UserMutationReservation{
		ID:               f.nextResvID,
		User:             cur,
		Action:           in.Action,
		ExpectedOpHash:   cur.OpHash,
		ExpectedOpTime:   cur.OpTime,
		PendingOpTime:    pendingOpTime,
		PendingAuthorKey: in.AuthorKey,
		ReservedAt:       in.ReservedAt,
	}, nil
}

func (f *fakeUsersStore) CommitUserUpdate(_ context.Context, _ string, resv users.UserMutationReservation, u users.User) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := mutKey(users.EntityTypeUser, u.ID)
	held, ok := f.muts[k]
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
	delete(f.muts, k)
	f.users[u.ID] = u
	return nil
}

func (f *fakeUsersStore) CommitUserRevoke(_ context.Context, _ string, resv users.UserMutationReservation, opHash string, opTime uint64, updatedAt int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := mutKey(users.EntityTypeUser, resv.User.ID)
	held, ok := f.muts[k]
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
	delete(f.muts, k)
	for devID, r := range f.resvs {
		if r.UserID == resv.User.ID {
			delete(f.resvs, devID)
		}
	}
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
	k := mutKey(users.EntityTypeUser, userID)
	if held, ok := f.muts[k]; ok && held.ID == reservationID {
		delete(f.muts, k)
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
	if _, reserved := f.muts[mutKey(users.EntityTypeUser, u.ID)]; reserved {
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
	if _, reserved := f.muts[mutKey(users.EntityTypeUser, userID)]; reserved {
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
	if _, exists := f.muts[mutKey(users.EntityTypeUser, userID)]; exists {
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

func (f *fakeUsersStore) ReserveDeviceMutation(_ context.Context, networkID, deviceID string, in users.ReserveMutationInput) (users.DeviceMutationReservation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cur, ok := f.devices[deviceID]
	if !ok {
		return users.DeviceMutationReservation{}, domain.ErrNotFound
	}
	if cur.Revoked {
		return users.DeviceMutationReservation{}, domain.ErrConflict
	}
	pendingOpTime := in.CandidateOpTime
	if pendingOpTime <= cur.OpTime {
		pendingOpTime = cur.OpTime + 1
	}
	k := mutKey(users.EntityTypeDevice, deviceID)
	if existing, exists := f.muts[k]; exists {
		if in.SupersedeUpdateResvID > 0 && existing.ID == in.SupersedeUpdateResvID && existing.Action == users.MutationActionUpdate {
			if existing.PendingOpTime >= pendingOpTime {
				pendingOpTime = existing.PendingOpTime + 1
			}
			delete(f.muts, k)
		} else {
			return users.DeviceMutationReservation{}, domain.ErrConflict
		}
	} else if in.SupersedeUpdateResvID > 0 {
		return users.DeviceMutationReservation{}, domain.ErrConflict
	}
	f.nextResvID++
	f.muts[k] = users.MutationReservation{
		ID:               f.nextResvID,
		NetworkID:        networkID,
		EntityType:       users.EntityTypeDevice,
		EntityID:         deviceID,
		Action:           in.Action,
		State:            users.ReservationStatePending,
		ExpectedOpHash:   cur.OpHash,
		ExpectedOpTime:   cur.OpTime,
		PendingOpTime:    pendingOpTime,
		PendingAuthorKey: in.AuthorKey,
		PendingUpdatedAt: in.ReservedAt,
		CreatedAt:        in.ReservedAt,
		UpdatedAt:        in.ReservedAt,
	}
	return users.DeviceMutationReservation{
		ID:               f.nextResvID,
		Device:           cur,
		Action:           in.Action,
		ExpectedOpHash:   cur.OpHash,
		ExpectedOpTime:   cur.OpTime,
		PendingOpTime:    pendingOpTime,
		PendingAuthorKey: in.AuthorKey,
		ReservedAt:       in.ReservedAt,
	}, nil
}

func (f *fakeUsersStore) CommitDeviceRevoke(_ context.Context, _ string, resv users.DeviceMutationReservation, opHash string, opTime uint64, updatedAt int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := mutKey(users.EntityTypeDevice, resv.Device.ID)
	held, ok := f.muts[k]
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
	delete(f.muts, k)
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
	k := mutKey(users.EntityTypeDevice, deviceID)
	if held, ok := f.muts[k]; ok && held.ID == reservationID {
		delete(f.muts, k)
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
	if _, reserved := f.muts[mutKey(users.EntityTypeDevice, deviceID)]; reserved {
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

func (f *fakeUsersStore) RecordMutationPendingOp(_ context.Context, networkID string, reservationID int64, pending users.PendingMutationOp) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, r := range f.muts {
		if r.ID == reservationID && r.NetworkID == networkID {
			if pending.OpHash != "" {
				r.PendingOpHash = pending.OpHash
			}
			if pending.OpTime > 0 {
				r.PendingOpTime = pending.OpTime
			}
			if pending.AuthorKey != "" {
				r.PendingAuthorKey = pending.AuthorKey
			}
			if pending.UpdatedAt > 0 {
				r.PendingUpdatedAt = pending.UpdatedAt
				r.UpdatedAt = pending.UpdatedAt
			}
			if pending.UserState != nil {
				cp := *pending.UserState
				r.PendingUserState = &cp
			}
			f.muts[k] = r
			return nil
		}
	}
	return domain.ErrConflict
}

func (f *fakeUsersStore) MarkMutationReservationAmbiguous(_ context.Context, networkID string, reservationID int64, opHash string, updatedAt int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, r := range f.muts {
		if r.ID == reservationID && r.NetworkID == networkID {
			r.State = users.ReservationStateAmbiguous
			if opHash != "" {
				r.PendingOpHash = opHash
			}
			r.UpdatedAt = updatedAt
			f.muts[k] = r
			return nil
		}
	}
	return nil
}

func (f *fakeUsersStore) GetMutationReservation(_ context.Context, networkID, entityType, entityID string) (users.MutationReservation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.muts[mutKey(entityType, entityID)]
	if !ok || r.NetworkID != networkID {
		return users.MutationReservation{}, domain.ErrNotFound
	}
	return r, nil
}

func (f *fakeUsersStore) ListMutationReservations(_ context.Context) ([]users.MutationReservation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]users.MutationReservation, 0, len(f.muts))
	for _, r := range f.muts {
		out = append(out, r)
	}
	return out, nil
}

type fakeSubmitter struct {
	mu        gosync.Mutex
	kid       chain.KeyID
	kd        chain.KeyDef
	seq       byte
	puts      int
	tombs     int
	revokes   int
	lookups   int
	err       error
	errHash   oplog.Hash
	status    uint8
	lookupErr error
	accepted  map[string]controlplane.OpLookupResult // keyed by opHash hex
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

func (s *fakeSubmitter) LookupOp(_ context.Context, q controlplane.OpLookupQuery) (controlplane.OpLookupResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lookups++
	if s.lookupErr != nil {
		return controlplane.OpLookupResult{}, s.lookupErr
	}
	if s.accepted != nil {
		if q.OpHash != "" {
			if res, ok := s.accepted[q.OpHash]; ok {
				return res, nil
			}
		}
		for _, res := range s.accepted {
			if res.Op != nil &&
				res.Op.Body.Entity.Type == q.EntityType &&
				bytes.Equal(res.Op.Body.Entity.ID, q.EntityID) &&
				res.Op.Body.Action == q.Action &&
				(q.OpTime == 0 || res.Op.Time == q.OpTime) {
				return res, nil
			}
		}
	}
	return controlplane.OpLookupResult{Found: false}, nil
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

	// Ambiguous submit (non-zero opHash / ErrAmbiguousSubmit) keeps the reservation
	// marked ambiguous with pre-submit metadata persisted.
	sub.err = controlplane.ErrAmbiguousSubmit
	ambigUserHash := oplog.Hash(bytes.Repeat([]byte{0x91}, 32))
	ambigDevHash := oplog.Hash(bytes.Repeat([]byte{0x92}, 32))
	sub.errHash = ambigUserHash
	active := users.UserStatusActive
	if _, err := svc.UpdateUser(ctx, owner, netID, u.ID, users.UpdateUserInput{Status: &active}, ""); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("ambiguous UpdateUser: got %v, want ErrUnavailable", err)
	}
	sub.errHash = ambigDevHash
	if err := svc.RevokeDevice(ctx, owner, netID, dev.ID, users.RevokeDeviceInput{Mode: users.RevokeModeRevoke}, ""); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("ambiguous RevokeDevice: got %v, want ErrUnavailable", err)
	}

	// Verify op metadata & target state were persisted on the reservations.
	uResv, err := store.GetMutationReservation(ctx, netID, users.EntityTypeUser, u.ID)
	if err != nil {
		t.Fatalf("expected user reservation retained: %v", err)
	}
	if uResv.State != users.ReservationStateAmbiguous || uResv.PendingOpHash != hex.EncodeToString(ambigUserHash[:]) || uResv.PendingOpTime == 0 || uResv.PendingAuthorKey == "" || uResv.PendingUserState == nil || uResv.PendingUserState.Status != users.UserStatusActive {
		t.Fatalf("unexpected persisted user reservation metadata: %+v", uResv)
	}

	// While authority is UNREACHABLE during reconcile, reservations remain intact
	// and neither startup reconcile nor lazy calls submit ops or release locks.
	sub.err = nil
	sub.errHash = oplog.Hash{}
	sub.lookupErr = errors.New("authority unreachable")
	putsBefore := sub.puts
	tombsBefore := sub.tombs
	revokesBefore := sub.revokes

	rep := svc.ReconcileStartup(ctx)
	if rep.Checked != 2 || rep.Deferred != 2 || rep.Committed != 0 || rep.Released != 0 || len(rep.Errors) != 2 {
		t.Fatalf("startup reconcile while authority unreachable: %+v", rep)
	}
	if _, err := svc.UpdateUser(ctx, owner, netID, u.ID, users.UpdateUserInput{Status: &active}, ""); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("UpdateUser while authority unreachable: got %v, want ErrUnavailable", err)
	}
	if err := svc.RevokeUser(ctx, owner, netID, u.ID, ""); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("RevokeUser while authority unreachable: got %v, want ErrUnavailable", err)
	}
	if err := svc.RevokeDevice(ctx, owner, netID, dev.ID, users.RevokeDeviceInput{Mode: users.RevokeModeTombstone}, ""); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("RevokeDevice while authority unreachable: got %v, want ErrUnavailable", err)
	}
	if sub.puts != putsBefore || sub.tombs != tombsBefore || sub.revokes != revokesBefore {
		t.Fatalf("submitter must not submit ops while authority is unreachable during reconcile: puts=%d/%d tombs=%d/%d revokes=%d/%d",
			sub.puts, putsBefore, sub.tombs, tombsBefore, sub.revokes, revokesBefore)
	}

	// Once authority recovers:
	// - Suppose the ambiguous user update WAS accepted on authority -> lazy RevokeUser
	//   commits the accepted update and then revokes the user cleanly!
	// - Suppose the ambiguous device revoke was NOT accepted -> lazy RevokeDevice
	//   releases the stale reservation and submits the new tombstone cleanly!
	sub.lookupErr = nil
	sub.accepted = map[string]controlplane.OpLookupResult{
		hex.EncodeToString(ambigUserHash[:]): {Found: true, OpHash: ambigUserHash},
	}

	if err := svc.RevokeUser(ctx, owner, netID, u.ID, ""); err != nil {
		t.Fatalf("RevokeUser after authority recovery: %v", err)
	}
	gotU, err := store.GetUser(ctx, netID, u.ID)
	if err != nil || !gotU.Revoked || gotU.Status != users.UserStatusActive {
		t.Fatalf("expected user committed as active then revoked, got %+v err=%v", gotU, err)
	}
	if err := svc.RevokeDevice(ctx, owner, netID, dev.ID, users.RevokeDeviceInput{Mode: users.RevokeModeTombstone}, ""); err != nil {
		t.Fatalf("RevokeDevice after releasing unaccepted ambiguous reservation: %v", err)
	}
	gotDev, err := store.GetDevice(ctx, netID, dev.ID)
	if err != nil || !gotDev.Revoked {
		t.Fatalf("expected device revoked after reconcile release, got %+v err=%v", gotDev, err)
	}
}

func TestRevokeSupersedesFreshPendingUpdateReservation(t *testing.T) {
	netID := strings.Repeat("cc", 32)
	store := newFakeUsersStore()
	kid := chain.KeyID(bytes.Repeat([]byte{0x45}, 32))
	sub := &fakeSubmitter{
		kid: kid,
		kd:  chain.KeyDef{Role: chain.RoleAdmin, Scopes: []string{"users:write"}},
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	rng := seqReader(30)
	svc := users.NewService(
		store,
		&fakeAuditStore{},
		func(context.Context, string) (users.Submitter, error) { return sub, nil },
		authz.NewDefaultPolicy(),
		fixedClock{t: now},
		&rng,
	)

	ctx := context.Background()
	owner := ownerSubject(netID)
	u, err := svc.CreateUser(ctx, owner, netID, users.CreateUserInput{DisplayName: "alice"}, "")
	if err != nil {
		t.Fatal(err)
	}
	dev, err := svc.CreateDevice(ctx, owner, netID, u.ID, users.CreateDeviceInput{
		Kind: users.DeviceKindLinux, Label: "laptop", Manual: true,
	}, "")
	if err != nil {
		t.Fatal(err)
	}

	// Acquire a fresh pending update reservation on u (simulating live in-flight update).
	updateResv, err := store.ReserveUserMutation(ctx, netID, u.ID, users.ReserveMutationInput{
		Action:          users.MutationActionUpdate,
		CandidateOpTime: u.OpTime + 500,
		AuthorKey:       hex.EncodeToString(kid[:]),
		ReservedAt:      now.UnixMilli(),
	})
	if err != nil {
		t.Fatalf("ReserveUserMutation update: %v", err)
	}

	// Emergency RevokeUser MUST supersede the pending update reservation with
	// a strictly higher op_time instead of failing with ErrConflict.
	if err := svc.RevokeUser(ctx, owner, netID, u.ID, ""); err != nil {
		t.Fatalf("RevokeUser superseding pending update: %v", err)
	}
	revokedUser, err := store.GetUser(ctx, netID, u.ID)
	if err != nil || !revokedUser.Revoked {
		t.Fatalf("expected user revoked, got %+v err=%v", revokedUser, err)
	}
	if revokedUser.OpTime <= updateResv.PendingOpTime {
		t.Fatalf("revoke op_time (%d) must be strictly greater than superseded update pending_op_time (%d)",
			revokedUser.OpTime, updateResv.PendingOpTime)
	}

	// A late commit of the superseded update MUST fail with ErrConflict and NOT resurrect the DB row.
	lateUser := u
	lateUser.DisplayName = "resurrected"
	lateUser.OpHash = strings.Repeat("fe", 32)
	lateUser.OpTime = updateResv.PendingOpTime
	if err := store.CommitUserUpdate(ctx, netID, updateResv, lateUser); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("late CommitUserUpdate after revoke supersede: got %v, want ErrConflict", err)
	}
	afterLate, err := store.GetUser(ctx, netID, u.ID)
	if err != nil || !afterLate.Revoked || afterLate.DisplayName != "alice" || afterLate.OpTime != revokedUser.OpTime {
		t.Fatalf("late update corrupted revoked user row: %+v err=%v", afterLate, err)
	}

	// Also verify RevokeDevice supersedes a fresh pending device update reservation.
	store.muts[mutKey(users.EntityTypeDevice, dev.ID)] = users.MutationReservation{
		ID:               999,
		NetworkID:        netID,
		EntityType:       users.EntityTypeDevice,
		EntityID:         dev.ID,
		Action:           users.MutationActionUpdate,
		State:            users.ReservationStatePending,
		ExpectedOpHash:   dev.OpHash,
		ExpectedOpTime:   dev.OpTime,
		PendingOpTime:    dev.OpTime + 700,
		PendingAuthorKey: hex.EncodeToString(kid[:]),
		CreatedAt:        now.UnixMilli(),
		UpdatedAt:        now.UnixMilli(),
	}
	if err := svc.RevokeDevice(ctx, owner, netID, dev.ID, users.RevokeDeviceInput{Mode: users.RevokeModeTombstone}, ""); err != nil {
		t.Fatalf("RevokeDevice superseding pending update: %v", err)
	}
	revokedDev, err := store.GetDevice(ctx, netID, dev.ID)
	if err != nil || !revokedDev.Revoked || revokedDev.OpTime <= dev.OpTime+700 {
		t.Fatalf("expected device tombstoned with op_time > pending update, got %+v err=%v", revokedDev, err)
	}
}
