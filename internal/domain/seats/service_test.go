package seats_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/audit"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/seats"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

type fixedClock time.Time

func (c fixedClock) NowUTC(context.Context) time.Time { return time.Time(c).UTC() }

type memSeatsStore struct {
	mu           gosync.Mutex
	resources    map[string]seats.Resource
	leases       map[string]seats.SeatLease
	reservations map[string]seats.SeatReservation
}

func newMemSeatsStore() *memSeatsStore {
	return &memSeatsStore{
		resources:    map[string]seats.Resource{},
		leases:       map[string]seats.SeatLease{},
		reservations: map[string]seats.SeatReservation{},
	}
}

func (m *memSeatsStore) key(netID, id string) string { return netID + ":" + id }

func (m *memSeatsStore) ListResources(_ context.Context, networkID string) ([]seats.Resource, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []seats.Resource
	for k, r := range m.resources {
		if strings.HasPrefix(k, networkID+":") {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *memSeatsStore) GetResource(_ context.Context, networkID, resourceID string) (seats.Resource, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.resources[m.key(networkID, resourceID)]
	if !ok {
		return seats.Resource{}, domain.ErrNotFound
	}
	return r, nil
}

func (m *memSeatsStore) ListSeats(_ context.Context, networkID, resourceID string) ([]seats.SeatLease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []seats.SeatLease
	prefix := networkID + ":"
	for k, s := range m.leases {
		if strings.HasPrefix(k, prefix) && s.ResourceID == resourceID {
			out = append(out, s)
		}
	}
	return out, nil
}

func (m *memSeatsStore) GetSeat(_ context.Context, networkID, resourceID, seatID string) (seats.SeatLease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.leases[m.key(networkID, seatID)]
	if !ok || s.ResourceID != resourceID {
		return seats.SeatLease{}, domain.ErrNotFound
	}
	return s, nil
}

func (m *memSeatsStore) ReserveSeat(_ context.Context, networkID, resourceID string, in seats.ReserveSeatInput) (seats.SeatReservation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.resources[m.key(networkID, resourceID)]
	if !ok {
		return seats.SeatReservation{}, domain.ErrNotFound
	}
	if r.CapacityMode == "fixed" && r.Capacity != nil && (*r.Capacity <= 0 || in.SeatIdx >= uint64(*r.Capacity)) {
		return seats.SeatReservation{}, &domain.ValidationError{Field: "seatIdx", Message: "seatIdx exceeds fixed resource capacity"}
	}
	prefix := networkID + ":"
	var maxEpoch uint64
	for k, s := range m.leases {
		if !strings.HasPrefix(k, prefix) || s.ResourceID != resourceID || s.SeatIdx != in.SeatIdx {
			continue
		}
		if s.State == seats.SeatStateActive || s.State == seats.SeatStateDraining {
			return seats.SeatReservation{}, domain.ErrConflict
		}
		if s.LeaseEpoch > maxEpoch {
			maxEpoch = s.LeaseEpoch
		}
	}
	for k, resv := range m.reservations {
		if strings.HasPrefix(k, prefix) && resv.Resource.ID == resourceID && resv.SeatIdx == in.SeatIdx {
			return seats.SeatReservation{}, domain.ErrConflict
		}
	}
	epoch := maxEpoch + 1
	if in.LoanOfEpoch != nil && *in.LoanOfEpoch >= epoch {
		return seats.SeatReservation{}, &domain.ValidationError{Field: "loanOfEpoch", Message: "loanOfEpoch must be less than lease epoch"}
	}
	seatID := in.SeatID(epoch)
	resv := seats.SeatReservation{
		SeatID:     seatID,
		Resource:   r,
		SeatIdx:    in.SeatIdx,
		LeaseEpoch: epoch,
		ReservedAt: in.ReservedAt,
	}
	m.reservations[m.key(networkID, seatID)] = resv
	return resv, nil
}

func (m *memSeatsStore) CommitSeatReservation(_ context.Context, networkID string, seat seats.SeatLease) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := m.key(networkID, seat.ID)
	resv, ok := m.reservations[k]
	if !ok || resv.Resource.ID != seat.ResourceID || resv.SeatIdx != seat.SeatIdx || resv.LeaseEpoch != seat.LeaseEpoch {
		return domain.ErrConflict
	}
	delete(m.reservations, k)
	m.leases[k] = seat
	return nil
}

func (m *memSeatsStore) ReserveSeatRevoke(_ context.Context, networkID, resourceID, seatID string, reservedAt int64) (seats.SeatLease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.resources[m.key(networkID, resourceID)]
	if !ok {
		return seats.SeatLease{}, domain.ErrNotFound
	}
	k := m.key(networkID, seatID)
	s, ok := m.leases[k]
	if !ok || s.ResourceID != resourceID {
		return seats.SeatLease{}, domain.ErrNotFound
	}
	if s.State == seats.SeatStateReleased {
		return seats.SeatLease{}, domain.ErrConflict
	}
	if _, reserved := m.reservations[k]; reserved {
		return seats.SeatLease{}, domain.ErrConflict
	}
	m.reservations[k] = seats.SeatReservation{
		SeatID:     s.ID,
		Resource:   r,
		SeatIdx:    s.SeatIdx,
		LeaseEpoch: s.LeaseEpoch,
		ReservedAt: reservedAt,
	}
	return s, nil
}

func (m *memSeatsStore) CommitSeatRevoke(_ context.Context, networkID, resourceID, seatID string, updatedAt int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := m.key(networkID, seatID)
	if _, ok := m.reservations[k]; !ok {
		return domain.ErrConflict
	}
	delete(m.reservations, k)
	s, ok := m.leases[k]
	if !ok || s.ResourceID != resourceID {
		return domain.ErrNotFound
	}
	if s.State == seats.SeatStateReleased {
		return domain.ErrConflict
	}
	s.State = seats.SeatStateReleased
	s.UpdatedAt = updatedAt
	m.leases[k] = s
	return nil
}

func (m *memSeatsStore) ReleaseSeatReservation(_ context.Context, networkID, resourceID, seatID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := m.key(networkID, seatID)
	if resv, ok := m.reservations[k]; ok && resv.Resource.ID == resourceID {
		delete(m.reservations, k)
	}
	return nil
}

func (m *memSeatsStore) MarkSeatReleased(_ context.Context, networkID, resourceID, seatID string, updatedAt int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := m.key(networkID, seatID)
	s, ok := m.leases[k]
	if !ok || s.ResourceID != resourceID {
		return domain.ErrNotFound
	}
	if s.State == seats.SeatStateReleased {
		return domain.ErrConflict
	}
	s.State = seats.SeatStateReleased
	s.UpdatedAt = updatedAt
	m.leases[k] = s
	return nil
}

type memAuditor struct {
	entries []audit.Entry
}

func (a *memAuditor) AppendAudit(_ context.Context, entry audit.Entry) error {
	a.entries = append(a.entries, entry)
	return nil
}

type fakeSubmitter struct {
	puts       []controlplane.SeatLeasePut
	tombstones []controlplane.SeatLeaseTombstone
	status     uint8
	err        error
}

func (f *fakeSubmitter) SubmitSeatLeasePut(_ context.Context, in controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	f.puts = append(f.puts, in)
	if f.err != nil {
		return nil, oplog.Hash{}, f.err
	}
	st := f.status
	if st == 0 {
		st = sync.SubmitAccepted
	}
	h := oplog.Hash(bytes.Repeat([]byte{0x44}, 32))
	return &sync.SubmitOpResponse{Version: sync.ProtocolVersion, Status: st, OpHash: h[:]}, h, nil
}

func (f *fakeSubmitter) SubmitSeatLeaseTombstone(_ context.Context, in controlplane.SeatLeaseTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
	f.tombstones = append(f.tombstones, in)
	if f.err != nil {
		return nil, oplog.Hash{}, f.err
	}
	st := f.status
	if st == 0 {
		st = sync.SubmitAccepted
	}
	h := oplog.Hash(bytes.Repeat([]byte{0x55}, 32))
	return &sync.SubmitOpResponse{Version: sync.ProtocolVersion, Status: st, OpHash: h[:]}, h, nil
}

func TestSeatsServiceAuthzValidationAndLifecycle(t *testing.T) {
	ctx := context.Background()
	netID := "net-alpha"
	otherNet := "net-beta"
	resID := strings.Repeat("aa", 16)
	nodeID := strings.Repeat("bb", 32)
	devID := strings.Repeat("cc", 16)
	cap2 := 2
	now := time.Unix(1_700_000_000, 0).UTC()

	store := newMemSeatsStore()
	store.resources[store.key(netID, resID)] = seats.Resource{
		ID:           resID,
		Label:        "pool-a",
		Kind:         "ext_sub",
		Delivery:     "gateway",
		CapacityMode: "fixed",
		Capacity:     &cap2,
		SourceGen:    1,
		Status:       "active",
		Tags:         []string{},
		UpdatedAt:    now.UnixMilli(),
	}
	auditor := &memAuditor{}
	sub := &fakeSubmitter{}
	policy := authz.NewDefaultPolicy()

	owner := &authz.Subject{
		OperatorID:   1,
		Handle:       "op-owner",
		GlobalRole:   authz.RoleOwner,
		NetworkRoles: map[string]authz.Role{netID: authz.RoleOwner},
	}

	svc := seats.NewService(store, auditor, func(context.Context, string) (seats.Submitter, error) {
		return sub, nil
	}, policy, fixedClock(now))

	// Ungranted network must return ErrNotFound (404).
	if _, err := svc.ListResources(ctx, owner, otherNet); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("ungranted network ListResources: got %v, want ErrNotFound", err)
	}

	// Read-only role cannot issue seats (403).
	readerPolicy := authz.NewPolicy(map[authz.Role][]authz.Permission{
		"viewer": {authz.PermResourcesRead, authz.PermSeatsRead},
	})
	viewerSvc := seats.NewService(store, auditor, nil, readerPolicy, fixedClock(now))
	viewer := &authz.Subject{
		OperatorID:   2,
		Handle:       "op-viewer",
		GlobalRole:   "viewer",
		NetworkRoles: map[string]authz.Role{netID: "viewer"},
	}
	if _, err := viewerSvc.IssueSeat(ctx, viewer, netID, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: nodeID,
	}, "192.0.2.10"); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("viewer IssueSeat: got %v, want ErrForbidden", err)
	}

	// Validation checks.
	slot0 := uint64(0)
	if _, err := svc.IssueSeat(ctx, owner, netID, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 2, HolderKind: seats.HolderKindNode, HolderID: nodeID,
	}, "192.0.2.10"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("exceeding fixed capacity: got %v, want ErrInvalidInput", err)
	}
	if _, err := svc.IssueSeat(ctx, owner, netID, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 0, HolderKind: seats.HolderKindDevice, HolderID: devID,
	}, "192.0.2.10"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("device missing slot: got %v, want ErrInvalidInput", err)
	}
	if _, err := svc.IssueSeat(ctx, owner, netID, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: nodeID, Slot: &slot0,
	}, "192.0.2.10"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("node with slot: got %v, want ErrInvalidInput", err)
	}

	// Issue seat 0 to node.
	lease, err := svc.IssueSeat(ctx, owner, netID, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: nodeID,
	}, "192.0.2.10")
	if err != nil {
		t.Fatalf("IssueSeat: %v", err)
	}
	if lease.LeaseEpoch != 1 || lease.State != seats.SeatStateActive {
		t.Fatalf("unexpected lease: epoch=%d state=%s", lease.LeaseEpoch, lease.State)
	}

	// Duplicate active seat on seatIdx 0 must conflict.
	if _, err := svc.IssueSeat(ctx, owner, netID, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: nodeID,
	}, "192.0.2.10"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("duplicate active seat: got %v, want ErrConflict", err)
	}

	// Pending op blocks issuance with ErrConflict without saving a local seat.
	sub.err = controlplane.ErrPendingOpExists
	if _, err := svc.IssueSeat(ctx, owner, netID, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 1, HolderKind: seats.HolderKindDevice, HolderID: devID, Slot: &slot0,
	}, "192.0.2.10"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("pending op conflict: got %v, want ErrConflict", err)
	}
	sub.err = nil

	// Unconfigured submitter fails closed with ErrUnavailable.
	noSubSvc := seats.NewService(store, auditor, nil, policy, fixedClock(now))
	if _, err := noSubSvc.IssueSeat(ctx, owner, netID, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 1, HolderKind: seats.HolderKindDevice, HolderID: devID, Slot: &slot0,
	}, "192.0.2.10"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("nil submitter: got %v, want ErrUnavailable", err)
	}

	// Revoke seat 0.
	if err := svc.RevokeSeat(ctx, owner, netID, resID, lease.ID, "192.0.2.10"); err != nil {
		t.Fatalf("RevokeSeat: %v", err)
	}
	if len(sub.tombstones) != 1 || len(sub.tombstones[0].Deps) != 1 {
		t.Fatalf("expected tombstone with put op dep, got %+v", sub.tombstones)
	}
	if err := svc.RevokeSeat(ctx, owner, netID, resID, lease.ID, "192.0.2.10"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("double revoke: got %v, want ErrConflict", err)
	}

	// Re-issuing seat 0 increments lease epoch to 2.
	lease2, err := svc.IssueSeat(ctx, owner, netID, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 0, HolderKind: seats.HolderKindDevice, HolderID: devID, Slot: &slot0,
	}, "192.0.2.10")
	if err != nil {
		t.Fatalf("re-issue seat 0: %v", err)
	}
	if lease2.LeaseEpoch != 2 {
		t.Fatalf("expected epoch 2 on re-issue, got %d", lease2.LeaseEpoch)
	}

	// Audit log contains issue and revoke success entries.
	var issuedOK, revokedOK int
	for _, e := range auditor.entries {
		if e.Action == "seat.issued" && e.Outcome == audit.OutcomeSuccess {
			issuedOK++
		}
		if e.Action == "seat.revoked" && e.Outcome == audit.OutcomeSuccess {
			revokedOK++
		}
	}
	if issuedOK != 2 || revokedOK != 1 {
		t.Fatalf("audit counts: issuedOK=%d revokedOK=%d", issuedOK, revokedOK)
	}
}

type hookSubmitter struct {
	puts atomic.Int64
	fn   func(controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error)
}

func (h *hookSubmitter) SubmitSeatLeasePut(_ context.Context, in controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	h.puts.Add(1)
	return h.fn(in)
}

func (h *hookSubmitter) SubmitSeatLeaseTombstone(context.Context, controlplane.SeatLeaseTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
	return nil, oplog.Hash{}, errors.New("unexpected tombstone")
}

func TestIssueSeatReservationRetentionAndRelease(t *testing.T) {
	ctx := context.Background()
	netID := "net-alpha"
	resID := strings.Repeat("aa", 16)
	nodeA := strings.Repeat("bb", 32)
	nodeB := strings.Repeat("cc", 32)
	now := time.Unix(1_700_000_000, 0).UTC()

	store := newMemSeatsStore()
	store.resources[store.key(netID, resID)] = seats.Resource{
		ID:           resID,
		Label:        "pool-a",
		Kind:         "ext_sub",
		Delivery:     "gateway",
		CapacityMode: "unlimited",
		SourceGen:    1,
		Status:       "active",
		Tags:         []string{},
		UpdatedAt:    now.UnixMilli(),
	}
	owner := &authz.Subject{
		OperatorID:   1,
		Handle:       "op-owner",
		GlobalRole:   authz.RoleOwner,
		NetworkRoles: map[string]authz.Role{netID: authz.RoleOwner},
	}

	sub := &hookSubmitter{}
	svc := seats.NewService(store, &memAuditor{}, func(context.Context, string) (seats.Submitter, error) {
		return sub, nil
	}, authz.NewDefaultPolicy(), fixedClock(now))

	// Ambiguous failure keeps the reservation so another caller cannot sign a
	// conflicting lease for the same (seatIdx, epoch).
	hashA := oplog.Hash(bytes.Repeat([]byte{0x77}, 32))
	sub.fn = func(controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
		return nil, hashA, controlplane.ErrAmbiguousSubmit
	}
	if _, err := svc.IssueSeat(ctx, owner, netID, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: nodeA,
	}, "192.0.2.10"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("ambiguous submit: got %v, want ErrUnavailable", err)
	}

	// Second attempt on seat 0 must conflict BEFORE calling submitter again.
	callsBefore := sub.puts.Load()
	if _, err := svc.IssueSeat(ctx, owner, netID, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: nodeB,
	}, "192.0.2.10"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("reserved seat 0 retry: got %v, want ErrConflict", err)
	}
	if sub.puts.Load() != callsBefore {
		t.Fatalf("submitter called for reserved seat 0: got %d, want %d", sub.puts.Load(), callsBefore)
	}

	// Definitive rejection releases the reservation so seat 1 can be retried cleanly.
	sub.fn = func(controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
		return &sync.SubmitOpResponse{Version: sync.ProtocolVersion, Status: sync.SubmitRejected, Reason: "policy"}, hashA, nil
	}
	if _, err := svc.IssueSeat(ctx, owner, netID, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 1, HolderKind: seats.HolderKindNode, HolderID: nodeA,
	}, "192.0.2.10"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("rejected submit: got %v, want ErrConflict", err)
	}
	sub.fn = func(controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
		return &sync.SubmitOpResponse{Version: sync.ProtocolVersion, Status: sync.SubmitAccepted, OpHash: hashA[:]}, hashA, nil
	}
	lease, err := svc.IssueSeat(ctx, owner, netID, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 1, HolderKind: seats.HolderKindNode, HolderID: nodeB,
	}, "192.0.2.10")
	if err != nil {
		t.Fatalf("re-issue seat 1 after rejection: %v", err)
	}
	if lease.LeaseEpoch != 1 {
		t.Fatalf("expected epoch 1 after rejection, got %d", lease.LeaseEpoch)
	}
}

type cancelCheckingSeatsStore struct {
	*memSeatsStore
}

func (c *cancelCheckingSeatsStore) ReleaseSeatReservation(ctx context.Context, networkID, resourceID, seatID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.memSeatsStore.ReleaseSeatReservation(ctx, networkID, resourceID, seatID)
}

func TestIssueSeatCancelAndRejectedCtxRelease(t *testing.T) {
	ctx := context.Background()
	netID := "net-alpha"
	resID := strings.Repeat("aa", 16)
	nodeA := strings.Repeat("bb", 32)
	now := time.Unix(1_700_000_000, 0).UTC()

	base := newMemSeatsStore()
	base.resources[base.key(netID, resID)] = seats.Resource{
		ID: resID, Label: "pool-a", Kind: "ext_sub", Delivery: "gateway",
		CapacityMode: "unlimited", SourceGen: 1, Status: "active", Tags: []string{}, UpdatedAt: now.UnixMilli(),
	}
	store := &cancelCheckingSeatsStore{memSeatsStore: base}
	owner := &authz.Subject{
		OperatorID: 1, Handle: "op-owner", GlobalRole: authz.RoleOwner,
		NetworkRoles: map[string]authz.Role{netID: authz.RoleOwner},
	}

	sub := &hookSubmitter{}
	svc := seats.NewService(store, &memAuditor{}, func(context.Context, string) (seats.Submitter, error) {
		return sub, nil
	}, authz.NewDefaultPolicy(), fixedClock(now))

	// Pre-reserve cancel (zero opHash) releases seat reservation even with canceled ctx.
	reqCtx1, cancel1 := context.WithCancel(ctx)
	sub.fn = func(controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
		cancel1()
		return nil, oplog.Hash{}, context.Canceled
	}
	if _, err := svc.IssueSeat(reqCtx1, owner, netID, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: nodeA,
	}, "192.0.2.10"); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-reserve cancel: got %v, want context.Canceled", err)
	}
	if len(base.reservations) != 0 {
		t.Fatalf("expected seat reservation released on pre-reserve cancel, got %+v", base.reservations)
	}

	// SubmitRejected with canceled ctx still releases seat reservation via WithoutCancel.
	reqCtx2, cancel2 := context.WithCancel(ctx)
	sub.fn = func(controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
		cancel2()
		return &sync.SubmitOpResponse{Version: sync.ProtocolVersion, Status: sync.SubmitRejected, Reason: "policy"}, oplog.Hash{0x11}, nil
	}
	if _, err := svc.IssueSeat(reqCtx2, owner, netID, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: nodeA,
	}, "192.0.2.10"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("rejected with canceled ctx: got %v, want ErrConflict", err)
	}
	if len(base.reservations) != 0 {
		t.Fatalf("expected seat reservation released on SubmitRejected with canceled ctx, got %+v", base.reservations)
	}
}
