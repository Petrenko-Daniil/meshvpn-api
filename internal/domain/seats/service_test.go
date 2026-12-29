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
	nextID       int64
	mu           gosync.Mutex
	resources    map[string]seats.Resource
	leases       map[string]seats.SeatLease
	reservations map[string]seats.SeatReservation
	pending      map[string]seats.PendingSeatReservation
}

func newMemSeatsStore() *memSeatsStore {
	return &memSeatsStore{
		resources:    map[string]seats.Resource{},
		leases:       map[string]seats.SeatLease{},
		reservations: map[string]seats.SeatReservation{},
		pending:      map[string]seats.PendingSeatReservation{},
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
	m.nextID++
	resv := seats.SeatReservation{
		ReservationID: m.nextID,
		SeatID:        seatID,
		Resource:      r,
		SeatIdx:       in.SeatIdx,
		LeaseEpoch:    epoch,
		ReservedAt:    in.ReservedAt,
	}
	m.reservations[m.key(networkID, seatID)] = resv
	return resv, nil
}

func (m *memSeatsStore) CommitSeatReservation(_ context.Context, networkID string, seat seats.SeatLease, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := m.key(networkID, seat.ID)
	resv, ok := m.reservations[k]
	if !ok || resv.ReservationID != id || resv.Resource.ID != seat.ResourceID || resv.SeatIdx != seat.SeatIdx || resv.LeaseEpoch != seat.LeaseEpoch {
		return domain.ErrConflict
	}
	delete(m.reservations, k)
	delete(m.pending, k)
	m.leases[k] = seat
	return nil
}

func (m *memSeatsStore) ReserveSeatRevoke(_ context.Context, networkID, resourceID, seatID string, reservedAt int64) (seats.SeatLease, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.resources[m.key(networkID, resourceID)]
	if !ok {
		return seats.SeatLease{}, 0, domain.ErrNotFound
	}
	k := m.key(networkID, seatID)
	s, ok := m.leases[k]
	if !ok || s.ResourceID != resourceID {
		return seats.SeatLease{}, 0, domain.ErrNotFound
	}
	if s.State == seats.SeatStateReleased {
		return seats.SeatLease{}, 0, domain.ErrConflict
	}
	if _, reserved := m.reservations[k]; reserved {
		return seats.SeatLease{}, 0, domain.ErrConflict
	}
	m.nextID++
	m.reservations[k] = seats.SeatReservation{
		ReservationID: m.nextID,
		SeatID:        s.ID,
		Resource:      r,
		SeatIdx:       s.SeatIdx,
		LeaseEpoch:    s.LeaseEpoch,
		ReservedAt:    reservedAt,
	}
	return s, m.nextID, nil
}

func (m *memSeatsStore) CommitSeatRevoke(_ context.Context, networkID, resourceID, seatID string, updatedAt, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := m.key(networkID, seatID)
	if r, ok := m.reservations[k]; !ok || r.ReservationID != id {
		return domain.ErrConflict
	}
	delete(m.reservations, k)
	delete(m.pending, k)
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

func (m *memSeatsStore) MarkSeatReservationAmbiguous(_ context.Context, networkID, resourceID, seatID string, pending seats.PendingSeatReservation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := m.key(networkID, seatID)
	resv, ok := m.reservations[k]
	if !ok || resv.ReservationID != pending.ReservationID || resv.Resource.ID != resourceID {
		return domain.ErrConflict
	}
	if _, already := m.pending[k]; already {
		return nil
	}
	pending.State = seats.SeatReservationStateAmbiguous
	m.pending[k] = pending
	return nil
}

func (m *memSeatsStore) ListSeatReservations(_ context.Context, networkID string) ([]seats.PendingSeatReservation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prefix := networkID + ":"
	var out []seats.PendingSeatReservation
	for k, p := range m.pending {
		if strings.HasPrefix(k, prefix) && p.State == seats.SeatReservationStateAmbiguous {
			out = append(out, p)
		}
	}
	return out, nil
}

func (m *memSeatsStore) ReleaseSeatReservation(_ context.Context, networkID, resourceID, seatID string, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := m.key(networkID, seatID)
	if resv, ok := m.reservations[k]; ok && resv.ReservationID == id && resv.Resource.ID == resourceID {
		delete(m.reservations, k)
		delete(m.pending, k)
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

	// A rejection cannot disprove a concurrent delivery.
	sub.fn = func(controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
		return &sync.SubmitOpResponse{Status: sync.SubmitRejected}, hashA, nil
	}
	if _, err := svc.IssueSeat(ctx, owner, netID, resID, seats.CreateSeatLeaseInput{SeatIdx: 1, HolderKind: seats.HolderKindNode, HolderID: nodeA}, ""); !errors.Is(err, domain.ErrUnavailable) || len(store.reservations) != 2 {
		t.Fatalf("rejection released seat: %v", err)
	}
}

type cancelCheckingSeatsStore struct {
	*memSeatsStore
}

func (c *cancelCheckingSeatsStore) ReleaseSeatReservation(ctx context.Context, networkID, resourceID, seatID string, id int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.memSeatsStore.ReleaseSeatReservation(ctx, networkID, resourceID, seatID, id)
}

func TestIssueSeatCanceledBeforeAndAfterSubmission(t *testing.T) {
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

	// Once signed, keep the reservation even on rejection.
	reqCtx2, cancel2 := context.WithCancel(ctx)
	sub.fn = func(controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
		cancel2()
		return &sync.SubmitOpResponse{Version: sync.ProtocolVersion, Status: sync.SubmitRejected, Reason: "policy"}, oplog.Hash{0x11}, nil
	}
	if _, err := svc.IssueSeat(reqCtx2, owner, netID, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: nodeA,
	}, "192.0.2.10"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("rejected with canceled ctx: got %v, want ErrConflict", err)
	}
	if len(base.pending) != 1 {
		t.Fatalf("expected seat reservation retained on SubmitRejected with canceled ctx, got %+v", base.reservations)
	}
}

type reconcilingSubmitter struct {
	puts         atomic.Int64
	tombstones   atomic.Int64
	putFn        func(controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error)
	tombstoneFn  func(controlplane.SeatLeaseTombstone) (*sync.SubmitOpResponse, oplog.Hash, error)
	reconcileFn  func(oplog.Hash, string, uint8) (bool, error)
	reconcileHit atomic.Int64
}

func (r *reconcilingSubmitter) SubmitSeatLeasePut(_ context.Context, in controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	r.puts.Add(1)
	return r.putFn(in)
}

func (r *reconcilingSubmitter) SubmitSeatLeaseTombstone(_ context.Context, in controlplane.SeatLeaseTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
	r.tombstones.Add(1)
	return r.tombstoneFn(in)
}

func (r *reconcilingSubmitter) ReconcileSeat(_ context.Context, opHash oplog.Hash, id string, action uint8) (bool, error) {
	r.reconcileHit.Add(1)
	return r.reconcileFn(opHash, id, action)
}

func (*fakeSubmitter) ReconcileSeat(context.Context, oplog.Hash, string, uint8) (bool, error) {
	return true, nil
}

func TestReconcileSeatIssueTimeoutAppliedAndUnknown(t *testing.T) {
	ctx := context.Background()
	netID := "net-alpha"
	resID := strings.Repeat("aa", 16)
	nodeA := strings.Repeat("bb", 32)
	nodeB := strings.Repeat("cc", 32)
	now := time.Unix(1_700_000_000, 0).UTC()

	store := newMemSeatsStore()
	store.resources[store.key(netID, resID)] = seats.Resource{
		ID: resID, Label: "pool-a", Kind: "ext_sub", Delivery: "gateway",
		CapacityMode: "unlimited", SourceGen: 1, Status: "active", Tags: []string{}, UpdatedAt: now.UnixMilli(),
	}
	owner := &authz.Subject{
		OperatorID: 1, Handle: "op-owner", GlobalRole: authz.RoleOwner,
		NetworkRoles: map[string]authz.Role{netID: authz.RoleOwner},
	}
	sub := &reconcilingSubmitter{}
	svc := seats.NewService(store, &memAuditor{}, func(context.Context, string) (seats.Submitter, error) {
		return sub, nil
	}, authz.NewDefaultPolicy(), fixedClock(now))

	// --- Case 1: timeout-but-applied on seat 0 ---
	hash0 := oplog.Hash(bytes.Repeat([]byte{0x61}, 32))
	sub.putFn = func(controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
		return nil, hash0, controlplane.ErrAmbiguousSubmit
	}
	if _, err := svc.IssueSeat(ctx, owner, netID, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: nodeA,
	}, "192.0.2.10"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("seat 0 ambiguous submit: got %v, want ErrUnavailable", err)
	}

	// While authority status is unknown, NEVER release reservation.
	sub.reconcileFn = func(oplog.Hash, string, uint8) (bool, error) {
		return false, nil
	}
	rep, err := svc.ReconcileReservations(ctx, netID)
	if err != nil || rep.Checked != 1 || rep.Pending != 1 || rep.Committed != 0 {
		t.Fatalf("reconcile unknown: rep=%+v err=%v", rep, err)
	}
	if len(store.reservations) != 1 || len(store.leases) != 0 {
		t.Fatalf("expected reservation retained while unknown: resv=%d leases=%d", len(store.reservations), len(store.leases))
	}

	// Now authority confirms op WAS applied -> commit original lease for nodeA.
	sub.reconcileFn = func(gotHash oplog.Hash, id string, action uint8) (bool, error) {
		if gotHash != hash0 || id == "" || action != oplog.ActionPut {
			t.Fatalf("unexpected reconcile args: hash=%x id=%s action=%d", gotHash, id, action)
		}
		return true, nil
	}
	rep, err = svc.ReconcileReservations(ctx, netID)
	if err != nil || rep.Checked != 1 || rep.Committed != 1 {
		t.Fatalf("reconcile applied: rep=%+v err=%v", rep, err)
	}
	if len(store.reservations) != 0 || len(store.leases) != 1 {
		t.Fatalf("expected reservation committed: resv=%d leases=%d", len(store.reservations), len(store.leases))
	}
	for _, l := range store.leases {
		if l.HolderID != nodeA || l.State != seats.SeatStateActive || l.LeaseEpoch != 1 {
			t.Fatalf("unexpected committed lease: %+v", l)
		}
	}
	// Another caller attempting seat 0 must still get ErrConflict.
	if _, err := svc.IssueSeat(ctx, owner, netID, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: nodeB,
	}, "192.0.2.10"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("seat 0 after applied reconcile: got %v, want ErrConflict", err)
	}

	// --- Case 2: timeout-not-applied on seat 1 ---
	hash1 := oplog.Hash(bytes.Repeat([]byte{0x62}, 32))
	sub.putFn = func(controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
		return nil, hash1, controlplane.ErrAmbiguousSubmit
	}
	if _, err := svc.IssueSeat(ctx, owner, netID, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 1, HolderKind: seats.HolderKindNode, HolderID: nodeA,
	}, "192.0.2.10"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("seat 1 ambiguous submit: got %v, want ErrUnavailable", err)
	}

	sub.reconcileFn = func(oplog.Hash, string, uint8) (bool, error) { return false, nil }
	if _, err := svc.IssueSeat(ctx, owner, netID, resID, seats.CreateSeatLeaseInput{SeatIdx: 1, HolderKind: seats.HolderKindNode, HolderID: nodeB}, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("unverified seat reused: %v", err)
	}
}

func TestReconcileSeatRevokeRequiresEvaluation(t *testing.T) {
	for name, status := range map[string]uint8{"timeout": 0, "accepted": sync.SubmitAccepted, "stored": sync.SubmitStored, "duplicate": sync.SubmitDuplicate} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			netID := "net-alpha"
			resID := strings.Repeat("aa", 16)
			nodeA := strings.Repeat("bb", 32)
			now := time.Unix(1_700_000_000, 0).UTC()

			store := newMemSeatsStore()
			store.resources[store.key(netID, resID)] = seats.Resource{
				ID: resID, Label: "pool-a", Kind: "ext_sub", Delivery: "gateway",
				CapacityMode: "unlimited", SourceGen: 1, Status: "active", Tags: []string{}, UpdatedAt: now.UnixMilli(),
			}
			owner := &authz.Subject{
				OperatorID: 1, Handle: "op-owner", GlobalRole: authz.RoleOwner,
				NetworkRoles: map[string]authz.Role{netID: authz.RoleOwner},
			}
			sub := &reconcilingSubmitter{}
			svc := seats.NewService(store, &memAuditor{}, func(context.Context, string) (seats.Submitter, error) {
				return sub, nil
			}, authz.NewDefaultPolicy(), fixedClock(now))

			hPut := oplog.Hash(bytes.Repeat([]byte{0x71}, 32))
			sub.putFn = func(controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
				return &sync.SubmitOpResponse{Version: sync.ProtocolVersion, Status: sync.SubmitAccepted, OpHash: hPut[:]}, hPut, nil
			}
			lease, err := svc.IssueSeat(ctx, owner, netID, resID, seats.CreateSeatLeaseInput{
				SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: nodeA,
			}, "192.0.2.10")
			if err != nil {
				t.Fatalf("IssueSeat: %v", err)
			}

			// A transport acknowledgement alone must never free the seat.
			sub.reconcileFn = func(oplog.Hash, string, uint8) (bool, error) { return false, nil }
			hRev := oplog.Hash(bytes.Repeat([]byte{0x72}, 32))
			sub.tombstoneFn = func(controlplane.SeatLeaseTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
				if status == 0 {
					return nil, hRev, controlplane.ErrAmbiguousSubmit
				}
				return &sync.SubmitOpResponse{Status: status, OpHash: hRev[:]}, hRev, nil
			}
			if err := svc.RevokeSeat(ctx, owner, netID, resID, lease.ID, "192.0.2.10"); !errors.Is(err, domain.ErrUnavailable) {
				t.Fatalf("ambiguous revoke: got %v, want ErrUnavailable", err)
			}

			// Unverified tombstone keeps the seat active and reserved.
			rep, err := svc.ReconcileReservations(ctx, netID)
			if err != nil || rep.Pending != 1 || rep.Committed != 0 {
				t.Fatalf("revoke not-applied reconcile: rep=%+v err=%v", rep, err)
			}
			got, err := store.GetSeat(ctx, netID, resID, lease.ID)
			if err != nil || got.State != seats.SeatStateActive {
				t.Fatalf("expected seat still active after not-applied revoke: %+v err=%v", got, err)
			}

			if err := svc.RevokeSeat(ctx, owner, netID, resID, lease.ID, ""); !errors.Is(err, domain.ErrConflict) {
				t.Fatalf("unverified revoke repeated: %v", err)
			}
			sub.reconcileFn = func(oplog.Hash, string, uint8) (bool, error) {
				return true, nil
			}
			rep, err = svc.ReconcileReservations(ctx, netID)
			if err != nil || rep.Committed != 1 {
				t.Fatalf("revoke applied reconcile: rep=%+v err=%v", rep, err)
			}
			got, err = store.GetSeat(ctx, netID, resID, lease.ID)
			if err != nil || got.State != seats.SeatStateReleased {
				t.Fatalf("expected seat released after applied revoke: %+v err=%v", got, err)
			}
		})
	}
}

func TestReconcileDoesNotReleaseOnCorruptPendingState(t *testing.T) {
	ctx := context.Background()
	netID := "net-alpha"
	resID := strings.Repeat("aa", 16)
	seatID := strings.Repeat("dd", 32)
	now := time.Unix(1_700_000_000, 0).UTC()

	store := newMemSeatsStore()
	store.reservations[store.key(netID, seatID)] = seats.SeatReservation{SeatID: seatID, Resource: seats.Resource{ID: resID}, SeatIdx: 0, LeaseEpoch: 1}
	store.pending[store.key(netID, seatID)] = seats.PendingSeatReservation{
		ResourceID:       resID,
		SeatID:           seatID,
		SeatIdx:          0,
		LeaseEpoch:       1,
		Action:           seats.SeatReservationActionIssue,
		State:            seats.SeatReservationStateAmbiguous,
		PendingOpHash:    strings.Repeat("11", 32),
		PendingStateJSON: "{not-json",
	}

	sub := &reconcilingSubmitter{
		reconcileFn: func(oplog.Hash, string, uint8) (bool, error) {
			return true, nil
		},
	}
	svc := seats.NewService(store, &memAuditor{}, func(context.Context, string) (seats.Submitter, error) {
		return sub, nil
	}, authz.NewDefaultPolicy(), fixedClock(now))

	rep, err := svc.ReconcileReservations(ctx, netID)
	if err != nil || rep.Pending != 1 || rep.Committed != 0 || len(rep.Errors) != 1 {
		t.Fatalf("expected fail-closed pending on corrupt state: rep=%+v err=%v", rep, err)
	}
	if len(store.reservations) != 1 {
		t.Fatalf("expected reservation retained on corrupt state")
	}
}

func TestRevokeRequiresIssuanceHash(t *testing.T) {
	store := newMemSeatsStore()
	netID, resourceID, seatID := "network", strings.Repeat("ab", 16), strings.Repeat("cd", 32)
	store.resources[store.key(netID, resourceID)] = seats.Resource{ID: resourceID}
	owner := &authz.Subject{OperatorID: 1, GlobalRole: authz.RoleOwner, NetworkRoles: map[string]authz.Role{netID: authz.RoleOwner}}
	sub := &reconcilingSubmitter{tombstoneFn: func(controlplane.SeatLeaseTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
		t.Fatal("submitted an unverifiable revoke")
		return nil, oplog.Hash{}, nil
	}}
	svc := seats.NewService(store, nil, func(context.Context, string) (seats.Submitter, error) { return sub, nil }, authz.NewDefaultPolicy(), nil)
	for _, hash := range []string{"", "abcd", strings.Repeat("zz", 32), strings.Repeat("00", 32)} {
		store.leases[store.key(netID, seatID)] = seats.SeatLease{ID: seatID, ResourceID: resourceID, State: seats.SeatStateActive, LeaseEpoch: 1, OpHash: hash}
		if err := svc.RevokeSeat(context.Background(), owner, netID, resourceID, seatID, ""); !errors.Is(err, domain.ErrConflict) || len(store.reservations) != 0 {
			t.Fatalf("hash %q: err=%v reservations=%d", hash, err, len(store.reservations))
		}
	}
}
