package seats_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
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
	resources map[string]seats.Resource
	leases    map[string]seats.SeatLease
}

func newMemSeatsStore() *memSeatsStore {
	return &memSeatsStore{
		resources: map[string]seats.Resource{},
		leases:    map[string]seats.SeatLease{},
	}
}

func (m *memSeatsStore) key(netID, id string) string { return netID + ":" + id }

func (m *memSeatsStore) ListResources(_ context.Context, networkID string) ([]seats.Resource, error) {
	var out []seats.Resource
	for k, r := range m.resources {
		if strings.HasPrefix(k, networkID+":") {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *memSeatsStore) GetResource(_ context.Context, networkID, resourceID string) (seats.Resource, error) {
	r, ok := m.resources[m.key(networkID, resourceID)]
	if !ok {
		return seats.Resource{}, domain.ErrNotFound
	}
	return r, nil
}

func (m *memSeatsStore) ListSeats(_ context.Context, networkID, resourceID string) ([]seats.SeatLease, error) {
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
	s, ok := m.leases[m.key(networkID, seatID)]
	if !ok || s.ResourceID != resourceID {
		return seats.SeatLease{}, domain.ErrNotFound
	}
	return s, nil
}

func (m *memSeatsStore) MaxSeatEpoch(_ context.Context, networkID, resourceID string, seatIdx uint64) (uint64, error) {
	var maxEpoch uint64
	prefix := networkID + ":"
	for k, s := range m.leases {
		if strings.HasPrefix(k, prefix) && s.ResourceID == resourceID && s.SeatIdx == seatIdx && s.LeaseEpoch > maxEpoch {
			maxEpoch = s.LeaseEpoch
		}
	}
	return maxEpoch, nil
}

func (m *memSeatsStore) SaveSeat(_ context.Context, networkID string, seat seats.SeatLease) error {
	m.leases[m.key(networkID, seat.ID)] = seat
	return nil
}

func (m *memSeatsStore) MarkSeatReleased(_ context.Context, networkID, resourceID, seatID string, updatedAt int64) error {
	k := m.key(networkID, seatID)
	s, ok := m.leases[k]
	if !ok || s.ResourceID != resourceID {
		return domain.ErrNotFound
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
