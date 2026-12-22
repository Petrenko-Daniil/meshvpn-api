package seats

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	gosync "sync"
	"time"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/audit"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

const (
	maxSeatIdx      = 65534
	resourceIDLen   = 16
	seatIDLen       = 32
	beneficiaryLen  = 16
	nodeHolderIDLen = 32
	maxHolderIDLen  = 32
)

// ReserveSeatInput describes the seat slot to reserve atomically before signing.
type ReserveSeatInput struct {
	SeatIdx     uint64
	LoanOfEpoch *uint64
	ReservedAt  int64
	// SeatID computes the deterministic lowercase hex EntitySeatLease ID for epoch.
	SeatID func(epoch uint64) string
}

// SeatReservation holds an atomically reserved (seat_idx, lease_epoch) slot
// until the authority submit is definitively committed or rejected.
type SeatReservation struct {
	SeatID     string
	Resource   Resource
	SeatIdx    uint64
	LeaseEpoch uint64
	ReservedAt int64
}

// Store persists read views of resources and seat leases projected from the
// network oplog and written after authority acceptance.
type Store interface {
	ListResources(ctx context.Context, networkID string) ([]Resource, error)
	GetResource(ctx context.Context, networkID, resourceID string) (Resource, error)
	ListSeats(ctx context.Context, networkID, resourceID string) ([]SeatLease, error)
	GetSeat(ctx context.Context, networkID, resourceID, seatID string) (SeatLease, error)
	ReserveSeat(ctx context.Context, networkID, resourceID string, in ReserveSeatInput) (SeatReservation, error)
	CommitSeatReservation(ctx context.Context, networkID string, seat SeatLease) error
	ReserveSeatRevoke(ctx context.Context, networkID, resourceID, seatID string, reservedAt int64) (SeatLease, error)
	CommitSeatRevoke(ctx context.Context, networkID, resourceID, seatID string, updatedAt int64) error
	ReleaseSeatReservation(ctx context.Context, networkID, resourceID, seatID string) error
	MarkSeatReleased(ctx context.Context, networkID, resourceID, seatID string, updatedAt int64) error
}

// AuditStore appends immutable audit records.
type AuditStore interface {
	AppendAudit(ctx context.Context, entry audit.Entry) error
}

// Submitter signs and durably submits EntitySeatLease operations via a
// delegated res:lease key (implemented by *controlplane.Submitter).
type Submitter interface {
	SubmitSeatLeasePut(ctx context.Context, in controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error)
	SubmitSeatLeaseTombstone(ctx context.Context, in controlplane.SeatLeaseTombstone) (*sync.SubmitOpResponse, oplog.Hash, error)
}

// SubmitterResolver returns the delegated res:lease Submitter for networkID.
type SubmitterResolver func(ctx context.Context, networkID string) (Submitter, error)

// Service implements authorized resource listing and delegated seat-lease
// issuance/revocation with audit logging.
type Service struct {
	store    Store
	auditor  AuditStore
	resolver SubmitterResolver
	policy   *authz.Policy
	clock    domain.Clock

	hlcMu   gosync.Mutex
	lastHLC uint64
}

// NewService constructs a seats Service. resolver may be nil; read endpoints
// continue to work while mutations fail closed with domain.ErrUnavailable.
func NewService(store Store, auditor AuditStore, resolver SubmitterResolver, policy *authz.Policy, clock domain.Clock) *Service {
	if clock == nil {
		clock = domain.SystemClock{}
	}
	return &Service{
		store:    store,
		auditor:  auditor,
		resolver: resolver,
		policy:   policy,
		clock:    clock,
	}
}

// ListResources returns resources in networkID visible to sub.
func (s *Service) ListResources(ctx context.Context, sub *authz.Subject, networkID string) (ResourceListResponse, error) {
	if err := s.policy.AuthorizeNetwork(sub, networkID, authz.PermResourcesRead); err != nil {
		return ResourceListResponse{}, err
	}
	items, err := s.store.ListResources(ctx, networkID)
	if err != nil {
		return ResourceListResponse{}, err
	}
	if items == nil {
		items = []Resource{}
	}
	var newest int64
	for i := range items {
		if items[i].Tags == nil {
			items[i].Tags = []string{}
		}
		if items[i].UpdatedAt > newest {
			newest = items[i].UpdatedAt
		}
	}
	return ResourceListResponse{
		Items:     items,
		UpdatedAt: newest,
	}, nil
}

// ListSeats returns seat leases for resourceID in networkID.
func (s *Service) ListSeats(ctx context.Context, sub *authz.Subject, networkID, resourceID string) (SeatLeaseListResponse, error) {
	if err := s.policy.AuthorizeNetwork(sub, networkID, authz.PermSeatsRead); err != nil {
		return SeatLeaseListResponse{}, err
	}
	if _, err := decodeLowerHex(resourceID, resourceIDLen, resourceIDLen, "resourceId"); err != nil {
		return SeatLeaseListResponse{}, err
	}
	if _, err := s.store.GetResource(ctx, networkID, resourceID); err != nil {
		return SeatLeaseListResponse{}, err
	}
	items, err := s.store.ListSeats(ctx, networkID, resourceID)
	if err != nil {
		return SeatLeaseListResponse{}, err
	}
	if items == nil {
		items = []SeatLease{}
	}
	var newest int64
	for i := range items {
		if items[i].UpdatedAt > newest {
			newest = items[i].UpdatedAt
		}
	}
	return SeatLeaseListResponse{
		Items:     items,
		UpdatedAt: newest,
	}, nil
}

// IssueSeat validates in, submits a delegated EntitySeatLease Put op via the
// network's res:lease Submitter, persists the issued seat view, and records an
// audit entry.
func (s *Service) IssueSeat(ctx context.Context, sub *authz.Subject, networkID, resourceID string, in CreateSeatLeaseInput, remoteIP string) (SeatLease, error) {
	if err := s.policy.AuthorizeNetwork(sub, networkID, authz.PermSeatsCreate); err != nil {
		return SeatLease{}, err
	}
	resBytes, err := decodeLowerHex(resourceID, resourceIDLen, resourceIDLen, "resourceId")
	if err != nil {
		return SeatLease{}, err
	}
	holderKind, holderBytes, beneficiaryBytes, err := validateCreateInput(in)
	if err != nil {
		return SeatLease{}, err
	}
	// Unknown resources are 404 regardless of signer availability, so the
	// lookup runs before the submitter is resolved.
	if _, err := s.store.GetResource(ctx, networkID, resourceID); err != nil {
		return SeatLease{}, err
	}

	submitter, err := s.resolveSubmitter(ctx, networkID)
	if err != nil {
		return SeatLease{}, err
	}

	now := s.clock.NowUTC(ctx)
	reservation, err := s.store.ReserveSeat(ctx, networkID, resourceID, ReserveSeatInput{
		SeatIdx:     in.SeatIdx,
		LoanOfEpoch: in.LoanOfEpoch,
		ReservedAt:  now.UnixMilli(),
		SeatID: func(epoch uint64) string {
			id := oplog.SeatLeaseID(resBytes, in.SeatIdx, epoch)
			return hex.EncodeToString(id[:])
		},
	})
	if err != nil {
		return SeatLease{}, err
	}
	res := reservation.Resource
	epoch := reservation.LeaseEpoch
	seatID := reservation.SeatID

	opTime := s.nextHLC(now)

	put := controlplane.SeatLeasePut{
		ResourceID:  resBytes,
		SeatIdx:     in.SeatIdx,
		Epoch:       epoch,
		HolderKind:  holderKind,
		HolderID:    holderBytes,
		State:       oplog.SeatActive,
		Beneficiary: beneficiaryBytes,
		SourceGen:   int64ToUint64Ptr(res.SourceGen),
		NotAfter:    in.NotAfter,
		LoanOfEpoch: in.LoanOfEpoch,
		Time:        opTime,
	}
	if holderKind == oplog.HolderDevice {
		put.Slot = *in.Slot
	}

	resp, opHash, err := submitter.SubmitSeatLeasePut(ctx, put)
	if err != nil {
		if shouldReleaseReservation(err, opHash) {
			_ = s.store.ReleaseSeatReservation(ctx, networkID, resourceID, seatID)
		}
		_ = s.appendAudit(ctx, sub, networkID, "seat.issued", audit.OutcomeFailure, resourceID, remoteIP, map[string]any{
			"resource_id": resourceID,
			"seat_idx":    in.SeatIdx,
			"lease_epoch": epoch,
			"holder_kind": in.HolderKind,
			"holder_id":   in.HolderID,
		})
		return SeatLease{}, mapSubmitError(err)
	}
	if resp.Status == sync.SubmitRejected {
		_ = s.store.ReleaseSeatReservation(ctx, networkID, resourceID, seatID)
		_ = s.appendAudit(ctx, sub, networkID, "seat.issued", audit.OutcomeFailure, resourceID, remoteIP, map[string]any{
			"resource_id": resourceID,
			"seat_idx":    in.SeatIdx,
			"lease_epoch": epoch,
			"reason":      resp.Reason,
		})
		return SeatLease{}, fmt.Errorf("%w: authority rejected seat lease", domain.ErrConflict)
	}

	var notAfter *int64
	if in.NotAfter != nil && *in.NotAfter <= math.MaxInt64 {
		v := int64(*in.NotAfter)
		notAfter = &v
	}
	var loanOfEpoch *int64
	if in.LoanOfEpoch != nil && *in.LoanOfEpoch <= math.MaxInt64 {
		v := int64(*in.LoanOfEpoch)
		loanOfEpoch = &v
	}

	lease := SeatLease{
		ID:                seatID,
		ResourceID:        resourceID,
		SeatIdx:           in.SeatIdx,
		LeaseEpoch:        epoch,
		HolderKind:        in.HolderKind,
		HolderID:          in.HolderID,
		Slot:              cloneUint64Ptr(in.Slot),
		State:             SeatStateActive,
		BeneficiaryUserID: cloneStrPtr(in.BeneficiaryUserID),
		SourceGen:         res.SourceGen,
		NotAfter:          notAfter,
		LoanOfEpoch:       loanOfEpoch,
		UpdatedAt:         now.UnixMilli(),
		OpHash:            hex.EncodeToString(opHash[:]),
	}
	if err := s.store.CommitSeatReservation(ctx, networkID, lease); err != nil {
		return SeatLease{}, err
	}
	if err := s.appendAudit(ctx, sub, networkID, "seat.issued", audit.OutcomeSuccess, seatID, remoteIP, map[string]any{
		"resource_id":   resourceID,
		"seat_idx":      in.SeatIdx,
		"lease_epoch":   epoch,
		"holder_kind":   in.HolderKind,
		"holder_id":     in.HolderID,
		"submit_status": resp.Status,
	}); err != nil {
		return SeatLease{}, err
	}
	return lease, nil
}

// RevokeSeat submits a delegated EntitySeatLease Tombstone op via the
// network's res:lease Submitter, marks the seat released, and appends an audit
// entry. A reservation is held while the revocation is in flight so concurrent
// revocations or re-issues cannot sign conflicting ops for the same seat.
func (s *Service) RevokeSeat(ctx context.Context, sub *authz.Subject, networkID, resourceID, seatID, remoteIP string) error {
	if err := s.policy.AuthorizeNetwork(sub, networkID, authz.PermSeatsRevoke); err != nil {
		return err
	}
	resBytes, err := decodeLowerHex(resourceID, resourceIDLen, resourceIDLen, "resourceId")
	if err != nil {
		return err
	}
	if _, err := decodeLowerHex(seatID, seatIDLen, seatIDLen, "seatId"); err != nil {
		return err
	}
	// Unknown seats are 404 regardless of signer availability.
	if _, err := s.store.GetSeat(ctx, networkID, resourceID, seatID); err != nil {
		return err
	}
	submitter, err := s.resolveSubmitter(ctx, networkID)
	if err != nil {
		return err
	}

	now := s.clock.NowUTC(ctx)
	seat, err := s.store.ReserveSeatRevoke(ctx, networkID, resourceID, seatID, now.UnixMilli())
	if err != nil {
		return err
	}

	tombstone := controlplane.SeatLeaseTombstone{
		ResourceID: resBytes,
		SeatIdx:    seat.SeatIdx,
		Epoch:      seat.LeaseEpoch,
		Time:       s.nextHLC(now),
	}
	if seat.OpHash != "" {
		if raw, decErr := hex.DecodeString(seat.OpHash); decErr == nil && len(raw) == 32 {
			tombstone.Deps = []oplog.Hash{oplog.Hash(raw)}
		}
	}

	resp, opHash, err := submitter.SubmitSeatLeaseTombstone(ctx, tombstone)
	if err != nil {
		if shouldReleaseReservation(err, opHash) {
			_ = s.store.ReleaseSeatReservation(ctx, networkID, resourceID, seatID)
		}
		_ = s.appendAudit(ctx, sub, networkID, "seat.revoked", audit.OutcomeFailure, seatID, remoteIP, map[string]any{
			"resource_id": resourceID,
			"seat_idx":    seat.SeatIdx,
			"lease_epoch": seat.LeaseEpoch,
		})
		return mapSubmitError(err)
	}
	if resp.Status == sync.SubmitRejected {
		_ = s.store.ReleaseSeatReservation(ctx, networkID, resourceID, seatID)
		_ = s.appendAudit(ctx, sub, networkID, "seat.revoked", audit.OutcomeFailure, seatID, remoteIP, map[string]any{
			"resource_id": resourceID,
			"seat_idx":    seat.SeatIdx,
			"lease_epoch": seat.LeaseEpoch,
			"reason":      resp.Reason,
		})
		return fmt.Errorf("%w: authority rejected seat revocation", domain.ErrConflict)
	}

	if err := s.store.CommitSeatRevoke(ctx, networkID, resourceID, seatID, now.UnixMilli()); err != nil {
		return err
	}
	return s.appendAudit(ctx, sub, networkID, "seat.revoked", audit.OutcomeSuccess, seatID, remoteIP, map[string]any{
		"resource_id":   resourceID,
		"seat_idx":      seat.SeatIdx,
		"lease_epoch":   seat.LeaseEpoch,
		"submit_status": resp.Status,
	})
}

func (s *Service) resolveSubmitter(ctx context.Context, networkID string) (Submitter, error) {
	if s.resolver == nil {
		return nil, domain.ErrUnavailable
	}
	sub, err := s.resolver(ctx, networkID)
	if err != nil {
		return nil, err
	}
	if sub == nil {
		return nil, domain.ErrUnavailable
	}
	return sub, nil
}

func (s *Service) nextHLC(now time.Time) uint64 {
	s.hlcMu.Lock()
	defer s.hlcMu.Unlock()

	ms := max(now.UnixMilli(), int64(1))
	candidate := hlc.New(ms, 0).Uint64()
	if candidate <= s.lastHLC {
		candidate = s.lastHLC + 1
	}
	s.lastHLC = candidate
	return candidate
}

func (s *Service) appendAudit(
	ctx context.Context,
	sub *authz.Subject,
	networkID, action, outcome, targetID, remoteIP string,
	details map[string]any,
) error {
	if s.auditor == nil {
		return nil
	}
	actorID := sub.OperatorID
	targetType := "seat_lease"
	var ipPtr *string
	if remoteIP != "" {
		ip := remoteIP
		ipPtr = &ip
	}
	netCopy := networkID
	targetCopy := targetID
	return s.auditor.AppendAudit(ctx, audit.Entry{
		OccurredAt:      s.clock.NowUTC(ctx),
		ActorOperatorID: &actorID,
		ActorHandle:     sub.Handle,
		Action:          action,
		Outcome:         outcome,
		NetworkID:       &netCopy,
		TargetType:      &targetType,
		TargetID:        &targetCopy,
		RemoteIP:        ipPtr,
		Details:         details,
	})
}

func validateCreateInput(in CreateSeatLeaseInput) (holderKind uint64, holderBytes []byte, beneficiaryBytes []byte, err error) {
	if in.SeatIdx > maxSeatIdx {
		return 0, nil, nil, &domain.ValidationError{Field: "seatIdx", Message: "seatIdx must be in 0..65534"}
	}
	switch in.HolderKind {
	case HolderKindDevice:
		holderKind = oplog.HolderDevice
		holderBytes, err = decodeLowerHex(in.HolderID, 1, maxHolderIDLen, "holderId")
		if err != nil {
			return 0, nil, nil, err
		}
		if in.Slot == nil {
			return 0, nil, nil, &domain.ValidationError{Field: "slot", Message: "slot is required when holderKind is device"}
		}
		if *in.Slot > math.MaxInt64 {
			return 0, nil, nil, &domain.ValidationError{Field: "slot", Message: "slot exceeds maximum allowed value"}
		}
	case HolderKindNode:
		holderKind = oplog.HolderNode
		holderBytes, err = decodeLowerHex(in.HolderID, nodeHolderIDLen, nodeHolderIDLen, "holderId")
		if err != nil {
			return 0, nil, nil, err
		}
		if in.Slot != nil {
			return 0, nil, nil, &domain.ValidationError{Field: "slot", Message: "slot must be omitted when holderKind is node"}
		}
	default:
		return 0, nil, nil, &domain.ValidationError{Field: "holderKind", Message: "holderKind must be device or node"}
	}
	if in.BeneficiaryUserID != nil {
		beneficiaryBytes, err = decodeLowerHex(*in.BeneficiaryUserID, beneficiaryLen, beneficiaryLen, "beneficiaryUserId")
		if err != nil {
			return 0, nil, nil, err
		}
	}
	if in.NotAfter != nil && *in.NotAfter > math.MaxInt64 {
		return 0, nil, nil, &domain.ValidationError{Field: "notAfter", Message: "notAfter exceeds maximum allowed value"}
	}
	if in.LoanOfEpoch != nil && *in.LoanOfEpoch > math.MaxInt64 {
		return 0, nil, nil, &domain.ValidationError{Field: "loanOfEpoch", Message: "loanOfEpoch exceeds maximum allowed value"}
	}
	return holderKind, holderBytes, beneficiaryBytes, nil
}

func decodeLowerHex(s string, minBytes, maxBytes int, field string) ([]byte, error) {
	if len(s) == 0 || len(s)%2 != 0 {
		return nil, &domain.ValidationError{Field: field, Message: fmt.Sprintf("%s must be lowercase hex", field)}
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return nil, &domain.ValidationError{Field: field, Message: fmt.Sprintf("%s must be lowercase hex", field)}
		}
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) < minBytes || len(b) > maxBytes {
		return nil, &domain.ValidationError{Field: field, Message: fmt.Sprintf("%s has invalid byte length", field)}
	}
	return b, nil
}

// shouldReleaseReservation returns true only when SubmitSeatLeasePut failed
// before signing/reserving a PendingOp, so releasing the seat reservation
// cannot allow another caller to sign a conflicting lease for the same
// (seat_idx, lease_epoch) while a PendingOp may exist.
func shouldReleaseReservation(err error, opHash oplog.Hash) bool {
	if opHash != (oplog.Hash{}) {
		return false
	}
	if errors.Is(err, controlplane.ErrAmbiguousSubmit) {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	return true
}

func mapSubmitError(err error) error {
	if errors.Is(err, controlplane.ErrPendingOpExists) || errors.Is(err, controlplane.ErrChainConflict) {
		return fmt.Errorf("%w: %w", domain.ErrConflict, err)
	}
	if errors.Is(err, controlplane.ErrAmbiguousSubmit) {
		return fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	return err
}

func int64ToUint64Ptr(v int64) *uint64 {
	if v < 0 {
		return nil
	}
	u := uint64(v)
	return &u
}

func cloneUint64Ptr(p *uint64) *uint64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneStrPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
