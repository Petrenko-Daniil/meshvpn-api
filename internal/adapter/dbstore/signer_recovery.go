package dbstore

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"go.laravel.com/db"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/audit"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/seats"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// RetirePendingOp leaves the old slot unusable even if a concurrent submit
// eventually succeeds. The exact inspected operation, seat reconciliation
// metadata (when a seat reservation is still pending), and audit write are all
// required for the incarnation change to commit.
func (store SignerStore) RetirePendingOp(ctx context.Context, expected controlplane.SignerState, operator string) error {
	return db.Transaction(ctx, func(tx context.Context) error {
		if _, err := selectSigner(tx, expected.NetworkID, true); err != nil {
			return err
		}
		st, err := store.GetSigner(tx, expected.NetworkID)
		if err != nil {
			return err
		}
		op, err := st.PendingOperation()
		if err != nil {
			return err
		}
		p := st.PendingOp
		if expected.PendingOp == nil || p.OpHash != expected.PendingOp.OpHash || !bytes.Equal(p.Op, expected.PendingOp.Op) ||
			st.KeyID != expected.KeyID || st.Incarnation != expected.Incarnation || st.LastSeq != expected.LastSeq || st.PrevOpHash != expected.PrevOpHash {
			return controlplane.ErrChainConflict
		}
		actor, err := (AuthStore{}).FindOperatorByHandle(tx, operator)
		if err != nil {
			return err
		}
		grants, err := (AuthStore{}).ListOperatorNetworkGrants(tx, actor.ID)
		if err != nil {
			return err
		}
		if actor.DisabledAt != nil || grants[st.NetworkID] != authz.RoleOwner {
			return domain.ErrForbidden
		}
		if op.Body.Entity.Type == oplog.EntitySeatLease {
			if err := preserveReservedSeat(tx, st.NetworkID, p.OpHash, op); err != nil {
				return err
			}
		}
		now := time.Now().UTC()
		if err := store.StartNewIncarnation(tx, st.NetworkID, st.Incarnation+1, now); err != nil {
			return err
		}
		target := "signer_pending_op"
		return (AuthStore{}).AppendAudit(tx, audit.Entry{
			OccurredAt: now, ActorOperatorID: &actor.ID, ActorHandle: actor.Handle,
			Action: "signer.incarnation_retired", Outcome: audit.OutcomeSuccess, NetworkID: &st.NetworkID,
			TargetType: &target, TargetID: &p.OpHash,
			Details: map[string]any{"source": "console", "key_id": st.KeyID, "incarnation": st.Incarnation, "seq": p.Seq,
				"new_incarnation": st.Incarnation + 1, "entity_type": op.Body.Entity.Type, "action": op.Body.Action},
		})
	})
}

func preserveReservedSeat(ctx context.Context, networkID, hash string, op *oplog.Op) error {
	action := seats.SeatReservationActionIssue
	switch op.Body.Action {
	case oplog.ActionPut:
	case oplog.ActionTombstone:
		action = seats.SeatReservationActionRevoke
	default:
		return controlplane.ErrChainConflict
	}
	seatID := hex.EncodeToString(op.Body.Entity.ID)
	// A crash can leave the seat pending before the request records its hash.
	// Keep either kind of reservation intact, including on a failed recovery.
	query := `select id, resource_id, seat_idx, lease_epoch, state from seat_lease_reservations
		where network_id = ? and seat_id = ? and action = ? and
		((state = ? and pending_op_hash = ?) or (state = ? and pending_op_hash = ''))`
	if db.From(ctx).Dialect() == db.Postgres {
		query += " for update"
	}
	row, err := db.SelectOne[seatReservationRow](ctx, query, networkID, seatID, action,
		seats.SeatReservationStateAmbiguous, hash, seats.SeatReservationStatePending)
	if err != nil {
		return fmt.Errorf("matching seat reservation required: %w", mapDBError(err))
	}
	resource, err := hex.DecodeString(row.ResourceID)
	if err != nil || len(resource) != 16 || row.SeatIdx < 0 || row.LeaseEpoch < 1 {
		return controlplane.ErrChainConflict
	}
	actualEpoch := uint64(row.LeaseEpoch)
	id := oplog.SeatLeaseID(resource, uint64(row.SeatIdx), actualEpoch)
	if !bytes.Equal(id[:], op.Body.Entity.ID) {
		// ReserveSeatRevoke stores lease_epoch = 1 when revoking an epoch-0 seat
		// because seat_lease_reservations checks lease_epoch >= 1.
		if action != seats.SeatReservationActionRevoke || row.LeaseEpoch != 1 {
			return controlplane.ErrChainConflict
		}
		id0 := oplog.SeatLeaseID(resource, uint64(row.SeatIdx), 0)
		if !bytes.Equal(id0[:], op.Body.Entity.ID) {
			return controlplane.ErrChainConflict
		}
		seat, getErr := (SeatsStore{}).GetSeat(ctx, networkID, row.ResourceID, seatID)
		if getErr != nil || seat.SeatIdx != uint64(row.SeatIdx) || seat.LeaseEpoch != 0 {
			return controlplane.ErrChainConflict
		}
		actualEpoch = 0
	}
	if row.State != seats.SeatReservationStatePending {
		return nil
	}
	// StartNewIncarnation deletes network_signer_pending_ops. Promote a pending
	// reservation to ambiguous before deleting the op bytes so reconciliation
	// can still verify and commit the seat if the retired op lands later.
	updatedAtMs := int64(hlc.FromUint64(op.Time).Physical())
	if updatedAtMs < 0 {
		return controlplane.ErrChainConflict
	}
	pending := seats.PendingSeatReservation{
		ReservationID:      row.ReservationID,
		Action:             action,
		ResourceID:         row.ResourceID,
		SeatID:             seatID,
		SeatIdx:            uint64(row.SeatIdx),
		LeaseEpoch:         actualEpoch,
		PendingOpHash:      hash,
		PendingUpdatedAtMs: updatedAtMs,
	}
	if action == seats.SeatReservationActionIssue {
		lease, err := seatLeaseFromOp(op, resource, row.ResourceID, seatID, uint64(row.SeatIdx), actualEpoch, hash, updatedAtMs)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(lease)
		if err != nil {
			return err
		}
		pending.PendingStateJSON = string(raw)
	}
	return (SeatsStore{}).MarkSeatReservationAmbiguous(ctx, networkID, row.ResourceID, seatID, pending)
}

func seatLeaseFromOp(op *oplog.Op, resource []byte, resourceID, seatID string, seatIdx, epoch uint64, opHash string, updatedAtMs int64) (seats.SeatLease, error) {
	fields := op.Body.Fields
	var resBytes []byte
	var gotIdx, gotEpoch, holderKind, state uint64
	var holderID []byte
	if err := cbor.Unmarshal(fields[oplog.SeatResource], &resBytes); err != nil || !bytes.Equal(resBytes, resource) {
		return seats.SeatLease{}, controlplane.ErrChainConflict
	}
	if err := cbor.Unmarshal(fields[oplog.SeatIdx], &gotIdx); err != nil || gotIdx != seatIdx {
		return seats.SeatLease{}, controlplane.ErrChainConflict
	}
	if err := cbor.Unmarshal(fields[oplog.SeatEpoch], &gotEpoch); err != nil || gotEpoch != epoch {
		return seats.SeatLease{}, controlplane.ErrChainConflict
	}
	if err := cbor.Unmarshal(fields[oplog.SeatState], &state); err != nil || state != uint64(oplog.SeatActive) {
		return seats.SeatLease{}, controlplane.ErrChainConflict
	}
	if err := cbor.Unmarshal(fields[oplog.SeatHolderKind], &holderKind); err != nil {
		return seats.SeatLease{}, controlplane.ErrChainConflict
	}
	if err := cbor.Unmarshal(fields[oplog.SeatHolderID], &holderID); err != nil || len(holderID) == 0 || len(holderID) > 32 {
		return seats.SeatLease{}, controlplane.ErrChainConflict
	}
	lease := seats.SeatLease{
		ID:         seatID,
		ResourceID: resourceID,
		SeatIdx:    seatIdx,
		LeaseEpoch: epoch,
		HolderID:   hex.EncodeToString(holderID),
		State:      seats.SeatStateActive,
		OpHash:     opHash,
		UpdatedAt:  updatedAtMs,
	}
	switch holderKind {
	case uint64(oplog.HolderDevice):
		rawSlot, ok := fields[oplog.SeatSlot]
		if !ok {
			return seats.SeatLease{}, controlplane.ErrChainConflict
		}
		var slot uint64
		if err := cbor.Unmarshal(rawSlot, &slot); err != nil || slot > math.MaxInt64 {
			return seats.SeatLease{}, controlplane.ErrChainConflict
		}
		lease.HolderKind = seats.HolderKindDevice
		lease.Slot = &slot
	case uint64(oplog.HolderNode):
		if len(holderID) != 32 {
			return seats.SeatLease{}, controlplane.ErrChainConflict
		}
		if _, hasSlot := fields[oplog.SeatSlot]; hasSlot {
			return seats.SeatLease{}, controlplane.ErrChainConflict
		}
		lease.HolderKind = seats.HolderKindNode
	default:
		return seats.SeatLease{}, controlplane.ErrChainConflict
	}
	if rawBen, ok := fields[oplog.SeatBeneficiary]; ok {
		var ben []byte
		if err := cbor.Unmarshal(rawBen, &ben); err != nil || len(ben) != 16 {
			return seats.SeatLease{}, controlplane.ErrChainConflict
		}
		benHex := hex.EncodeToString(ben)
		lease.BeneficiaryUserID = &benHex
	}
	if rawSG, ok := fields[oplog.SeatSourceGen]; ok {
		var sg uint64
		if err := cbor.Unmarshal(rawSG, &sg); err != nil || sg > math.MaxInt64 {
			return seats.SeatLease{}, controlplane.ErrChainConflict
		}
		lease.SourceGen = int64(sg)
	}
	if rawNA, ok := fields[oplog.SeatNotAfter]; ok {
		var na uint64
		if err := cbor.Unmarshal(rawNA, &na); err != nil || na > math.MaxInt64 {
			return seats.SeatLease{}, controlplane.ErrChainConflict
		}
		v := int64(na)
		lease.NotAfter = &v
	}
	if rawLoan, ok := fields[oplog.SeatLoanOfEpoch]; ok {
		var loan uint64
		if err := cbor.Unmarshal(rawLoan, &loan); err != nil || loan > math.MaxInt64 {
			return seats.SeatLease{}, controlplane.ErrChainConflict
		}
		v := int64(loan)
		lease.LoanOfEpoch = &v
	}
	return lease, nil
}
