package dbstore

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"go.laravel.com/db"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/audit"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/seats"
	"meshvpn.local/core/oplog"
)

// RetirePendingOp leaves the old slot unusable even if a concurrent submit
// eventually succeeds. The exact inspected operation and audit write are both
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
		if op.Body.Entity.Type == oplog.EntitySeatLease {
			if err := checkReservedSeat(tx, st.NetworkID, p.OpHash, op); err != nil {
				return err
			}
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

func checkReservedSeat(ctx context.Context, networkID, hash string, op *oplog.Op) error {
	action := seats.SeatReservationActionIssue
	switch op.Body.Action {
	case oplog.ActionPut:
	case oplog.ActionTombstone:
		action = seats.SeatReservationActionRevoke
	default:
		return controlplane.ErrChainConflict
	}
	// A crash can leave the seat pending before the request records its hash.
	// Keep either kind of reservation intact, including on a failed recovery.
	query := `select resource_id, seat_idx, lease_epoch from seat_lease_reservations
		where network_id = ? and seat_id = ? and action = ? and
		((state = ? and pending_op_hash = ?) or (state = ? and pending_op_hash = ''))`
	if db.From(ctx).Dialect() == db.Postgres {
		query += " for update"
	}
	row, err := db.SelectOne[seatReservationRow](ctx, query, networkID, hex.EncodeToString(op.Body.Entity.ID), action,
		seats.SeatReservationStateAmbiguous, hash, seats.SeatReservationStatePending)
	if err != nil {
		return fmt.Errorf("matching seat reservation required: %w", mapDBError(err))
	}
	resource, err := hex.DecodeString(row.ResourceID)
	if err != nil || len(resource) != 16 || row.SeatIdx < 0 || row.LeaseEpoch < 1 {
		return controlplane.ErrChainConflict
	}
	id := oplog.SeatLeaseID(resource, uint64(row.SeatIdx), uint64(row.LeaseEpoch))
	if !bytes.Equal(id[:], op.Body.Entity.ID) {
		return controlplane.ErrChainConflict
	}
	return nil
}
