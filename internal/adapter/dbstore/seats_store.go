package dbstore

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"go.laravel.com/db"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/seats"
)

// SeatsStore implements domain/seats.Store using go.laravel.com/db.
type SeatsStore struct{}

type resourceRow struct {
	ResourceID   string  `db:"resource_id"`
	Label        string  `db:"label"`
	Provider     *string `db:"provider"`
	Kind         string  `db:"kind"`
	Delivery     string  `db:"delivery"`
	CapacityMode string  `db:"capacity_mode"`
	Capacity     *int    `db:"capacity"`
	ActiveSeats  int     `db:"active_seats"`
	SourceGen    int64   `db:"source_gen"`
	ExpireAt     *int64  `db:"expire_at"`
	Status       string  `db:"status"`
	TagsJSON     string  `db:"tags_json"`
	UpdatedAtMs  int64   `db:"updated_at_ms"`
}

func toDomainResource(r resourceRow) (seats.Resource, error) {
	tags := []string{}
	if r.TagsJSON != "" {
		if err := json.Unmarshal([]byte(r.TagsJSON), &tags); err != nil {
			return seats.Resource{}, fmt.Errorf("decode tags_json for resource %s: %w", r.ResourceID, err)
		}
	}
	return seats.Resource{
		ID:           r.ResourceID,
		Label:        r.Label,
		Provider:     r.Provider,
		Kind:         r.Kind,
		Delivery:     r.Delivery,
		CapacityMode: r.CapacityMode,
		Capacity:     r.Capacity,
		ActiveSeats:  r.ActiveSeats,
		SourceGen:    r.SourceGen,
		ExpireAt:     r.ExpireAt,
		Status:       r.Status,
		Tags:         tags,
		UpdatedAt:    r.UpdatedAtMs,
	}, nil
}

// ListResources returns all resources in networkID with active seat counts.
func (SeatsStore) ListResources(ctx context.Context, networkID string) ([]seats.Resource, error) {
	rows, err := db.Select[resourceRow](ctx, `
		select r.resource_id, r.label, r.provider, r.kind, r.delivery,
		       r.capacity_mode, r.capacity,
		       (select count(*) from seat_leases s
		         where s.network_id = r.network_id
		           and s.resource_id = r.resource_id
		           and s.state in ('active', 'draining')) as active_seats,
		       r.source_gen, r.expire_at, r.status, r.tags_json, r.updated_at_ms
		from resources r
		where r.network_id = ?
		order by r.resource_id asc
	`, networkID)
	if err != nil {
		return nil, mapDBError(err)
	}
	items := make([]seats.Resource, 0, len(rows))
	for _, r := range rows {
		res, err := toDomainResource(r)
		if err != nil {
			return nil, err
		}
		items = append(items, res)
	}
	return items, nil
}

// GetResource loads a single resource in networkID with its active seat count.
func (SeatsStore) GetResource(ctx context.Context, networkID, resourceID string) (seats.Resource, error) {
	row, err := db.SelectOne[resourceRow](ctx, `
		select r.resource_id, r.label, r.provider, r.kind, r.delivery,
		       r.capacity_mode, r.capacity,
		       (select count(*) from seat_leases s
		         where s.network_id = r.network_id
		           and s.resource_id = r.resource_id
		           and s.state in ('active', 'draining')) as active_seats,
		       r.source_gen, r.expire_at, r.status, r.tags_json, r.updated_at_ms
		from resources r
		where r.network_id = ? and r.resource_id = ?
	`, networkID, resourceID)
	if err != nil {
		return seats.Resource{}, mapDBError(err)
	}
	return toDomainResource(row)
}

type seatRow struct {
	SeatID            string  `db:"seat_id"`
	ResourceID        string  `db:"resource_id"`
	SeatIdx           int64   `db:"seat_idx"`
	LeaseEpoch        int64   `db:"lease_epoch"`
	HolderKind        string  `db:"holder_kind"`
	HolderID          string  `db:"holder_id"`
	Slot              *int64  `db:"slot"`
	State             string  `db:"state"`
	CooldownUntil     *int64  `db:"cooldown_until"`
	BeneficiaryUserID *string `db:"beneficiary_user_id"`
	SourceGen         int64   `db:"source_gen"`
	NotAfter          *int64  `db:"not_after"`
	LoanOfEpoch       *int64  `db:"loan_of_epoch"`
	OpHash            string  `db:"op_hash"`
	UpdatedAtMs       int64   `db:"updated_at_ms"`
}

func toDomainSeat(r seatRow) seats.SeatLease {
	var slot *uint64
	if r.Slot != nil && *r.Slot >= 0 {
		v := uint64(*r.Slot)
		slot = &v
	}
	return seats.SeatLease{
		ID:                r.SeatID,
		ResourceID:        r.ResourceID,
		SeatIdx:           uint64(max(r.SeatIdx, 0)),
		LeaseEpoch:        uint64(max(r.LeaseEpoch, 0)),
		HolderKind:        r.HolderKind,
		HolderID:          r.HolderID,
		Slot:              slot,
		State:             r.State,
		CooldownUntil:     r.CooldownUntil,
		BeneficiaryUserID: r.BeneficiaryUserID,
		SourceGen:         r.SourceGen,
		NotAfter:          r.NotAfter,
		LoanOfEpoch:       r.LoanOfEpoch,
		UpdatedAt:         r.UpdatedAtMs,
		OpHash:            r.OpHash,
	}
}

const seatSelectColumns = `
	seat_id, resource_id, seat_idx, lease_epoch, holder_kind, holder_id,
	slot, state, cooldown_until, beneficiary_user_id, source_gen, not_after,
	loan_of_epoch, op_hash, updated_at_ms
`

// ListSeats returns all seat leases for resourceID in networkID.
func (SeatsStore) ListSeats(ctx context.Context, networkID, resourceID string) ([]seats.SeatLease, error) {
	rows, err := db.Select[seatRow](ctx,
		"select "+seatSelectColumns+" from seat_leases where network_id = ? and resource_id = ? order by seat_idx asc, lease_epoch asc",
		networkID, resourceID,
	)
	if err != nil {
		return nil, mapDBError(err)
	}
	items := make([]seats.SeatLease, 0, len(rows))
	for _, r := range rows {
		items = append(items, toDomainSeat(r))
	}
	return items, nil
}

// GetSeat loads a single seat lease for resourceID in networkID.
func (SeatsStore) GetSeat(ctx context.Context, networkID, resourceID, seatID string) (seats.SeatLease, error) {
	row, err := db.SelectOne[seatRow](ctx,
		"select "+seatSelectColumns+" from seat_leases where network_id = ? and resource_id = ? and seat_id = ?",
		networkID, resourceID, seatID,
	)
	if err != nil {
		return seats.SeatLease{}, mapDBError(err)
	}
	return toDomainSeat(row), nil
}

// MaxSeatEpoch returns the highest lease epoch recorded for seatIdx, or 0 if none.
func (SeatsStore) MaxSeatEpoch(ctx context.Context, networkID, resourceID string, seatIdx uint64) (uint64, error) {
	if seatIdx > math.MaxInt64 {
		return 0, nil
	}
	type maxRow struct {
		MaxEpoch *int64 `db:"max_epoch"`
	}
	row, err := db.SelectOne[maxRow](ctx,
		"select max(lease_epoch) as max_epoch from seat_leases where network_id = ? and resource_id = ? and seat_idx = ?",
		networkID, resourceID, int64(seatIdx),
	)
	if err != nil {
		return 0, mapDBError(err)
	}
	if row.MaxEpoch == nil || *row.MaxEpoch < 0 {
		return 0, nil
	}
	return uint64(*row.MaxEpoch), nil
}

func getResourceForUpdate(ctx context.Context, networkID, resourceID string) (seats.Resource, error) {
	query := `
		select r.resource_id, r.label, r.provider, r.kind, r.delivery,
		       r.capacity_mode, r.capacity, 0 as active_seats,
		       r.source_gen, r.expire_at, r.status, r.tags_json, r.updated_at_ms
		from resources r
		where r.network_id = ? and r.resource_id = ?
	`
	// PostgreSQL uses READ COMMITTED by default, so lock the parent resource row
	// to serialize epoch allocation and reservation promotion across instances.
	// SQLite opens write transactions with BEGIN IMMEDIATE.
	if db.From(ctx).Dialect() == db.Postgres {
		query += " for update"
	}
	row, err := db.SelectOne[resourceRow](ctx, query, networkID, resourceID)
	if err != nil {
		return seats.Resource{}, mapDBError(err)
	}
	return toDomainResource(row)
}

// ReserveSeat atomically reserves the next lease epoch for in.SeatIdx.
func (s SeatsStore) ReserveSeat(ctx context.Context, networkID, resourceID string, in seats.ReserveSeatInput) (seats.SeatReservation, error) {
	if in.SeatIdx > math.MaxInt64 {
		return seats.SeatReservation{}, &domain.ValidationError{Field: "seatIdx", Message: "seatIdx exceeds int64 range"}
	}
	seatIdxDB := int64(in.SeatIdx)
	var out seats.SeatReservation
	callbackDone := false
	err := db.Transaction(ctx, func(txCtx context.Context) error {
		res, err := getResourceForUpdate(txCtx, networkID, resourceID)
		if err != nil {
			return err
		}
		if res.CapacityMode == "fixed" && res.Capacity != nil && (*res.Capacity <= 0 || in.SeatIdx >= uint64(*res.Capacity)) {
			return &domain.ValidationError{Field: "seatIdx", Message: "seatIdx exceeds fixed resource capacity"}
		}

		type countRow struct {
			Cnt int64 `db:"cnt"`
		}
		active, err := db.SelectOne[countRow](txCtx,
			"select count(*) as cnt from seat_leases where network_id = ? and resource_id = ? and seat_idx = ? and state in (?, ?)",
			networkID, resourceID, seatIdxDB, seats.SeatStateActive, seats.SeatStateDraining,
		)
		if err != nil {
			return mapDBError(err)
		}
		if active.Cnt > 0 {
			return domain.ErrConflict
		}

		reserved, err := db.SelectOne[countRow](txCtx,
			"select count(*) as cnt from seat_lease_reservations where network_id = ? and resource_id = ? and seat_idx = ?",
			networkID, resourceID, seatIdxDB,
		)
		if err != nil {
			return mapDBError(err)
		}
		if reserved.Cnt > 0 {
			return domain.ErrConflict
		}

		maxEpoch, err := s.MaxSeatEpoch(txCtx, networkID, resourceID, in.SeatIdx)
		if err != nil {
			return err
		}
		if maxEpoch >= math.MaxInt64 {
			return domain.ErrConflict
		}
		epoch := maxEpoch + 1
		if in.LoanOfEpoch != nil && *in.LoanOfEpoch >= epoch {
			return &domain.ValidationError{Field: "loanOfEpoch", Message: "loanOfEpoch must be less than lease epoch"}
		}

		seatID := in.SeatID(epoch)
		now := time.UnixMilli(in.ReservedAt).UTC()
		id, err := db.Table("seat_lease_reservations").InsertGetID(txCtx, db.Values{
			"network_id":  networkID,
			"resource_id": resourceID,
			"seat_idx":    seatIdxDB,
			"lease_epoch": int64(epoch),
			"seat_id":     seatID,
			"action":      seats.SeatReservationActionIssue,
			"state":       seats.SeatReservationStatePending,
			"created_at":  now,
			"updated_at":  now,
		})
		if err != nil {
			return mapDBError(err)
		}

		out = seats.SeatReservation{
			ReservationID: id,
			SeatID:        seatID,
			Resource:      res,
			SeatIdx:       in.SeatIdx,
			LeaseEpoch:    epoch,
			ReservedAt:    in.ReservedAt,
		}
		callbackDone = true
		return nil
	})
	if err != nil {
		// If the callback never completed, no COMMIT was attempted.
		if !callbackDone {
			return seats.SeatReservation{}, domain.BeforeMutation(err)
		}
		return seats.SeatReservation{}, err
	}
	return out, nil
}

// CommitSeatReservation removes the reservation row and persists seat atomically.
func (s SeatsStore) CommitSeatReservation(ctx context.Context, networkID string, seat seats.SeatLease, reservationID int64) error {
	if seat.SeatIdx > math.MaxInt64 || seat.LeaseEpoch > math.MaxInt64 {
		return &domain.ValidationError{Field: "seat", Message: "seat index or lease epoch exceeds int64 range"}
	}
	seatIdxDB := int64(seat.SeatIdx)
	leaseEpochDB := int64(seat.LeaseEpoch)
	return db.Transaction(ctx, func(txCtx context.Context) error {
		// Lock the parent resource row in the same order as ReserveSeat so
		// concurrent reservations never observe the reservation deleted before
		// the seat_leases row is committed.
		if _, err := getResourceForUpdate(txCtx, networkID, seat.ResourceID); err != nil {
			return err
		}
		res, err := db.Exec(txCtx,
			"delete from seat_lease_reservations where network_id = ? and resource_id = ? and seat_id = ? and seat_idx = ? and lease_epoch = ? and id = ? and action = ?",
			networkID, seat.ResourceID, seat.ID, seatIdxDB, leaseEpochDB, reservationID, seats.SeatReservationActionIssue,
		)
		if err := requireOneRow(res, err); err != nil {
			return err
		}
		return s.SaveSeat(txCtx, networkID, seat)
	})
}

// ReserveSeatRevoke atomically creates a reservation row for revoking seatID.
func (s SeatsStore) ReserveSeatRevoke(ctx context.Context, networkID, resourceID, seatID string, reservedAt int64) (seats.SeatLease, int64, error) {
	var reservationID int64
	var out seats.SeatLease
	err := db.Transaction(ctx, func(txCtx context.Context) error {
		if _, err := getResourceForUpdate(txCtx, networkID, resourceID); err != nil {
			return err
		}
		seat, err := s.GetSeat(txCtx, networkID, resourceID, seatID)
		if err != nil {
			return err
		}
		if seat.State == seats.SeatStateReleased {
			return domain.ErrConflict
		}
		// seat_lease_reservations requires lease_epoch >= 1.
		resvEpoch := seat.LeaseEpoch
		if resvEpoch < 1 {
			resvEpoch = 1
		}
		if seat.SeatIdx > math.MaxInt64 || resvEpoch > math.MaxInt64 {
			return &domain.ValidationError{Field: "seat", Message: "seat index or lease epoch exceeds int64 range"}
		}
		now := time.UnixMilli(reservedAt).UTC()
		id, err := db.Table("seat_lease_reservations").InsertGetID(txCtx, db.Values{
			"network_id":  networkID,
			"resource_id": resourceID,
			"seat_idx":    int64(seat.SeatIdx),
			"lease_epoch": int64(resvEpoch),
			"seat_id":     seat.ID,
			"action":      seats.SeatReservationActionRevoke,
			"state":       seats.SeatReservationStatePending,
			"created_at":  now,
			"updated_at":  now,
		})
		if err != nil {
			return mapDBError(err)
		}
		out = seat
		reservationID = id
		return nil
	})
	if err != nil {
		return seats.SeatLease{}, 0, err
	}
	return out, reservationID, nil
}

// CommitSeatRevoke deletes the revoke reservation and marks seatID released atomically.
func (s SeatsStore) CommitSeatRevoke(ctx context.Context, networkID, resourceID, seatID string, updatedAt, reservationID int64) error {
	return db.Transaction(ctx, func(txCtx context.Context) error {
		if _, err := getResourceForUpdate(txCtx, networkID, resourceID); err != nil {
			return err
		}
		res, err := db.Exec(txCtx,
			"delete from seat_lease_reservations where network_id = ? and resource_id = ? and seat_id = ? and id = ? and action = ?",
			networkID, resourceID, seatID, reservationID, seats.SeatReservationActionRevoke,
		)
		if err := requireOneRow(res, err); err != nil {
			return err
		}
		return s.MarkSeatReleased(txCtx, networkID, resourceID, seatID, updatedAt)
	})
}

// MarkSeatReservationAmbiguous records the submitted op metadata on a pending
// seat reservation so it can be safely reconciled later without releasing it.
func (SeatsStore) MarkSeatReservationAmbiguous(ctx context.Context, networkID, resourceID, seatID string, pending seats.PendingSeatReservation) error {
	if pending.PendingUpdatedAtMs < 0 {
		return &domain.ValidationError{Field: "reservation", Message: "reservation metadata out of range"}
	}
	now := time.Now().UTC()
	if pending.PendingUpdatedAtMs > 0 {
		now = time.UnixMilli(pending.PendingUpdatedAtMs).UTC()
	}
	result, err := db.Exec(ctx, `
		update seat_lease_reservations
		set state = ?,
		    pending_op_hash = ?,
		    pending_updated_at_ms = ?,
		    pending_state_json = ?,
		    updated_at = ?
		where network_id = ? and resource_id = ? and seat_id = ? and state = ? and id = ? and action = ?
	`,
		seats.SeatReservationStateAmbiguous,
		pending.PendingOpHash,
		pending.PendingUpdatedAtMs,
		pending.PendingStateJSON,
		now,
		networkID,
		resourceID,
		seatID,
		seats.SeatReservationStatePending, pending.ReservationID, pending.Action,
	)
	return requireOneRow(result, err)
}

type seatReservationRow struct {
	ReservationID      int64     `db:"id"`
	CreatedAt          time.Time `db:"created_at"`
	ResourceID         string    `db:"resource_id"`
	SeatID             string    `db:"seat_id"`
	SeatIdx            int64     `db:"seat_idx"`
	LeaseEpoch         int64     `db:"lease_epoch"`
	Action             string    `db:"action"`
	State              string    `db:"state"`
	PendingOpHash      string    `db:"pending_op_hash"`
	PendingUpdatedAtMs int64     `db:"pending_updated_at_ms"`
	PendingStateJSON   string    `db:"pending_state_json"`
}

// ListReservationNetworks includes orphaned rows even when no signer is configured.
func (SeatsStore) ListReservationNetworks(ctx context.Context) ([]string, error) {
	type row struct {
		NetworkID string `db:"network_id"`
	}
	rows, err := db.Select[row](ctx, "select distinct network_id from seat_lease_reservations order by network_id")
	if err != nil {
		return nil, mapDBError(err)
	}
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.NetworkID)
	}
	return out, nil
}

// ListSeatReservations includes pending and legacy rows for operator visibility.
func (SeatsStore) ListSeatReservations(ctx context.Context, networkID string) ([]seats.PendingSeatReservation, error) {
	rows, err := db.Select[seatReservationRow](ctx, `
		select id, created_at, resource_id, seat_id, seat_idx, lease_epoch, action, state, pending_op_hash,
		       pending_updated_at_ms, pending_state_json
		from seat_lease_reservations
		where network_id = ?
		order by id asc
	`, networkID)
	if err != nil {
		return nil, mapDBError(err)
	}
	out := make([]seats.PendingSeatReservation, 0, len(rows))
	for _, r := range rows {
		out = append(out, seats.PendingSeatReservation{
			ReservationID:      r.ReservationID,
			CreatedAt:          r.CreatedAt,
			ResourceID:         r.ResourceID,
			SeatID:             r.SeatID,
			SeatIdx:            uint64(max(r.SeatIdx, 0)),
			LeaseEpoch:         uint64(max(r.LeaseEpoch, 0)),
			Action:             r.Action,
			State:              r.State,
			PendingOpHash:      r.PendingOpHash,
			PendingUpdatedAtMs: r.PendingUpdatedAtMs,
			PendingStateJSON:   r.PendingStateJSON,
		})
	}
	return out, nil
}

// ReleaseSeatReservation deletes a pending seat reservation row.
func (SeatsStore) ReleaseSeatReservation(ctx context.Context, networkID, resourceID, seatID string, reservationID int64) error {
	return requireOneRow(db.Exec(ctx,
		"delete from seat_lease_reservations where network_id = ? and resource_id = ? and seat_id = ? and id = ? and state = ?",
		networkID, resourceID, seatID, reservationID, seats.SeatReservationStatePending,
	))
}

// SaveSeat inserts a committed seat lease row.
func (SeatsStore) SaveSeat(ctx context.Context, networkID string, seat seats.SeatLease) error {
	if seat.SeatIdx > math.MaxInt64 || seat.LeaseEpoch > math.MaxInt64 {
		return &domain.ValidationError{Field: "seat", Message: "seat index or lease epoch exceeds int64 range"}
	}
	now := time.UnixMilli(seat.UpdatedAt).UTC()
	var slot *int64
	if seat.Slot != nil {
		if *seat.Slot > math.MaxInt64 {
			return &domain.ValidationError{Field: "slot", Message: "slot exceeds int64 range"}
		}
		v := int64(*seat.Slot)
		slot = &v
	}
	_, err := db.Table("seat_leases").InsertGetID(ctx, db.Values{
		"network_id":          networkID,
		"resource_id":         seat.ResourceID,
		"seat_id":             seat.ID,
		"seat_idx":            int64(seat.SeatIdx),
		"lease_epoch":         int64(seat.LeaseEpoch),
		"holder_kind":         seat.HolderKind,
		"holder_id":           seat.HolderID,
		"slot":                slot,
		"state":               seat.State,
		"cooldown_until":      seat.CooldownUntil,
		"beneficiary_user_id": seat.BeneficiaryUserID,
		"source_gen":          seat.SourceGen,
		"not_after":           seat.NotAfter,
		"loan_of_epoch":       seat.LoanOfEpoch,
		"op_hash":             seat.OpHash,
		"updated_at_ms":       seat.UpdatedAt,
		"created_at":          now,
		"updated_at":          now,
	})
	return mapDBError(err)
}

// MarkSeatReleased transitions an unreleased seat lease to the released state.
func (s SeatsStore) MarkSeatReleased(ctx context.Context, networkID, resourceID, seatID string, updatedAt int64) error {
	now := time.UnixMilli(updatedAt).UTC()
	res, err := db.Exec(ctx,
		"update seat_leases set state = ?, updated_at_ms = ?, updated_at = ? where network_id = ? and resource_id = ? and seat_id = ? and state <> ?",
		seats.SeatStateReleased, updatedAt, now, networkID, resourceID, seatID, seats.SeatStateReleased,
	)
	if err != nil {
		return mapDBError(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		if _, getErr := s.GetSeat(ctx, networkID, resourceID, seatID); getErr != nil {
			return getErr
		}
		return domain.ErrConflict
	}
	return nil
}
