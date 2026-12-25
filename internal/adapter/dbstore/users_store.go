package dbstore

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"go.laravel.com/db"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/users"
	"meshvpn.local/core/hlc"
)

const (
	entityTypeUser   = users.EntityTypeUser
	entityTypeDevice = users.EntityTypeDevice
)

// UsersStore implements domain/users.Store using go.laravel.com/db.
type UsersStore struct{}

var _ users.Store = UsersStore{}

type userRow struct {
	UserID       string `db:"user_id"`
	DisplayName  string `db:"display_name"`
	Status       string `db:"status"`
	CredGen      int64  `db:"cred_gen"`
	CredGraceSec *int64 `db:"cred_grace_sec"`
	GroupsJSON   string `db:"groups_json"`
	TagsJSON     string `db:"tags_json"`
	Revoked      bool   `db:"revoked"`
	CreatorKey   string `db:"creator_key"`
	IDNonce      string `db:"id_nonce"`
	CreateOpHash string `db:"create_op_hash"`
	OpHash       string `db:"op_hash"`
	OpTime       int64  `db:"op_time"`
	UpdatedAtMs  int64  `db:"updated_at_ms"`
}

const userSelectColumns = `
	user_id, display_name, status, cred_gen, cred_grace_sec,
	groups_json, tags_json, revoked, creator_key, id_nonce,
	create_op_hash, op_hash, op_time, updated_at_ms
`

func toDomainUser(r userRow) (users.User, error) {
	groups := []string{}
	if r.GroupsJSON != "" {
		if err := json.Unmarshal([]byte(r.GroupsJSON), &groups); err != nil {
			return users.User{}, fmt.Errorf("decode groups_json for user %s: %w", r.UserID, err)
		}
	}
	tags := []string{}
	if r.TagsJSON != "" {
		if err := json.Unmarshal([]byte(r.TagsJSON), &tags); err != nil {
			return users.User{}, fmt.Errorf("decode tags_json for user %s: %w", r.UserID, err)
		}
	}
	return users.User{
		ID:           r.UserID,
		DisplayName:  r.DisplayName,
		Status:       r.Status,
		CredGen:      uint64(max(r.CredGen, 0)),
		CredGraceSec: r.CredGraceSec,
		Groups:       groups,
		Tags:         tags,
		Revoked:      r.Revoked,
		UpdatedAt:    r.UpdatedAtMs,
		CreatorKey:   r.CreatorKey,
		IDNonce:      r.IDNonce,
		CreateOpHash: r.CreateOpHash,
		OpHash:       r.OpHash,
		OpTime:       uint64(max(r.OpTime, 0)),
	}, nil
}

// ListUsers returns users in networkID, optionally filtered by statusFilter.
func (UsersStore) ListUsers(ctx context.Context, networkID, statusFilter string) ([]users.User, error) {
	var (
		rows []userRow
		err  error
	)
	if statusFilter != "" {
		rows, err = db.Select[userRow](ctx,
			"select "+userSelectColumns+" from users where network_id = ? and status = ? order by user_id asc",
			networkID, statusFilter,
		)
	} else {
		rows, err = db.Select[userRow](ctx,
			"select "+userSelectColumns+" from users where network_id = ? order by user_id asc",
			networkID,
		)
	}
	if err != nil {
		return nil, mapDBError(err)
	}
	items := make([]users.User, 0, len(rows))
	for _, r := range rows {
		u, err := toDomainUser(r)
		if err != nil {
			return nil, err
		}
		items = append(items, u)
	}
	return items, nil
}

// GetUser loads a single user in networkID.
func (UsersStore) GetUser(ctx context.Context, networkID, userID string) (users.User, error) {
	row, err := db.SelectOne[userRow](ctx,
		"select "+userSelectColumns+" from users where network_id = ? and user_id = ?",
		networkID, userID,
	)
	if err != nil {
		return users.User{}, mapDBError(err)
	}
	return toDomainUser(row)
}

func getUserForUpdate(ctx context.Context, networkID, userID string) (users.User, error) {
	query := "select " + userSelectColumns + " from users where network_id = ? and user_id = ?"
	if db.From(ctx).Dialect() == db.Postgres {
		query += " for update"
	}
	row, err := db.SelectOne[userRow](ctx, query, networkID, userID)
	if err != nil {
		return users.User{}, mapDBError(err)
	}
	return toDomainUser(row)
}

func encodeUserArrays(user users.User) (groupsJSON, tagsJSON string, err error) {
	groups := user.Groups
	if groups == nil {
		groups = []string{}
	}
	rawGroups, err := json.Marshal(groups)
	if err != nil {
		return "", "", fmt.Errorf("encode groups_json: %w", err)
	}
	tags := user.Tags
	if tags == nil {
		tags = []string{}
	}
	rawTags, err := json.Marshal(tags)
	if err != nil {
		return "", "", fmt.Errorf("encode tags_json: %w", err)
	}
	return string(rawGroups), string(rawTags), nil
}

// SaveUser inserts a newly created user row.
func (UsersStore) SaveUser(ctx context.Context, networkID string, user users.User) error {
	if user.CredGen > math.MaxInt64 {
		return &domain.ValidationError{Field: "credGen", Message: "credGen exceeds int64 range"}
	}
	if user.OpTime > math.MaxInt64 {
		return &domain.ValidationError{Field: "opTime", Message: "opTime exceeds int64 range"}
	}
	groupsJSON, tagsJSON, err := encodeUserArrays(user)
	if err != nil {
		return err
	}
	now := time.UnixMilli(user.UpdatedAt).UTC()
	_, err = db.Table("users").InsertGetID(ctx, db.Values{
		"network_id":     networkID,
		"user_id":        user.ID,
		"display_name":   user.DisplayName,
		"status":         user.Status,
		"cred_gen":       int64(user.CredGen),
		"cred_grace_sec": user.CredGraceSec,
		"groups_json":    groupsJSON,
		"tags_json":      tagsJSON,
		"revoked":        user.Revoked,
		"creator_key":    user.CreatorKey,
		"id_nonce":       user.IDNonce,
		"create_op_hash": user.CreateOpHash,
		"op_hash":        user.OpHash,
		"op_time":        int64(user.OpTime),
		"updated_at_ms":  user.UpdatedAt,
		"created_at":     now,
		"updated_at":     now,
	})
	return mapDBError(err)
}

func minEntityHLC(opTime uint64, updatedAtMs int64) uint64 {
	if opTime > 0 {
		return opTime
	}
	if updatedAtMs > 0 && updatedAtMs <= hlc.MaxPhysical {
		return hlc.New(updatedAtMs, 0).Uint64()
	}
	return 0
}

type mutationReservationRow struct {
	ID                 int64     `db:"id"`
	NetworkID          string    `db:"network_id"`
	EntityType         string    `db:"entity_type"`
	EntityID           string    `db:"entity_id"`
	Action             string    `db:"action"`
	State              string    `db:"state"`
	ExpectedOpHash     string    `db:"expected_op_hash"`
	ExpectedOpTime     int64     `db:"expected_op_time"`
	PendingOpHash      string    `db:"pending_op_hash"`
	PendingOpTime      int64     `db:"pending_op_time"`
	PendingAuthorKey   string    `db:"pending_author_key"`
	PendingUpdatedAtMs int64     `db:"pending_updated_at_ms"`
	PendingStateJSON   string    `db:"pending_state_json"`
	CreatedAt          time.Time `db:"created_at"`
	UpdatedAt          time.Time `db:"updated_at"`
}

const mutationReservationSelectColumns = `
	id, network_id, entity_type, entity_id, action, state,
	expected_op_hash, expected_op_time, pending_op_hash, pending_op_time,
	pending_author_key, pending_updated_at_ms, pending_state_json,
	created_at, updated_at
`

func toDomainMutationReservation(r mutationReservationRow) (users.MutationReservation, error) {
	var pendingState *users.PendingUserUpdate
	if r.PendingStateJSON != "" {
		var p users.PendingUserUpdate
		if err := json.Unmarshal([]byte(r.PendingStateJSON), &p); err != nil {
			return users.MutationReservation{}, fmt.Errorf("decode pending_state_json for reservation %d: %w", r.ID, err)
		}
		if p.Groups == nil {
			p.Groups = []string{}
		}
		if p.Tags == nil {
			p.Tags = []string{}
		}
		pendingState = &p
	}
	state := r.State
	if state == "" {
		state = users.ReservationStatePending
	}
	return users.MutationReservation{
		ID:               r.ID,
		NetworkID:        r.NetworkID,
		EntityType:       r.EntityType,
		EntityID:         r.EntityID,
		Action:           r.Action,
		State:            state,
		ExpectedOpHash:   r.ExpectedOpHash,
		ExpectedOpTime:   uint64(max(r.ExpectedOpTime, 0)),
		PendingOpHash:    r.PendingOpHash,
		PendingOpTime:    uint64(max(r.PendingOpTime, 0)),
		PendingAuthorKey: r.PendingAuthorKey,
		PendingUpdatedAt: max(r.PendingUpdatedAtMs, 0),
		PendingUserState: pendingState,
		CreatedAt:        r.CreatedAt.UTC().UnixMilli(),
		UpdatedAt:        r.UpdatedAt.UTC().UnixMilli(),
	}, nil
}

// ReserveUserMutation atomically acquires a durable per-user mutation lock and
// captures the authoritative user snapshot (including ExpectedOpHash,
// ExpectedOpTime, and a strictly monotonic PendingOpTime) before an oplog
// mutation is signed or submitted. When Action is MutationActionRevoke and
// SupersedeUpdateResvID is non-zero, it atomically replaces that pending update
// reservation with a revoke reservation whose PendingOpTime is strictly higher
// than the superseded update's PendingOpTime.
func (UsersStore) ReserveUserMutation(ctx context.Context, networkID, userID string, in users.ReserveMutationInput) (users.UserMutationReservation, error) {
	if in.Action != users.MutationActionUpdate && in.Action != users.MutationActionRevoke {
		return users.UserMutationReservation{}, &domain.ValidationError{Field: "action", Message: "invalid user mutation action"}
	}
	if in.SupersedeUpdateResvID > 0 && in.Action != users.MutationActionRevoke {
		return users.UserMutationReservation{}, domain.ErrConflict
	}
	var out users.UserMutationReservation
	err := db.Transaction(ctx, func(txCtx context.Context) error {
		u, err := getUserForUpdate(txCtx, networkID, userID)
		if err != nil {
			return err
		}
		if u.Revoked {
			return domain.ErrConflict
		}
		if u.OpTime > math.MaxInt64 {
			return domain.ErrConflict
		}

		floor := minEntityHLC(u.OpTime, u.UpdatedAt)
		pendingOpTime := in.CandidateOpTime
		if pendingOpTime <= floor {
			pendingOpTime = floor + 1
		}

		if in.SupersedeUpdateResvID > 0 {
			existingRow, err := db.SelectOne[mutationReservationRow](txCtx,
				"select "+mutationReservationSelectColumns+`
				 from entity_mutation_reservations
				 where id = ? and network_id = ? and entity_type = ? and entity_id = ? and action = ?`,
				in.SupersedeUpdateResvID, networkID, entityTypeUser, userID, users.MutationActionUpdate,
			)
			if err != nil {
				return domain.ErrConflict
			}
			heldOpTime := uint64(max(existingRow.PendingOpTime, 0))
			if heldOpTime >= pendingOpTime {
				pendingOpTime = heldOpTime + 1
			}
			delRes, err := db.Exec(txCtx, `
				delete from entity_mutation_reservations
				where id = ? and network_id = ? and entity_type = ? and entity_id = ? and action = ?
			`,
				in.SupersedeUpdateResvID, networkID, entityTypeUser, userID, users.MutationActionUpdate,
			)
			if err != nil {
				return mapDBError(err)
			}
			dn, err := delRes.RowsAffected()
			if err != nil {
				return err
			}
			if dn != 1 {
				return domain.ErrConflict
			}
		}

		if pendingOpTime > math.MaxInt64 {
			return domain.ErrConflict
		}

		now := time.UnixMilli(in.ReservedAt).UTC()
		id, err := db.Table("entity_mutation_reservations").InsertGetID(txCtx, db.Values{
			"network_id":            networkID,
			"entity_type":           entityTypeUser,
			"entity_id":             userID,
			"action":                in.Action,
			"state":                 users.ReservationStatePending,
			"expected_op_hash":      u.OpHash,
			"expected_op_time":      int64(u.OpTime),
			"pending_op_hash":       "",
			"pending_op_time":       int64(pendingOpTime),
			"pending_author_key":    in.AuthorKey,
			"pending_updated_at_ms": max(in.ReservedAt, 0),
			"pending_state_json":    "",
			"created_at":            now,
			"updated_at":            now,
		})
		if err != nil {
			return mapDBError(err)
		}

		out = users.UserMutationReservation{
			ID:               id,
			User:             u,
			Action:           in.Action,
			ExpectedOpHash:   u.OpHash,
			ExpectedOpTime:   u.OpTime,
			PendingOpTime:    pendingOpTime,
			PendingAuthorKey: in.AuthorKey,
			ReservedAt:       in.ReservedAt,
		}
		return nil
	})
	if err != nil {
		return users.UserMutationReservation{}, err
	}
	return out, nil
}

// CommitUserUpdate atomically deletes resv and updates user with compare-and-set
// on the reserved (op_hash, op_time) order key.
func (UsersStore) CommitUserUpdate(ctx context.Context, networkID string, resv users.UserMutationReservation, user users.User) error {
	if resv.ID <= 0 || resv.Action != users.MutationActionUpdate || resv.User.ID != user.ID {
		return domain.ErrConflict
	}
	if user.CredGen > math.MaxInt64 {
		return &domain.ValidationError{Field: "credGen", Message: "credGen exceeds int64 range"}
	}
	if user.OpTime > math.MaxInt64 || resv.ExpectedOpTime > math.MaxInt64 {
		return &domain.ValidationError{Field: "opTime", Message: "opTime exceeds int64 range"}
	}
	if user.OpTime <= resv.ExpectedOpTime && (user.OpTime > 0 || resv.ExpectedOpTime > 0) {
		return domain.ErrConflict
	}
	groupsJSON, tagsJSON, err := encodeUserArrays(user)
	if err != nil {
		return err
	}
	now := time.UnixMilli(user.UpdatedAt).UTC()
	return db.Transaction(ctx, func(txCtx context.Context) error {
		if _, err := getUserForUpdate(txCtx, networkID, user.ID); err != nil {
			return err
		}
		delRes, err := db.Exec(txCtx, `
			delete from entity_mutation_reservations
			where id = ? and network_id = ? and entity_type = ? and entity_id = ?
			  and action = ? and expected_op_hash = ? and expected_op_time = ?
		`,
			resv.ID, networkID, entityTypeUser, user.ID,
			users.MutationActionUpdate, resv.ExpectedOpHash, int64(resv.ExpectedOpTime),
		)
		if err != nil {
			return mapDBError(err)
		}
		dn, err := delRes.RowsAffected()
		if err != nil {
			return err
		}
		if dn != 1 {
			return domain.ErrConflict
		}

		updRes, err := db.Exec(txCtx, `
			update users
			set display_name = ?, status = ?, cred_gen = ?, cred_grace_sec = ?,
			    groups_json = ?, tags_json = ?, op_hash = ?, op_time = ?,
			    updated_at_ms = ?, updated_at = ?
			where network_id = ? and user_id = ? and revoked = ?
			  and op_hash = ? and op_time = ?
		`,
			user.DisplayName,
			user.Status,
			int64(user.CredGen),
			user.CredGraceSec,
			groupsJSON,
			tagsJSON,
			user.OpHash,
			int64(user.OpTime),
			user.UpdatedAt,
			now,
			networkID,
			user.ID,
			false,
			resv.ExpectedOpHash,
			int64(resv.ExpectedOpTime),
		)
		if err != nil {
			return mapDBError(err)
		}
		un, err := updRes.RowsAffected()
		if err != nil {
			return err
		}
		if un != 1 {
			return domain.ErrConflict
		}
		return nil
	})
}

// CommitUserRevoke atomically deletes resv and marks the user revoked with
// compare-and-set on the reserved (op_hash, op_time) order key.
func (UsersStore) CommitUserRevoke(ctx context.Context, networkID string, resv users.UserMutationReservation, opHash string, opTime uint64, updatedAt int64) error {
	if resv.ID <= 0 || resv.Action != users.MutationActionRevoke || resv.User.ID == "" {
		return domain.ErrConflict
	}
	if opTime > math.MaxInt64 || resv.ExpectedOpTime > math.MaxInt64 {
		return &domain.ValidationError{Field: "opTime", Message: "opTime exceeds int64 range"}
	}
	if opTime <= resv.ExpectedOpTime && (opTime > 0 || resv.ExpectedOpTime > 0) {
		return domain.ErrConflict
	}
	now := time.UnixMilli(updatedAt).UTC()
	return db.Transaction(ctx, func(txCtx context.Context) error {
		if _, err := getUserForUpdate(txCtx, networkID, resv.User.ID); err != nil {
			return err
		}
		delRes, err := db.Exec(txCtx, `
			delete from entity_mutation_reservations
			where id = ? and network_id = ? and entity_type = ? and entity_id = ?
			  and action = ? and expected_op_hash = ? and expected_op_time = ?
		`,
			resv.ID, networkID, entityTypeUser, resv.User.ID,
			users.MutationActionRevoke, resv.ExpectedOpHash, int64(resv.ExpectedOpTime),
		)
		if err != nil {
			return mapDBError(err)
		}
		dn, err := delRes.RowsAffected()
		if err != nil {
			return err
		}
		if dn != 1 {
			return domain.ErrConflict
		}

		updRes, err := db.Exec(txCtx, `
			update users
			set revoked = ?, op_hash = ?, op_time = ?, updated_at_ms = ?, updated_at = ?
			where network_id = ? and user_id = ? and revoked = ?
			  and op_hash = ? and op_time = ?
		`,
			true, opHash, int64(opTime), updatedAt, now,
			networkID, resv.User.ID, false,
			resv.ExpectedOpHash, int64(resv.ExpectedOpTime),
		)
		if err != nil {
			return mapDBError(err)
		}
		un, err := updRes.RowsAffected()
		if err != nil {
			return err
		}
		if un != 1 {
			return domain.ErrConflict
		}
		if _, err := db.Exec(txCtx,
			"delete from device_slot_reservations where network_id = ? and user_id = ?",
			networkID, resv.User.ID,
		); err != nil {
			return mapDBError(err)
		}
		return nil
	})
}

// ReleaseUserMutationReservation deletes the caller's pending user mutation reservation.
func (UsersStore) ReleaseUserMutationReservation(ctx context.Context, networkID, userID string, reservationID int64) error {
	_, err := db.Exec(ctx,
		"delete from entity_mutation_reservations where id = ? and network_id = ? and entity_type = ? and entity_id = ?",
		reservationID, networkID, entityTypeUser, userID,
	)
	return mapDBError(err)
}

// UpdateUser updates an unrevoked user row with compare-and-set on expectedOpHash
// and monotonic op_time, refusing to bypass any active mutation reservation.
func (s UsersStore) UpdateUser(ctx context.Context, networkID, expectedOpHash string, user users.User) error {
	if user.CredGen > math.MaxInt64 {
		return &domain.ValidationError{Field: "credGen", Message: "credGen exceeds int64 range"}
	}
	if user.OpTime > math.MaxInt64 {
		return &domain.ValidationError{Field: "opTime", Message: "opTime exceeds int64 range"}
	}
	groupsJSON, tagsJSON, err := encodeUserArrays(user)
	if err != nil {
		return err
	}
	now := time.UnixMilli(user.UpdatedAt).UTC()
	var (
		query string
		args  []any
	)
	if user.OpTime > 0 {
		query = `
			update users
			set display_name = ?, status = ?, cred_gen = ?, cred_grace_sec = ?,
			    groups_json = ?, tags_json = ?, op_hash = ?, op_time = ?,
			    updated_at_ms = ?, updated_at = ?
			where network_id = ? and user_id = ? and revoked = ?
			  and op_hash = ? and op_time < ?
			  and not exists (
			      select 1 from entity_mutation_reservations r
			      where r.network_id = users.network_id
			        and r.entity_type = ?
			        and r.entity_id = users.user_id
			  )
		`
		args = []any{
			user.DisplayName, user.Status, int64(user.CredGen), user.CredGraceSec,
			groupsJSON, tagsJSON, user.OpHash, int64(user.OpTime),
			user.UpdatedAt, now,
			networkID, user.ID, false, expectedOpHash, int64(user.OpTime),
			entityTypeUser,
		}
	} else {
		query = `
			update users
			set display_name = ?, status = ?, cred_gen = ?, cred_grace_sec = ?,
			    groups_json = ?, tags_json = ?, op_hash = ?, op_time = ?,
			    updated_at_ms = ?, updated_at = ?
			where network_id = ? and user_id = ? and revoked = ?
			  and op_hash = ? and op_time = 0
			  and not exists (
			      select 1 from entity_mutation_reservations r
			      where r.network_id = users.network_id
			        and r.entity_type = ?
			        and r.entity_id = users.user_id
			  )
		`
		args = []any{
			user.DisplayName, user.Status, int64(user.CredGen), user.CredGraceSec,
			groupsJSON, tagsJSON, user.OpHash, int64(0),
			user.UpdatedAt, now,
			networkID, user.ID, false, expectedOpHash,
			entityTypeUser,
		}
	}
	res, err := db.Exec(ctx, query, args...)
	if err != nil {
		return mapDBError(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		if _, getErr := s.GetUser(ctx, networkID, user.ID); getErr != nil {
			return getErr
		}
		return domain.ErrConflict
	}
	return nil
}

// MarkUserRevoked transitions an unrevoked user to revoked = true with
// compare-and-set on expectedOpHash and monotonic op_time.
func (s UsersStore) MarkUserRevoked(ctx context.Context, networkID, userID, expectedOpHash, opHash string, opTime uint64, updatedAt int64) error {
	if opTime > math.MaxInt64 {
		return &domain.ValidationError{Field: "opTime", Message: "opTime exceeds int64 range"}
	}
	now := time.UnixMilli(updatedAt).UTC()
	var (
		query string
		args  []any
	)
	if opTime > 0 {
		query = `
			update users
			set revoked = ?, op_hash = ?, op_time = ?, updated_at_ms = ?, updated_at = ?
			where network_id = ? and user_id = ? and revoked = ?
			  and op_hash = ? and op_time < ?
			  and not exists (
			      select 1 from entity_mutation_reservations r
			      where r.network_id = users.network_id
			        and r.entity_type = ?
			        and r.entity_id = users.user_id
			  )
		`
		args = []any{
			true, opHash, int64(opTime), updatedAt, now,
			networkID, userID, false, expectedOpHash, int64(opTime),
			entityTypeUser,
		}
	} else {
		query = `
			update users
			set revoked = ?, op_hash = ?, op_time = ?, updated_at_ms = ?, updated_at = ?
			where network_id = ? and user_id = ? and revoked = ?
			  and op_hash = ? and op_time = 0
			  and not exists (
			      select 1 from entity_mutation_reservations r
			      where r.network_id = users.network_id
			        and r.entity_type = ?
			        and r.entity_id = users.user_id
			  )
		`
		args = []any{
			true, opHash, int64(0), updatedAt, now,
			networkID, userID, false, expectedOpHash,
			entityTypeUser,
		}
	}
	res, err := db.Exec(ctx, query, args...)
	if err != nil {
		return mapDBError(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		if _, getErr := s.GetUser(ctx, networkID, userID); getErr != nil {
			return getErr
		}
		return domain.ErrConflict
	}
	return nil
}

type userDeviceRow struct {
	DeviceID     string  `db:"device_id"`
	UserID       string  `db:"user_id"`
	Kind         string  `db:"kind"`
	Label        string  `db:"label"`
	BoxKey       *string `db:"box_key"`
	Slot         int64   `db:"slot"`
	SlotGen      int64   `db:"slot_gen"`
	SlotGraceSec *int64  `db:"slot_grace_sec"`
	Manual       bool    `db:"manual"`
	Revoked      bool    `db:"revoked"`
	CreatorKey   string  `db:"creator_key"`
	IDNonce      string  `db:"id_nonce"`
	OpHash       string  `db:"op_hash"`
	OpTime       int64   `db:"op_time"`
	UpdatedAtMs  int64   `db:"updated_at_ms"`
}

const deviceSelectColumns = `
	device_id, user_id, kind, label, box_key, slot, slot_gen, slot_grace_sec,
	manual, revoked, creator_key, id_nonce, op_hash, op_time, updated_at_ms
`

func toDomainDevice(r userDeviceRow) users.Device {
	return users.Device{
		ID:           r.DeviceID,
		UserID:       r.UserID,
		Kind:         r.Kind,
		Label:        r.Label,
		BoxKey:       r.BoxKey,
		Slot:         uint64(max(r.Slot, 0)),
		SlotGen:      uint64(max(r.SlotGen, 0)),
		SlotGraceSec: r.SlotGraceSec,
		Manual:       r.Manual,
		Revoked:      r.Revoked,
		UpdatedAt:    r.UpdatedAtMs,
		CreatorKey:   r.CreatorKey,
		IDNonce:      r.IDNonce,
		OpHash:       r.OpHash,
		OpTime:       uint64(max(r.OpTime, 0)),
	}
}

// ListDevices returns all devices registered to userID in networkID.
func (UsersStore) ListDevices(ctx context.Context, networkID, userID string) ([]users.Device, error) {
	rows, err := db.Select[userDeviceRow](ctx,
		"select "+deviceSelectColumns+" from devices where network_id = ? and user_id = ? order by slot asc, device_id asc",
		networkID, userID,
	)
	if err != nil {
		return nil, mapDBError(err)
	}
	items := make([]users.Device, 0, len(rows))
	for _, r := range rows {
		items = append(items, toDomainDevice(r))
	}
	return items, nil
}

// GetDevice loads a single device in networkID.
func (UsersStore) GetDevice(ctx context.Context, networkID, deviceID string) (users.Device, error) {
	row, err := db.SelectOne[userDeviceRow](ctx,
		"select "+deviceSelectColumns+" from devices where network_id = ? and device_id = ?",
		networkID, deviceID,
	)
	if err != nil {
		return users.Device{}, mapDBError(err)
	}
	return toDomainDevice(row), nil
}

func getDeviceForUpdate(ctx context.Context, networkID, deviceID string) (users.Device, error) {
	query := "select " + deviceSelectColumns + " from devices where network_id = ? and device_id = ?"
	if db.From(ctx).Dialect() == db.Postgres {
		query += " for update"
	}
	row, err := db.SelectOne[userDeviceRow](ctx, query, networkID, deviceID)
	if err != nil {
		return users.Device{}, mapDBError(err)
	}
	return toDomainDevice(row), nil
}

// ReserveDeviceSlot atomically allocates the next free slot index for userID.
func (UsersStore) ReserveDeviceSlot(ctx context.Context, networkID, userID, deviceID string, reservedAt int64) (users.DeviceSlotReservation, error) {
	var out users.DeviceSlotReservation
	err := db.Transaction(ctx, func(txCtx context.Context) error {
		u, err := getUserForUpdate(txCtx, networkID, userID)
		if err != nil {
			return err
		}
		if u.Revoked {
			return domain.ErrConflict
		}

		type countRow struct {
			Cnt int64 `db:"cnt"`
		}
		pendingUserMut, err := db.SelectOne[countRow](txCtx,
			"select count(*) as cnt from entity_mutation_reservations where network_id = ? and entity_type = ? and entity_id = ?",
			networkID, entityTypeUser, userID,
		)
		if err != nil {
			return mapDBError(err)
		}
		if pendingUserMut.Cnt > 0 {
			return domain.ErrConflict
		}

		type maxRow struct {
			MaxSlot *int64 `db:"max_slot"`
		}
		devMax, err := db.SelectOne[maxRow](txCtx,
			"select max(slot) as max_slot from devices where network_id = ? and user_id = ?",
			networkID, userID,
		)
		if err != nil {
			return mapDBError(err)
		}
		resvMax, err := db.SelectOne[maxRow](txCtx,
			"select max(slot) as max_slot from device_slot_reservations where network_id = ? and user_id = ?",
			networkID, userID,
		)
		if err != nil {
			return mapDBError(err)
		}

		var nextSlot int64
		if devMax.MaxSlot != nil && *devMax.MaxSlot >= 0 {
			if *devMax.MaxSlot == math.MaxInt64 {
				return domain.ErrConflict
			}
			nextSlot = *devMax.MaxSlot + 1
		}
		if resvMax.MaxSlot != nil && *resvMax.MaxSlot >= 0 {
			if *resvMax.MaxSlot == math.MaxInt64 {
				return domain.ErrConflict
			}
			if *resvMax.MaxSlot+1 > nextSlot {
				nextSlot = *resvMax.MaxSlot + 1
			}
		}

		now := time.UnixMilli(reservedAt).UTC()
		if _, err := db.Table("device_slot_reservations").InsertGetID(txCtx, db.Values{
			"network_id": networkID,
			"user_id":    userID,
			"device_id":  deviceID,
			"slot":       nextSlot,
			"created_at": now,
			"updated_at": now,
		}); err != nil {
			return mapDBError(err)
		}

		out = users.DeviceSlotReservation{
			DeviceID:   deviceID,
			UserID:     userID,
			Slot:       uint64(nextSlot),
			ReservedAt: reservedAt,
		}
		return nil
	})
	if err != nil {
		return users.DeviceSlotReservation{}, err
	}
	return out, nil
}

// CommitDeviceSlot deletes the slot reservation and inserts dev atomically.
func (UsersStore) CommitDeviceSlot(ctx context.Context, networkID string, dev users.Device) error {
	if dev.Slot > math.MaxInt64 || dev.SlotGen > math.MaxInt64 {
		return &domain.ValidationError{Field: "slot", Message: "slot exceeds int64 range"}
	}
	if dev.OpTime > math.MaxInt64 {
		return &domain.ValidationError{Field: "opTime", Message: "opTime exceeds int64 range"}
	}
	return db.Transaction(ctx, func(txCtx context.Context) error {
		u, err := getUserForUpdate(txCtx, networkID, dev.UserID)
		if err != nil {
			return err
		}
		if u.Revoked {
			return domain.ErrConflict
		}
		res, err := db.Exec(txCtx,
			"delete from device_slot_reservations where network_id = ? and user_id = ? and device_id = ? and slot = ?",
			networkID, dev.UserID, dev.ID, int64(dev.Slot),
		)
		if err != nil {
			return mapDBError(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return domain.ErrConflict
		}
		now := time.UnixMilli(dev.UpdatedAt).UTC()
		_, err = db.Table("devices").InsertGetID(txCtx, db.Values{
			"network_id":     networkID,
			"device_id":      dev.ID,
			"user_id":        dev.UserID,
			"kind":           dev.Kind,
			"label":          dev.Label,
			"box_key":        dev.BoxKey,
			"slot":           int64(dev.Slot),
			"slot_gen":       int64(dev.SlotGen),
			"slot_grace_sec": dev.SlotGraceSec,
			"manual":         dev.Manual,
			"revoked":        dev.Revoked,
			"creator_key":    dev.CreatorKey,
			"id_nonce":       dev.IDNonce,
			"op_hash":        dev.OpHash,
			"op_time":        int64(dev.OpTime),
			"updated_at_ms":  dev.UpdatedAt,
			"created_at":     now,
			"updated_at":     now,
		})
		return mapDBError(err)
	})
}

// ReleaseDeviceSlotReservation removes a pending device slot reservation.
func (UsersStore) ReleaseDeviceSlotReservation(ctx context.Context, networkID, deviceID string) error {
	_, err := db.Exec(ctx,
		"delete from device_slot_reservations where network_id = ? and device_id = ?",
		networkID, deviceID,
	)
	return mapDBError(err)
}

// ReserveDeviceMutation atomically acquires a durable per-device mutation lock
// and captures the authoritative device snapshot before a Revoke or Tombstone
// op is signed or submitted. When SupersedeUpdateResvID is non-zero, it
// atomically replaces that pending update reservation with a strictly higher
// PendingOpTime so revocation/tombstone wins in the oplog.
func (UsersStore) ReserveDeviceMutation(ctx context.Context, networkID, deviceID string, in users.ReserveMutationInput) (users.DeviceMutationReservation, error) {
	if in.Action != users.MutationActionRevoke && in.Action != users.MutationActionTombstone {
		return users.DeviceMutationReservation{}, &domain.ValidationError{Field: "action", Message: "invalid device mutation action"}
	}
	var out users.DeviceMutationReservation
	err := db.Transaction(ctx, func(txCtx context.Context) error {
		dev, err := getDeviceForUpdate(txCtx, networkID, deviceID)
		if err != nil {
			return err
		}
		if dev.Revoked {
			return domain.ErrConflict
		}
		if dev.OpTime > math.MaxInt64 {
			return domain.ErrConflict
		}

		floor := minEntityHLC(dev.OpTime, dev.UpdatedAt)
		pendingOpTime := in.CandidateOpTime
		if pendingOpTime <= floor {
			pendingOpTime = floor + 1
		}

		if in.SupersedeUpdateResvID > 0 {
			existingRow, err := db.SelectOne[mutationReservationRow](txCtx,
				"select "+mutationReservationSelectColumns+`
				 from entity_mutation_reservations
				 where id = ? and network_id = ? and entity_type = ? and entity_id = ? and action = ?`,
				in.SupersedeUpdateResvID, networkID, entityTypeDevice, deviceID, users.MutationActionUpdate,
			)
			if err != nil {
				return domain.ErrConflict
			}
			heldOpTime := uint64(max(existingRow.PendingOpTime, 0))
			if heldOpTime >= pendingOpTime {
				pendingOpTime = heldOpTime + 1
			}
			delRes, err := db.Exec(txCtx, `
				delete from entity_mutation_reservations
				where id = ? and network_id = ? and entity_type = ? and entity_id = ? and action = ?
			`,
				in.SupersedeUpdateResvID, networkID, entityTypeDevice, deviceID, users.MutationActionUpdate,
			)
			if err != nil {
				return mapDBError(err)
			}
			dn, err := delRes.RowsAffected()
			if err != nil {
				return err
			}
			if dn != 1 {
				return domain.ErrConflict
			}
		}

		if pendingOpTime > math.MaxInt64 {
			return domain.ErrConflict
		}

		now := time.UnixMilli(in.ReservedAt).UTC()
		id, err := db.Table("entity_mutation_reservations").InsertGetID(txCtx, db.Values{
			"network_id":            networkID,
			"entity_type":           entityTypeDevice,
			"entity_id":             deviceID,
			"action":                in.Action,
			"state":                 users.ReservationStatePending,
			"expected_op_hash":      dev.OpHash,
			"expected_op_time":      int64(dev.OpTime),
			"pending_op_hash":       "",
			"pending_op_time":       int64(pendingOpTime),
			"pending_author_key":    in.AuthorKey,
			"pending_updated_at_ms": max(in.ReservedAt, 0),
			"pending_state_json":    "",
			"created_at":            now,
			"updated_at":            now,
		})
		if err != nil {
			return mapDBError(err)
		}

		out = users.DeviceMutationReservation{
			ID:               id,
			Device:           dev,
			Action:           in.Action,
			ExpectedOpHash:   dev.OpHash,
			ExpectedOpTime:   dev.OpTime,
			PendingOpTime:    pendingOpTime,
			PendingAuthorKey: in.AuthorKey,
			ReservedAt:       in.ReservedAt,
		}
		return nil
	})
	if err != nil {
		return users.DeviceMutationReservation{}, err
	}
	return out, nil
}

// CommitDeviceRevoke atomically deletes resv and marks the device revoked with
// compare-and-set on the reserved (op_hash, op_time) order key.
func (UsersStore) CommitDeviceRevoke(ctx context.Context, networkID string, resv users.DeviceMutationReservation, opHash string, opTime uint64, updatedAt int64) error {
	if resv.ID <= 0 || (resv.Action != users.MutationActionRevoke && resv.Action != users.MutationActionTombstone) || resv.Device.ID == "" {
		return domain.ErrConflict
	}
	if opTime > math.MaxInt64 || resv.ExpectedOpTime > math.MaxInt64 {
		return &domain.ValidationError{Field: "opTime", Message: "opTime exceeds int64 range"}
	}
	if opTime <= resv.ExpectedOpTime && (opTime > 0 || resv.ExpectedOpTime > 0) {
		return domain.ErrConflict
	}
	now := time.UnixMilli(updatedAt).UTC()
	return db.Transaction(ctx, func(txCtx context.Context) error {
		if _, err := getDeviceForUpdate(txCtx, networkID, resv.Device.ID); err != nil {
			return err
		}
		delRes, err := db.Exec(txCtx, `
			delete from entity_mutation_reservations
			where id = ? and network_id = ? and entity_type = ? and entity_id = ?
			  and action = ? and expected_op_hash = ? and expected_op_time = ?
		`,
			resv.ID, networkID, entityTypeDevice, resv.Device.ID,
			resv.Action, resv.ExpectedOpHash, int64(resv.ExpectedOpTime),
		)
		if err != nil {
			return mapDBError(err)
		}
		dn, err := delRes.RowsAffected()
		if err != nil {
			return err
		}
		if dn != 1 {
			return domain.ErrConflict
		}

		updRes, err := db.Exec(txCtx, `
			update devices
			set revoked = ?, op_hash = ?, op_time = ?, updated_at_ms = ?, updated_at = ?
			where network_id = ? and device_id = ? and revoked = ?
			  and op_hash = ? and op_time = ?
		`,
			true, opHash, int64(opTime), updatedAt, now,
			networkID, resv.Device.ID, false,
			resv.ExpectedOpHash, int64(resv.ExpectedOpTime),
		)
		if err != nil {
			return mapDBError(err)
		}
		un, err := updRes.RowsAffected()
		if err != nil {
			return err
		}
		if un != 1 {
			return domain.ErrConflict
		}
		return nil
	})
}

// ReleaseDeviceMutationReservation deletes the caller's pending device mutation reservation.
func (UsersStore) ReleaseDeviceMutationReservation(ctx context.Context, networkID, deviceID string, reservationID int64) error {
	_, err := db.Exec(ctx,
		"delete from entity_mutation_reservations where id = ? and network_id = ? and entity_type = ? and entity_id = ?",
		reservationID, networkID, entityTypeDevice, deviceID,
	)
	return mapDBError(err)
}

// RecordMutationPendingOp persists op identification and optional target state
// onto a held reservation before network submission. Returns domain.ErrConflict
// if the reservation was already superseded or released.
func (UsersStore) RecordMutationPendingOp(ctx context.Context, networkID string, reservationID int64, pending users.PendingMutationOp) error {
	if reservationID <= 0 {
		return domain.ErrConflict
	}
	if pending.OpTime > math.MaxInt64 {
		return &domain.ValidationError{Field: "opTime", Message: "opTime exceeds int64 range"}
	}
	var stateJSON string
	hasState := pending.UserState != nil
	if hasState {
		raw, err := json.Marshal(pending.UserState)
		if err != nil {
			return fmt.Errorf("encode pending_state_json: %w", err)
		}
		stateJSON = string(raw)
	}
	now := time.UnixMilli(pending.UpdatedAt).UTC()
	res, err := db.Exec(ctx, `
		update entity_mutation_reservations
		set pending_op_hash = case when ? <> '' then ? else pending_op_hash end,
		    pending_op_time = case when ? > 0 then ? else pending_op_time end,
		    pending_author_key = case when ? <> '' then ? else pending_author_key end,
		    pending_updated_at_ms = case when ? > 0 then ? else pending_updated_at_ms end,
		    pending_state_json = case when ? then ? else pending_state_json end,
		    updated_at = ?
		where id = ? and network_id = ?
	`,
		pending.OpHash, pending.OpHash,
		int64(pending.OpTime), int64(pending.OpTime),
		pending.AuthorKey, pending.AuthorKey,
		pending.UpdatedAt, pending.UpdatedAt,
		hasState, stateJSON,
		now,
		reservationID, networkID,
	)
	if err != nil {
		return mapDBError(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return domain.ErrConflict
	}
	return nil
}

// MarkMutationReservationAmbiguous transitions a held reservation to the
// ambiguous state so startup and lazy reconciliation resolve it immediately
// without waiting for the staleness timeout.
func (UsersStore) MarkMutationReservationAmbiguous(ctx context.Context, networkID string, reservationID int64, opHash string, updatedAt int64) error {
	if reservationID <= 0 {
		return nil
	}
	now := time.UnixMilli(updatedAt).UTC()
	_, err := db.Exec(ctx, `
		update entity_mutation_reservations
		set state = ?,
		    pending_op_hash = case when ? <> '' then ? else pending_op_hash end,
		    updated_at = ?
		where id = ? and network_id = ?
	`,
		users.ReservationStateAmbiguous,
		opHash, opHash,
		now,
		reservationID, networkID,
	)
	return mapDBError(err)
}

// GetMutationReservation loads the active mutation reservation for a single entity.
func (UsersStore) GetMutationReservation(ctx context.Context, networkID, entityType, entityID string) (users.MutationReservation, error) {
	row, err := db.SelectOne[mutationReservationRow](ctx,
		"select "+mutationReservationSelectColumns+`
		 from entity_mutation_reservations
		 where network_id = ? and entity_type = ? and entity_id = ?`,
		networkID, entityType, entityID,
	)
	if err != nil {
		return users.MutationReservation{}, mapDBError(err)
	}
	return toDomainMutationReservation(row)
}

// ListMutationReservations returns all persisted mutation reservations ordered
// by id ascending for startup and periodic reconciliation.
func (UsersStore) ListMutationReservations(ctx context.Context) ([]users.MutationReservation, error) {
	rows, err := db.Select[mutationReservationRow](ctx,
		"select "+mutationReservationSelectColumns+" from entity_mutation_reservations order by id asc",
	)
	if err != nil {
		return nil, mapDBError(err)
	}
	out := make([]users.MutationReservation, 0, len(rows))
	for _, r := range rows {
		m, err := toDomainMutationReservation(r)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// MarkDeviceRevoked transitions an unrevoked device to revoked = true with
// compare-and-set on expectedOpHash and monotonic op_time.
func (s UsersStore) MarkDeviceRevoked(ctx context.Context, networkID, deviceID, expectedOpHash, opHash string, opTime uint64, updatedAt int64) error {
	if opTime > math.MaxInt64 {
		return &domain.ValidationError{Field: "opTime", Message: "opTime exceeds int64 range"}
	}
	now := time.UnixMilli(updatedAt).UTC()
	var (
		query string
		args  []any
	)
	if opTime > 0 {
		query = `
			update devices
			set revoked = ?, op_hash = ?, op_time = ?, updated_at_ms = ?, updated_at = ?
			where network_id = ? and device_id = ? and revoked = ?
			  and op_hash = ? and op_time < ?
			  and not exists (
			      select 1 from entity_mutation_reservations r
			      where r.network_id = devices.network_id
			        and r.entity_type = ?
			        and r.entity_id = devices.device_id
			  )
		`
		args = []any{
			true, opHash, int64(opTime), updatedAt, now,
			networkID, deviceID, false, expectedOpHash, int64(opTime),
			entityTypeDevice,
		}
	} else {
		query = `
			update devices
			set revoked = ?, op_hash = ?, op_time = ?, updated_at_ms = ?, updated_at = ?
			where network_id = ? and device_id = ? and revoked = ?
			  and op_hash = ? and op_time = 0
			  and not exists (
			      select 1 from entity_mutation_reservations r
			      where r.network_id = devices.network_id
			        and r.entity_type = ?
			        and r.entity_id = devices.device_id
			  )
		`
		args = []any{
			true, opHash, int64(0), updatedAt, now,
			networkID, deviceID, false, expectedOpHash,
			entityTypeDevice,
		}
	}
	res, err := db.Exec(ctx, query, args...)
	if err != nil {
		return mapDBError(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		if _, getErr := s.GetDevice(ctx, networkID, deviceID); getErr != nil {
			return getErr
		}
		return domain.ErrConflict
	}
	return nil
}
