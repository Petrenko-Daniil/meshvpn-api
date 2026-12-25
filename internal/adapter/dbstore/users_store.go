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
	UpdatedAtMs  int64  `db:"updated_at_ms"`
}

const userSelectColumns = `
	user_id, display_name, status, cred_gen, cred_grace_sec,
	groups_json, tags_json, revoked, creator_key, id_nonce,
	create_op_hash, op_hash, updated_at_ms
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

// SaveUser inserts a newly created user row.
func (UsersStore) SaveUser(ctx context.Context, networkID string, user users.User) error {
	if user.CredGen > math.MaxInt64 {
		return &domain.ValidationError{Field: "credGen", Message: "credGen exceeds int64 range"}
	}
	groups := user.Groups
	if groups == nil {
		groups = []string{}
	}
	groupsJSON, err := json.Marshal(groups)
	if err != nil {
		return fmt.Errorf("encode groups_json: %w", err)
	}
	tags := user.Tags
	if tags == nil {
		tags = []string{}
	}
	tagsJSON, err := json.Marshal(tags)
	if err != nil {
		return fmt.Errorf("encode tags_json: %w", err)
	}
	now := time.UnixMilli(user.UpdatedAt).UTC()
	_, err = db.Table("users").InsertGetID(ctx, db.Values{
		"network_id":     networkID,
		"user_id":        user.ID,
		"display_name":   user.DisplayName,
		"status":         user.Status,
		"cred_gen":       int64(user.CredGen),
		"cred_grace_sec": user.CredGraceSec,
		"groups_json":    string(groupsJSON),
		"tags_json":      string(tagsJSON),
		"revoked":        user.Revoked,
		"creator_key":    user.CreatorKey,
		"id_nonce":       user.IDNonce,
		"create_op_hash": user.CreateOpHash,
		"op_hash":        user.OpHash,
		"updated_at_ms":  user.UpdatedAt,
		"created_at":     now,
		"updated_at":     now,
	})
	return mapDBError(err)
}

// UpdateUser updates an unrevoked user row.
func (s UsersStore) UpdateUser(ctx context.Context, networkID string, user users.User) error {
	if user.CredGen > math.MaxInt64 {
		return &domain.ValidationError{Field: "credGen", Message: "credGen exceeds int64 range"}
	}
	groups := user.Groups
	if groups == nil {
		groups = []string{}
	}
	groupsJSON, err := json.Marshal(groups)
	if err != nil {
		return fmt.Errorf("encode groups_json: %w", err)
	}
	tags := user.Tags
	if tags == nil {
		tags = []string{}
	}
	tagsJSON, err := json.Marshal(tags)
	if err != nil {
		return fmt.Errorf("encode tags_json: %w", err)
	}
	now := time.UnixMilli(user.UpdatedAt).UTC()
	res, err := db.Exec(ctx, `
		update users
		set display_name = ?, status = ?, cred_gen = ?, cred_grace_sec = ?,
		    groups_json = ?, tags_json = ?, op_hash = ?, updated_at_ms = ?, updated_at = ?
		where network_id = ? and user_id = ? and revoked = ?
	`,
		user.DisplayName,
		user.Status,
		int64(user.CredGen),
		user.CredGraceSec,
		string(groupsJSON),
		string(tagsJSON),
		user.OpHash,
		user.UpdatedAt,
		now,
		networkID,
		user.ID,
		false,
	)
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

// MarkUserRevoked transitions an unrevoked user to revoked = true.
func (s UsersStore) MarkUserRevoked(ctx context.Context, networkID, userID, opHash string, updatedAt int64) error {
	now := time.UnixMilli(updatedAt).UTC()
	res, err := db.Exec(ctx, `
		update users
		set revoked = ?, op_hash = ?, updated_at_ms = ?, updated_at = ?
		where network_id = ? and user_id = ? and revoked = ?
	`,
		true, opHash, updatedAt, now, networkID, userID, false,
	)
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
	UpdatedAtMs  int64   `db:"updated_at_ms"`
}

const deviceSelectColumns = `
	device_id, user_id, kind, label, box_key, slot, slot_gen, slot_grace_sec,
	manual, revoked, creator_key, id_nonce, op_hash, updated_at_ms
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
	return db.Transaction(ctx, func(txCtx context.Context) error {
		if _, err := getUserForUpdate(txCtx, networkID, dev.UserID); err != nil {
			return err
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

// MarkDeviceRevoked transitions an unrevoked device to revoked = true.
func (s UsersStore) MarkDeviceRevoked(ctx context.Context, networkID, deviceID, opHash string, updatedAt int64) error {
	now := time.UnixMilli(updatedAt).UTC()
	res, err := db.Exec(ctx, `
		update devices
		set revoked = ?, op_hash = ?, updated_at_ms = ?, updated_at = ?
		where network_id = ? and device_id = ? and revoked = ?
	`,
		true, opHash, updatedAt, now, networkID, deviceID, false,
	)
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
