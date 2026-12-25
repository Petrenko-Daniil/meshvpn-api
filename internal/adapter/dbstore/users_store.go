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
// Users and devices rows are a pure projection of the authority oplog;
// device_slot_reservations coordinates concurrent slot allocation only.
type UsersStore struct{}

var _ users.Store = UsersStore{}

type userRow struct {
	UserID       string    `db:"user_id"`
	DisplayName  string    `db:"display_name"`
	Status       string    `db:"status"`
	CredGen      int64     `db:"cred_gen"`
	CredGraceSec *int64    `db:"cred_grace_sec"`
	GroupsJSON   string    `db:"groups_json"`
	TagsJSON     string    `db:"tags_json"`
	Revoked      bool      `db:"revoked"`
	CreatorKey   string    `db:"creator_key"`
	IDNonce      string    `db:"id_nonce"`
	CreateOpHash string    `db:"create_op_hash"`
	OpHash       string    `db:"op_hash"`
	OpTime       int64     `db:"op_time"`
	UpdatedAtMs  int64     `db:"updated_at_ms"`
	CreatedAt    time.Time `db:"created_at"`
}

const userSelectColumns = `
	user_id, display_name, status, cred_gen, cred_grace_sec,
	groups_json, tags_json, revoked, creator_key, id_nonce,
	create_op_hash, op_hash, op_time, updated_at_ms, created_at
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

// ListUsers returns projected users in networkID, optionally filtered by statusFilter.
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

// GetUser loads a single projected user in networkID.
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

type userDeviceRow struct {
	DeviceID     string    `db:"device_id"`
	UserID       string    `db:"user_id"`
	Kind         string    `db:"kind"`
	Label        string    `db:"label"`
	BoxKey       *string   `db:"box_key"`
	Slot         int64     `db:"slot"`
	SlotGen      int64     `db:"slot_gen"`
	SlotGraceSec *int64    `db:"slot_grace_sec"`
	Manual       bool      `db:"manual"`
	Revoked      bool      `db:"revoked"`
	CreatorKey   string    `db:"creator_key"`
	IDNonce      string    `db:"id_nonce"`
	OpHash       string    `db:"op_hash"`
	OpTime       int64     `db:"op_time"`
	UpdatedAtMs  int64     `db:"updated_at_ms"`
	CreatedAt    time.Time `db:"created_at"`
}

const deviceSelectColumns = `
	device_id, user_id, kind, label, box_key, slot, slot_gen, slot_grace_sec,
	manual, revoked, creator_key, id_nonce, op_hash, op_time, updated_at_ms, created_at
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

// ListDevices returns all projected devices registered to userID in networkID.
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

// GetDevice loads a single projected device in networkID.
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

// ApplyProjection atomically replaces the projected users and devices rows for
// networkID with proj. Running ApplyProjection repeatedly with the same
// projection is idempotent. Device slot reservations for devices now present
// in the projection or belonging to revoked users are cleared atomically.
func (UsersStore) ApplyProjection(ctx context.Context, networkID string, proj *users.Projection) error {
	if proj == nil {
		return &domain.ValidationError{Field: "projection", Message: "projection is required"}
	}
	allUsers := make([]users.User, 0, len(proj.Users)+len(proj.RevokedUsers))
	allUsers = append(allUsers, proj.Users...)
	allUsers = append(allUsers, proj.RevokedUsers...)

	allDevices := make([]users.Device, 0, len(proj.Devices)+len(proj.RevokedDevices))
	allDevices = append(allDevices, proj.Devices...)
	allDevices = append(allDevices, proj.RevokedDevices...)

	for _, u := range allUsers {
		if u.CredGen > math.MaxInt64 {
			return &domain.ValidationError{Field: "credGen", Message: "credGen exceeds int64 range"}
		}
		if u.OpTime > math.MaxInt64 {
			return &domain.ValidationError{Field: "opTime", Message: "opTime exceeds int64 range"}
		}
	}
	for _, d := range allDevices {
		if d.Slot > math.MaxInt64 || d.SlotGen > math.MaxInt64 {
			return &domain.ValidationError{Field: "slot", Message: "slot exceeds int64 range"}
		}
		if d.OpTime > math.MaxInt64 {
			return &domain.ValidationError{Field: "opTime", Message: "opTime exceeds int64 range"}
		}
	}

	projectedDeviceIDs := make(map[string]struct{}, len(allDevices)+len(proj.RevokedDeviceIDs))
	for _, d := range allDevices {
		projectedDeviceIDs[d.ID] = struct{}{}
	}
	for _, id := range proj.RevokedDeviceIDs {
		projectedDeviceIDs[id] = struct{}{}
	}
	revokedUserIDs := make(map[string]struct{}, len(proj.RevokedUserIDs))
	for _, id := range proj.RevokedUserIDs {
		revokedUserIDs[id] = struct{}{}
	}

	return db.Transaction(ctx, func(txCtx context.Context) error {
		type createdAtRow struct {
			ID        string    `db:"id"`
			CreatedAt time.Time `db:"created_at"`
		}
		existingUserCreated := make(map[string]time.Time)
		uRows, err := db.Select[createdAtRow](txCtx,
			"select user_id as id, created_at from users where network_id = ?",
			networkID,
		)
		if err != nil {
			return mapDBError(err)
		}
		for _, r := range uRows {
			existingUserCreated[r.ID] = r.CreatedAt.UTC()
		}

		existingDevCreated := make(map[string]time.Time)
		dRows, err := db.Select[createdAtRow](txCtx,
			"select device_id as id, created_at from devices where network_id = ?",
			networkID,
		)
		if err != nil {
			return mapDBError(err)
		}
		for _, r := range dRows {
			existingDevCreated[r.ID] = r.CreatedAt.UTC()
		}

		// Replace atomically so slot swaps and revoked-to-active transitions
		// never trip transient UNIQUE constraints.
		if _, err := db.Exec(txCtx, "delete from devices where network_id = ?", networkID); err != nil {
			return mapDBError(err)
		}
		if _, err := db.Exec(txCtx, "delete from users where network_id = ?", networkID); err != nil {
			return mapDBError(err)
		}

		for _, u := range allUsers {
			groupsJSON, tagsJSON, err := encodeUserArrays(u)
			if err != nil {
				return err
			}
			updated := time.UnixMilli(u.UpdatedAt).UTC()
			created := updated
			if prev, ok := existingUserCreated[u.ID]; ok && !prev.IsZero() {
				created = prev
			}
			if _, err := db.Table("users").InsertGetID(txCtx, db.Values{
				"network_id":     networkID,
				"user_id":        u.ID,
				"display_name":   u.DisplayName,
				"status":         u.Status,
				"cred_gen":       int64(u.CredGen),
				"cred_grace_sec": u.CredGraceSec,
				"groups_json":    groupsJSON,
				"tags_json":      tagsJSON,
				"revoked":        u.Revoked,
				"creator_key":    u.CreatorKey,
				"id_nonce":       u.IDNonce,
				"create_op_hash": u.CreateOpHash,
				"op_hash":        u.OpHash,
				"op_time":        int64(u.OpTime),
				"updated_at_ms":  u.UpdatedAt,
				"created_at":     created,
				"updated_at":     updated,
			}); err != nil {
				return mapDBError(err)
			}
		}

		for _, d := range allDevices {
			updated := time.UnixMilli(d.UpdatedAt).UTC()
			created := updated
			if prev, ok := existingDevCreated[d.ID]; ok && !prev.IsZero() {
				created = prev
			}
			if _, err := db.Table("devices").InsertGetID(txCtx, db.Values{
				"network_id":     networkID,
				"device_id":      d.ID,
				"user_id":        d.UserID,
				"kind":           d.Kind,
				"label":          d.Label,
				"box_key":        d.BoxKey,
				"slot":           int64(d.Slot),
				"slot_gen":       int64(d.SlotGen),
				"slot_grace_sec": d.SlotGraceSec,
				"manual":         d.Manual,
				"revoked":        d.Revoked,
				"creator_key":    d.CreatorKey,
				"id_nonce":       d.IDNonce,
				"op_hash":        d.OpHash,
				"op_time":        int64(d.OpTime),
				"updated_at_ms":  d.UpdatedAt,
				"created_at":     created,
				"updated_at":     updated,
			}); err != nil {
				return mapDBError(err)
			}
		}

		// Clear slot reservations that are now settled (device landed in oplog
		// or parent user is revoked). Unrelated in-flight reservations stay intact.
		type slotResvRow struct {
			DeviceID string `db:"device_id"`
			UserID   string `db:"user_id"`
		}
		resvs, err := db.Select[slotResvRow](txCtx,
			"select device_id, user_id from device_slot_reservations where network_id = ?",
			networkID,
		)
		if err != nil {
			return mapDBError(err)
		}
		for _, r := range resvs {
			_, devDone := projectedDeviceIDs[r.DeviceID]
			_, userRevoked := revokedUserIDs[r.UserID]
			if devDone || userRevoked {
				if _, err := db.Exec(txCtx,
					"delete from device_slot_reservations where network_id = ? and device_id = ?",
					networkID, r.DeviceID,
				); err != nil {
					return mapDBError(err)
				}
			}
		}
		return nil
	})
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

// ReleaseDeviceSlotReservation removes a pending device slot reservation.
func (UsersStore) ReleaseDeviceSlotReservation(ctx context.Context, networkID, deviceID string) error {
	_, err := db.Exec(ctx,
		"delete from device_slot_reservations where network_id = ? and device_id = ?",
		networkID, deviceID,
	)
	return mapDBError(err)
}
