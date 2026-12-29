package dbstore

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"go.laravel.com/db"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/users"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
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
	DeviceCount  int       `db:"device_count"`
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

const userDeviceCountExpr = `, (select count(*) from devices d where d.network_id = users.network_id and d.user_id = users.user_id and d.revoked = ?) as device_count`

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
		DeviceCount:  max(r.DeviceCount, 0),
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
			"select "+userSelectColumns+userDeviceCountExpr+" from users where network_id = ? and status = ? order by user_id asc",
			false, networkID, statusFilter,
		)
	} else {
		rows, err = db.Select[userRow](ctx,
			"select "+userSelectColumns+userDeviceCountExpr+" from users where network_id = ? order by user_id asc",
			false, networkID,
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
		"select "+userSelectColumns+userDeviceCountExpr+" from users where network_id = ? and user_id = ?",
		false, networkID, userID,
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

type projectionWatermarkRow struct {
	NetworkID   string    `db:"network_id"`
	ChainHead   string    `db:"chain_head"`
	OpsDigest   string    `db:"ops_digest"`
	OpCount     int64     `db:"op_count"`
	MaxHLC      int64     `db:"max_hlc"`
	AuthorsJSON string    `db:"authors_json"`
	UpdatedAt   time.Time `db:"updated_at"`
}

type watermarkAuthorJSON struct {
	Key           string `json:"key"`
	Incarnation   uint64 `json:"incarnation"`
	ContiguousSeq uint64 `json:"contiguous_seq"`
	MaxSeq        uint64 `json:"max_seq"`
	MaxHLC        uint64 `json:"max_hlc"`
	FrontierHash  string `json:"frontier_hash"`
}

func encodeWatermarkAuthors(authors []sync.AuthorFrontier) (string, error) {
	items := make([]watermarkAuthorJSON, 0, len(authors))
	for _, f := range authors {
		items = append(items, watermarkAuthorJSON{
			Key:           hex.EncodeToString(f.Key),
			Incarnation:   f.Incarnation,
			ContiguousSeq: f.ContiguousSeq,
			MaxSeq:        f.MaxSeq,
			MaxHLC:        f.MaxHLC,
			FrontierHash:  hex.EncodeToString(f.FrontierHash),
		})
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return "", fmt.Errorf("encode watermark authors_json: %w", err)
	}
	return string(raw), nil
}

func decodeWatermarkRow(row projectionWatermarkRow, opHashHexes []string) (*controlplane.ProjectionWatermark, error) {
	var head chain.Hash
	if row.ChainHead != "" {
		b, err := hex.DecodeString(row.ChainHead)
		if err != nil || len(b) != len(head) {
			return nil, fmt.Errorf("decode watermark chain_head for network %s: invalid hex", row.NetworkID)
		}
		copy(head[:], b)
	}
	opsDigest, err := hex.DecodeString(row.OpsDigest)
	if err != nil || len(opsDigest) != crypto.HashSize {
		return nil, fmt.Errorf("decode watermark ops_digest for network %s: invalid hex", row.NetworkID)
	}
	if row.OpCount < 0 || row.MaxHLC < 0 {
		return nil, fmt.Errorf("decode watermark counters for network %s: negative value", row.NetworkID)
	}
	var authorItems []watermarkAuthorJSON
	if row.AuthorsJSON != "" {
		if err := json.Unmarshal([]byte(row.AuthorsJSON), &authorItems); err != nil {
			return nil, fmt.Errorf("decode watermark authors_json for network %s: %w", row.NetworkID, err)
		}
	}
	authors := make([]sync.AuthorFrontier, 0, len(authorItems))
	for _, it := range authorItems {
		k, err := hex.DecodeString(it.Key)
		if err != nil || len(k) != crypto.HashSize {
			return nil, fmt.Errorf("decode watermark author key for network %s: invalid hex", row.NetworkID)
		}
		fh, err := hex.DecodeString(it.FrontierHash)
		if err != nil || len(fh) != crypto.HashSize {
			return nil, fmt.Errorf("decode watermark frontier hash for network %s: invalid hex", row.NetworkID)
		}
		authors = append(authors, sync.AuthorFrontier{
			Key:           k,
			Incarnation:   it.Incarnation,
			ContiguousSeq: it.ContiguousSeq,
			MaxSeq:        it.MaxSeq,
			MaxHLC:        it.MaxHLC,
			FrontierHash:  fh,
		})
	}
	opHashes := make([]oplog.Hash, 0, len(opHashHexes))
	for _, hh := range opHashHexes {
		b, err := hex.DecodeString(hh)
		if err != nil || len(b) != crypto.HashSize {
			return nil, fmt.Errorf("decode watermark op_hash for network %s: invalid hex", row.NetworkID)
		}
		var h oplog.Hash
		copy(h[:], b)
		opHashes = append(opHashes, h)
	}
	wm := &controlplane.ProjectionWatermark{
		ChainHead: head,
		OpsDigest: opsDigest,
		OpCount:   uint64(row.OpCount),
		MaxHLC:    uint64(row.MaxHLC),
		Authors:   authors,
		OpHashes:  opHashes,
	}
	if err := wm.Validate(); err != nil {
		return nil, fmt.Errorf("validate stored watermark for network %s: %w", row.NetworkID, err)
	}
	return wm, nil
}

type watermarkLockMode uint8

const (
	watermarkLockNone watermarkLockMode = iota
	watermarkLockShare
	watermarkLockUpdate
)

func selectProjectionWatermark(ctx context.Context, networkID string, lockMode watermarkLockMode) (*controlplane.ProjectionWatermark, error) {
	query := "select network_id, chain_head, ops_digest, op_count, max_hlc, authors_json, updated_at from oplog_projection_watermarks where network_id = ?"
	if db.From(ctx).Dialect() == db.Postgres {
		switch lockMode {
		case watermarkLockShare:
			query += " for share"
		case watermarkLockUpdate:
			query += " for update"
		}
	}
	row, err := db.SelectOne[projectionWatermarkRow](ctx, query, networkID)
	if err != nil {
		var notFound *db.NotFoundError
		if errors.As(err, &notFound) {
			return nil, nil
		}
		return nil, mapDBError(err)
	}
	type opHashRow struct {
		OpHash string `db:"op_hash"`
	}
	opRows, err := db.Select[opHashRow](ctx,
		"select op_hash from oplog_projection_watermark_ops where network_id = ? order by op_hash asc",
		networkID,
	)
	if err != nil {
		return nil, mapDBError(err)
	}
	opHexes := make([]string, len(opRows))
	for i, r := range opRows {
		opHexes[i] = r.OpHash
	}
	return decodeWatermarkRow(row, opHexes)
}

func lockNetworkRow(ctx context.Context, networkID string) error {
	query := "select id from networks where id = ?"
	if db.From(ctx).Dialect() == db.Postgres {
		query += " for update"
	}
	type netIDRow struct {
		ID string `db:"id"`
	}
	_, err := db.SelectOne[netIDRow](ctx, query, networkID)
	return mapDBError(err)
}

// GetProjectionWatermark returns the persisted oplog projection watermark for
// networkID, or (nil, nil) if no projection has been applied yet.
func (UsersStore) GetProjectionWatermark(ctx context.Context, networkID string) (*controlplane.ProjectionWatermark, error) {
	var wm *controlplane.ProjectionWatermark
	err := db.Transaction(ctx, func(txCtx context.Context) error {
		var err error
		wm, err = selectProjectionWatermark(txCtx, networkID, watermarkLockShare)
		return err
	})
	if err != nil {
		return nil, err
	}
	return wm, nil
}

func uint64ToInt64(v uint64, field string) (int64, error) {
	if v > math.MaxInt64 {
		return 0, &domain.ValidationError{Field: field, Message: field + " exceeds int64 range"}
	}
	return int64(v), nil
}

// ApplyProjection atomically replaces the projected users and devices rows for
// networkID with proj inside a transaction locked per network. It rejects any
// snapshot whose watermark does not cover the stored watermark or that would
// turn a revoked/tombstoned row back to active. Running ApplyProjection
// repeatedly with the same projection is idempotent. Device slot reservations
// for devices now present in the projection or belonging to revoked users are
// cleared atomically.
func (UsersStore) ApplyProjection(ctx context.Context, networkID string, proj *users.Projection) error {
	if proj == nil {
		return &domain.ValidationError{Field: "projection", Message: "projection is required"}
	}
	if proj.NetworkID != "" && proj.NetworkID != networkID {
		return &domain.ValidationError{Field: "networkId", Message: "projection networkId does not match target network"}
	}
	if err := proj.Watermark.Validate(); err != nil {
		return &domain.ValidationError{Field: "watermark", Message: err.Error()}
	}
	if proj.Watermark.OpCount > math.MaxInt64 {
		return &domain.ValidationError{Field: "opCount", Message: "opCount exceeds int64 range"}
	}
	if proj.Watermark.MaxHLC > math.MaxInt64 {
		return &domain.ValidationError{Field: "maxHLC", Message: "maxHLC exceeds int64 range"}
	}
	authorsJSON, err := encodeWatermarkAuthors(proj.Watermark.Authors)
	if err != nil {
		return err
	}

	allUsers := make([]users.User, 0, len(proj.Users)+len(proj.RevokedUsers))
	incomingUsersByID := make(map[string]users.User, len(proj.Users)+len(proj.RevokedUsers))
	for _, u := range proj.Users {
		if _, dup := incomingUsersByID[u.ID]; dup {
			return &domain.ValidationError{Field: "users", Message: "duplicate user id in projection"}
		}
		incomingUsersByID[u.ID] = u
		allUsers = append(allUsers, u)
	}
	for _, u := range proj.RevokedUsers {
		if _, dup := incomingUsersByID[u.ID]; dup {
			return &domain.ValidationError{Field: "users", Message: "duplicate user id in projection"}
		}
		u.Revoked = true
		incomingUsersByID[u.ID] = u
		allUsers = append(allUsers, u)
	}

	allDevices := make([]users.Device, 0, len(proj.Devices)+len(proj.RevokedDevices))
	incomingDevicesByID := make(map[string]users.Device, len(proj.Devices)+len(proj.RevokedDevices))
	for _, d := range proj.Devices {
		if _, dup := incomingDevicesByID[d.ID]; dup {
			return &domain.ValidationError{Field: "devices", Message: "duplicate device id in projection"}
		}
		incomingDevicesByID[d.ID] = d
		allDevices = append(allDevices, d)
	}
	for _, d := range proj.RevokedDevices {
		if _, dup := incomingDevicesByID[d.ID]; dup {
			return &domain.ValidationError{Field: "devices", Message: "duplicate device id in projection"}
		}
		d.Revoked = true
		incomingDevicesByID[d.ID] = d
		allDevices = append(allDevices, d)
	}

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
		// Serialize concurrent projections for networkID even before the first
		// watermark row exists (Postgres row lock on networks; SQLite uses
		// BEGIN IMMEDIATE).
		if err := lockNetworkRow(txCtx, networkID); err != nil {
			return err
		}
		storedWM, err := selectProjectionWatermark(txCtx, networkID, watermarkLockUpdate)
		if err != nil {
			return err
		}
		if err := controlplane.CheckWatermarkCovers(&proj.Watermark, storedWM); err != nil {
			return fmt.Errorf("%w: %w", users.ErrStaleProjection, err)
		}

		type existingEntityRow struct {
			ID        string    `db:"id"`
			Revoked   bool      `db:"revoked"`
			CreatedAt time.Time `db:"created_at"`
		}
		existingUserCreated := make(map[string]time.Time)
		uRows, err := db.Select[existingEntityRow](txCtx,
			"select user_id as id, revoked, created_at from users where network_id = ?",
			networkID,
		)
		if err != nil {
			return mapDBError(err)
		}
		for _, r := range uRows {
			existingUserCreated[r.ID] = r.CreatedAt.UTC()
			if r.Revoked {
				inc, ok := incomingUsersByID[r.ID]
				if !ok || !inc.Revoked {
					return fmt.Errorf("%w: refusing to turn revoked user %s back to active or drop it", users.ErrStaleProjection, r.ID)
				}
			}
		}

		existingDevCreated := make(map[string]time.Time)
		dRows, err := db.Select[existingEntityRow](txCtx,
			"select device_id as id, revoked, created_at from devices where network_id = ?",
			networkID,
		)
		if err != nil {
			return mapDBError(err)
		}
		for _, r := range dRows {
			existingDevCreated[r.ID] = r.CreatedAt.UTC()
			if r.Revoked {
				inc, ok := incomingDevicesByID[r.ID]
				if !ok || !inc.Revoked {
					return fmt.Errorf("%w: refusing to turn revoked device %s back to active or drop it", users.ErrStaleProjection, r.ID)
				}
			}
		}

		// Replace atomically so slot swaps never trip transient UNIQUE constraints.
		if _, err := db.Exec(txCtx, "delete from devices where network_id = ?", networkID); err != nil {
			return mapDBError(err)
		}
		if _, err := db.Exec(txCtx, "delete from users where network_id = ?", networkID); err != nil {
			return mapDBError(err)
		}

		for _, u := range allUsers {
			credGen, err := uint64ToInt64(u.CredGen, "credGen")
			if err != nil {
				return err
			}
			opTime, err := uint64ToInt64(u.OpTime, "opTime")
			if err != nil {
				return err
			}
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
				"cred_gen":       credGen,
				"cred_grace_sec": u.CredGraceSec,
				"groups_json":    groupsJSON,
				"tags_json":      tagsJSON,
				"revoked":        u.Revoked,
				"creator_key":    u.CreatorKey,
				"id_nonce":       u.IDNonce,
				"create_op_hash": u.CreateOpHash,
				"op_hash":        u.OpHash,
				"op_time":        opTime,
				"updated_at_ms":  u.UpdatedAt,
				"created_at":     created,
				"updated_at":     updated,
			}); err != nil {
				return mapDBError(err)
			}
		}

		for _, d := range allDevices {
			slot, err := uint64ToInt64(d.Slot, "slot")
			if err != nil {
				return err
			}
			slotGen, err := uint64ToInt64(d.SlotGen, "slotGen")
			if err != nil {
				return err
			}
			opTime, err := uint64ToInt64(d.OpTime, "opTime")
			if err != nil {
				return err
			}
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
				"slot":           slot,
				"slot_gen":       slotGen,
				"slot_grace_sec": d.SlotGraceSec,
				"manual":         d.Manual,
				"revoked":        d.Revoked,
				"creator_key":    d.CreatorKey,
				"id_nonce":       d.IDNonce,
				"op_hash":        d.OpHash,
				"op_time":        opTime,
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

		// Persist the new watermark atomically with the projected rows.
		headHex := ""
		if proj.Watermark.ChainHead != (chain.Hash{}) {
			headHex = hex.EncodeToString(proj.Watermark.ChainHead[:])
		}
		digestHex := hex.EncodeToString(proj.Watermark.OpsDigest)
		opCount, err := uint64ToInt64(proj.Watermark.OpCount, "opCount")
		if err != nil {
			return err
		}
		maxHLC, err := uint64ToInt64(proj.Watermark.MaxHLC, "maxHLC")
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		if storedWM == nil {
			if _, err := db.Exec(txCtx, `
				insert into oplog_projection_watermarks (
					network_id, chain_head, ops_digest, op_count, max_hlc, authors_json, updated_at
				) values (?, ?, ?, ?, ?, ?, ?)
			`,
				networkID, headHex, digestHex, opCount, maxHLC, authorsJSON, now,
			); err != nil {
				return mapDBError(err)
			}
		} else if storedWM.ChainHead != proj.Watermark.ChainHead ||
			!bytes.Equal(storedWM.OpsDigest, proj.Watermark.OpsDigest) ||
			storedWM.OpCount != proj.Watermark.OpCount ||
			storedWM.MaxHLC != proj.Watermark.MaxHLC {
			if _, err := db.Exec(txCtx, `
				update oplog_projection_watermarks
				set chain_head = ?, ops_digest = ?, op_count = ?, max_hlc = ?, authors_json = ?, updated_at = ?
				where network_id = ?
			`,
				headHex, digestHex, opCount, maxHLC, authorsJSON, now, networkID,
			); err != nil {
				return mapDBError(err)
			}
		}

		var storedOps map[oplog.Hash]struct{}
		if storedWM != nil && len(storedWM.OpHashes) > 0 {
			storedOps = make(map[oplog.Hash]struct{}, len(storedWM.OpHashes))
			for _, h := range storedWM.OpHashes {
				storedOps[h] = struct{}{}
			}
		}
		var newOpHexes []string
		for _, h := range proj.Watermark.OpHashes {
			if storedOps != nil {
				if _, ok := storedOps[h]; ok {
					continue
				}
			}
			newOpHexes = append(newOpHexes, hex.EncodeToString(h[:]))
		}
		if err := insertWatermarkOpHashes(txCtx, networkID, newOpHexes); err != nil {
			return err
		}
		return nil
	})
}

func insertWatermarkOpHashes(ctx context.Context, networkID string, opHexes []string) error {
	const batchSize = 200
	for start := 0; start < len(opHexes); start += batchSize {
		end := min(start+batchSize, len(opHexes))
		batch := opHexes[start:end]
		var b strings.Builder
		b.WriteString("insert into oplog_projection_watermark_ops (network_id, op_hash) values ")
		args := make([]any, 0, len(batch)*2)
		for i, hh := range batch {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString("(?, ?)")
			args = append(args, networkID, hh)
		}
		if _, err := db.Exec(ctx, b.String(), args...); err != nil {
			return mapDBError(err)
		}
	}
	return nil
}

// ReserveDeviceSlot atomically allocates the next free slot index for userID.
func (UsersStore) ReserveDeviceSlot(ctx context.Context, networkID, userID, deviceID string, reservedAt int64) (users.DeviceSlotReservation, error) {
	var out users.DeviceSlotReservation
	callbackDone := false
	err := db.Transaction(ctx, func(txCtx context.Context) error {
		// Lock the parent network row in the same order as ApplyProjection so
		// PostgreSQL READ COMMITTED cannot observe a concurrently replaced
		// users row as deleted during DELETE+INSERT projection swaps.
		if err := lockNetworkRow(txCtx, networkID); err != nil {
			return err
		}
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
		callbackDone = true
		return nil
	})
	if err != nil {
		// If the callback never completed, no COMMIT was attempted.
		if !callbackDone {
			return users.DeviceSlotReservation{}, domain.BeforeMutation(err)
		}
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
