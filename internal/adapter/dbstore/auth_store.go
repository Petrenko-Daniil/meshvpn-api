// Package dbstore implements domain persistence ports using go.laravel.com/db.
package dbstore

import (
	"context"
	"strings"
	"time"

	"go.laravel.com/db"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/audit"
	"meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/fleet"
)

// AuthStore implements domain/auth.Store using go.laravel.com/db.
type AuthStore struct{}

type operatorRow struct {
	ID           int64      `db:"id"`
	Handle       string     `db:"handle"`
	Role         string     `db:"role"`
	PasswordHash string     `db:"password_hash"`
	DisabledAt   *time.Time `db:"disabled_at"`
	CreatedAt    time.Time  `db:"created_at"`
	UpdatedAt    time.Time  `db:"updated_at"`
}

func toDomainOperator(r operatorRow) auth.Operator {
	var disabledAt *time.Time
	if r.DisabledAt != nil {
		t := r.DisabledAt.UTC()
		disabledAt = &t
	}
	return auth.Operator{
		ID:           r.ID,
		Handle:       r.Handle,
		Role:         authz.Role(r.Role),
		PasswordHash: r.PasswordHash,
		DisabledAt:   disabledAt,
		CreatedAt:    r.CreatedAt.UTC(),
		UpdatedAt:    r.UpdatedAt.UTC(),
	}
}

// FindOperatorByHandle loads an operator record by handle.
func (AuthStore) FindOperatorByHandle(ctx context.Context, handle string) (auth.Operator, error) {
	row, err := db.SelectOne[operatorRow](ctx,
		"select id, handle, role, password_hash, disabled_at, created_at, updated_at from operators where handle = ?",
		handle,
	)
	if err != nil {
		return auth.Operator{}, mapDBError(err)
	}
	return toDomainOperator(row), nil
}

// FindOperatorByID loads an operator record by primary key.
func (AuthStore) FindOperatorByID(ctx context.Context, id int64) (auth.Operator, error) {
	row, err := db.SelectOne[operatorRow](ctx,
		"select id, handle, role, password_hash, disabled_at, created_at, updated_at from operators where id = ?",
		id,
	)
	if err != nil {
		return auth.Operator{}, mapDBError(err)
	}
	return toDomainOperator(row), nil
}

// LockOperator loads an operator inside a transaction, locking its row.
func (AuthStore) LockOperator(ctx context.Context, id int64) (auth.Operator, error) {
	query := "select id, handle, role, password_hash, disabled_at, created_at, updated_at from operators where id = ?"
	// PostgreSQL runs at READ COMMITTED, so lock the row. SQLite opens write
	// transactions with BEGIN IMMEDIATE, which already excludes other writers.
	if db.From(ctx).Dialect() == db.Postgres {
		query += " for update"
	}
	row, err := db.SelectOne[operatorRow](ctx, query, id)
	if err != nil {
		return auth.Operator{}, mapDBError(err)
	}
	return toDomainOperator(row), nil
}

// CreateOperator inserts a new operator record and populates op.ID.
func (AuthStore) CreateOperator(ctx context.Context, op *auth.Operator) error {
	id, err := db.Table("operators").InsertGetID(ctx, db.Values{
		"handle":        op.Handle,
		"role":          string(op.Role),
		"password_hash": op.PasswordHash,
		"disabled_at":   op.DisabledAt,
		"created_at":    op.CreatedAt.UTC(),
		"updated_at":    op.UpdatedAt.UTC(),
	})
	if err != nil {
		return mapDBError(err)
	}
	op.ID = id
	return nil
}

// UpdateOperatorPasswordHash updates the stored password hash for operatorID.
func (AuthStore) UpdateOperatorPasswordHash(ctx context.Context, operatorID int64, passwordHash string, updatedAt time.Time) error {
	_, err := db.Exec(ctx,
		"update operators set password_hash = ?, updated_at = ? where id = ?",
		passwordHash, updatedAt.UTC(), operatorID,
	)
	return mapDBError(err)
}

// DisableOperator sets disabled_at unless the operator is already disabled.
func (AuthStore) DisableOperator(ctx context.Context, operatorID int64, disabledAt time.Time) error {
	_, err := db.Exec(ctx,
		"update operators set disabled_at = ?, updated_at = ? where id = ? and disabled_at is null",
		disabledAt.UTC(), disabledAt.UTC(), operatorID,
	)
	return mapDBError(err)
}

// ListOperatorNetworkGrants returns the network-to-role grants for operatorID.
func (AuthStore) ListOperatorNetworkGrants(ctx context.Context, operatorID int64) (map[string]authz.Role, error) {
	type grantRow struct {
		NetworkID string `db:"network_id"`
		Role      string `db:"role"`
	}
	rows, err := db.Select[grantRow](ctx,
		"select network_id, role from operator_network_grants where operator_id = ?",
		operatorID,
	)
	if err != nil {
		return nil, mapDBError(err)
	}
	grants := make(map[string]authz.Role, len(rows))
	for _, r := range rows {
		grants[r.NetworkID] = authz.Role(r.Role)
	}
	return grants, nil
}

// GetNetworkForOperator loads networkID if operatorID holds a grant for it.
func (AuthStore) GetNetworkForOperator(ctx context.Context, operatorID int64, networkID string) (fleet.Network, error) {
	type netRow struct {
		ID            string    `db:"id"`
		Name          string    `db:"name"`
		AuthorityNode string    `db:"authority_node"`
		Role          string    `db:"role"`
		PeersCount    int       `db:"peers_count"`
		Region        string    `db:"region"`
		UpdatedAt     time.Time `db:"updated_at"`
	}
	row, err := db.SelectOne[netRow](ctx, `
		select n.id, n.name, n.authority_node, g.role, n.peers_count, n.region, n.updated_at
		from networks n
		inner join operator_network_grants g on g.network_id = n.id
		where g.operator_id = ? and n.id = ?
	`, operatorID, networkID)
	if err != nil {
		return fleet.Network{}, mapDBError(err)
	}
	return fleet.Network{
		ID:            row.ID,
		Name:          row.Name,
		AuthorityNode: row.AuthorityNode,
		Role:          authz.Role(row.Role),
		PeersCount:    row.PeersCount,
		Region:        row.Region,
		UpdatedAt:     row.UpdatedAt.UTC(),
	}, nil
}

// GrantNetworkAccess grants operatorID the given role on networkID.
func (AuthStore) GrantNetworkAccess(ctx context.Context, operatorID int64, networkID string, role authz.Role, createdAt time.Time) error {
	// Ensure the target network exists before creating the grant so callers get
	// a clear ErrNotFound rather than an opaque foreign key error.
	if _, err := db.SelectOne[string](ctx, "select id from networks where id = ?", networkID); err != nil {
		return mapDBError(err)
	}
	_, err := db.Table("operator_network_grants").InsertGetID(ctx, db.Values{
		"operator_id": operatorID,
		"network_id":  networkID,
		"role":        string(role),
		"created_at":  createdAt.UTC(),
	})
	return mapDBError(err)
}

// CreateSession inserts a new operator session and populates sess.ID.
func (AuthStore) CreateSession(ctx context.Context, sess *auth.Session) error {
	id, err := db.Table("operator_sessions").InsertGetID(ctx, db.Values{
		"operator_id":  sess.OperatorID,
		"network_id":   sess.NetworkID,
		"token_hash":   sess.TokenHash,
		"expires_at":   sess.ExpiresAt.UTC(),
		"revoked_at":   sess.RevokedAt,
		"last_used_at": sess.LastUsedAt,
		"created_ip":   sess.CreatedIP,
		"created_at":   sess.CreatedAt.UTC(),
	})
	if err != nil {
		return mapDBError(err)
	}
	sess.ID = id
	return nil
}

type sessionRow struct {
	ID         int64      `db:"id"`
	OperatorID int64      `db:"operator_id"`
	NetworkID  string     `db:"network_id"`
	TokenHash  string     `db:"token_hash"`
	ExpiresAt  time.Time  `db:"expires_at"`
	RevokedAt  *time.Time `db:"revoked_at"`
	LastUsedAt *time.Time `db:"last_used_at"`
	CreatedIP  *string    `db:"created_ip"`
	CreatedAt  time.Time  `db:"created_at"`
}

const sessionColumns = `id, operator_id, network_id, token_hash, expires_at, revoked_at, last_used_at, created_ip, created_at`

// FindSessionByTokenHash loads a session by its hashed bearer token.
func (AuthStore) FindSessionByTokenHash(ctx context.Context, tokenHash string) (auth.Session, error) {
	row, err := db.SelectOne[sessionRow](ctx,
		"select "+sessionColumns+" from operator_sessions where token_hash = ?",
		tokenHash,
	)
	if err != nil {
		return auth.Session{}, mapDBError(err)
	}
	return toDomainSession(row), nil
}

// FindSessionByID loads a session by its primary key; the token hash is not used.
func (AuthStore) FindSessionByID(ctx context.Context, sessionID int64) (auth.Session, error) {
	row, err := db.SelectOne[sessionRow](ctx,
		"select "+sessionColumns+" from operator_sessions where id = ?",
		sessionID,
	)
	if err != nil {
		return auth.Session{}, mapDBError(err)
	}
	return toDomainSession(row), nil
}

// ListActiveOperatorSessions returns up to limit sessions of operatorID that
// are not revoked and not expired at now, newest first.
func (AuthStore) ListActiveOperatorSessions(ctx context.Context, operatorID int64, now time.Time, limit int) ([]auth.Session, error) {
	rows, err := db.Select[sessionRow](ctx,
		"select "+sessionColumns+" from operator_sessions where operator_id = ? and revoked_at is null and expires_at > ? order by id desc limit ?",
		operatorID, now.UTC(), limit,
	)
	if err != nil {
		return nil, mapDBError(err)
	}
	out := make([]auth.Session, 0, len(rows))
	for _, row := range rows {
		out = append(out, toDomainSession(row))
	}
	return out, nil
}

// ListActiveOperatorSessionsForNetworks returns up to limit active sessions of
// operatorID scoped to networkIDs, newest first.
func (AuthStore) ListActiveOperatorSessionsForNetworks(ctx context.Context, operatorID int64, networkIDs []string, now time.Time, limit int) ([]auth.Session, error) {
	if len(networkIDs) == 0 {
		return nil, nil
	}
	placeholders := strings.Repeat("?,", len(networkIDs)-1) + "?"
	args := make([]any, 0, len(networkIDs)+3)
	args = append(args, operatorID)
	for _, id := range networkIDs {
		args = append(args, id)
	}
	args = append(args, now.UTC(), limit)
	rows, err := db.Select[sessionRow](ctx,
		"select "+sessionColumns+" from operator_sessions where operator_id = ? and network_id in ("+placeholders+") and revoked_at is null and expires_at > ? order by id desc limit ?",
		args...,
	)
	if err != nil {
		return nil, mapDBError(err)
	}
	out := make([]auth.Session, 0, len(rows))
	for _, row := range rows {
		out = append(out, toDomainSession(row))
	}
	return out, nil
}

func toDomainSession(row sessionRow) auth.Session {
	var revokedAt, lastUsedAt *time.Time
	if row.RevokedAt != nil {
		t := row.RevokedAt.UTC()
		revokedAt = &t
	}
	if row.LastUsedAt != nil {
		t := row.LastUsedAt.UTC()
		lastUsedAt = &t
	}
	return auth.Session{
		ID:         row.ID,
		OperatorID: row.OperatorID,
		NetworkID:  row.NetworkID,
		TokenHash:  row.TokenHash,
		ExpiresAt:  row.ExpiresAt.UTC(),
		RevokedAt:  revokedAt,
		LastUsedAt: lastUsedAt,
		CreatedIP:  row.CreatedIP,
		CreatedAt:  row.CreatedAt.UTC(),
	}
}

// RevokeSession marks sessionID revoked if it has not already been revoked.
func (AuthStore) RevokeSession(ctx context.Context, sessionID int64, revokedAt time.Time) error {
	res, err := db.Exec(ctx,
		"update operator_sessions set revoked_at = ? where id = ? and revoked_at is null",
		revokedAt.UTC(), sessionID,
	)
	if err != nil {
		return mapDBError(err)
	}
	if affected, err := res.RowsAffected(); err == nil && affected == 0 {
		return domain.ErrUnauthorized
	}
	return nil
}

// AppendAudit inserts an immutable audit log entry.
func (AuthStore) AppendAudit(ctx context.Context, entry audit.Entry) error {
	encodedDetails, err := audit.EncodeDetails(entry.Details)
	if err != nil {
		return err
	}
	_, err = db.Table("audit_logs").InsertGetID(ctx, db.Values{
		"occurred_at":       entry.OccurredAt.UTC(),
		"actor_operator_id": entry.ActorOperatorID,
		"actor_handle":      entry.ActorHandle,
		"action":            entry.Action,
		"outcome":           entry.Outcome,
		"network_id":        entry.NetworkID,
		"target_type":       entry.TargetType,
		"target_id":         entry.TargetID,
		"remote_ip":         entry.RemoteIP,
		"details_json":      encodedDetails,
	})
	return mapDBError(err)
}

type deviceRow struct {
	ID         int64      `db:"id"`
	OperatorID int64      `db:"operator_id"`
	TokenHash  string     `db:"token_hash"`
	ExpiresAt  time.Time  `db:"expires_at"`
	RevokedAt  *time.Time `db:"revoked_at"`
	LastUsedAt *time.Time `db:"last_used_at"`
	CreatedIP  *string    `db:"created_ip"`
	CreatedAt  time.Time  `db:"created_at"`
}

// CreateDevice inserts a new device (hash only) and populates dev.ID.
func (AuthStore) CreateDevice(ctx context.Context, dev *auth.Device) error {
	id, err := db.Table("operator_devices").InsertGetID(ctx, db.Values{
		"operator_id":  dev.OperatorID,
		"token_hash":   dev.TokenHash,
		"expires_at":   dev.ExpiresAt.UTC(),
		"revoked_at":   dev.RevokedAt,
		"last_used_at": dev.LastUsedAt,
		"created_ip":   dev.CreatedIP,
		"created_at":   dev.CreatedAt.UTC(),
	})
	if err != nil {
		return mapDBError(err)
	}
	dev.ID = id
	return nil
}

// FindDeviceByTokenHash loads a device by the hash of its cookie value.
func (AuthStore) FindDeviceByTokenHash(ctx context.Context, tokenHash string) (auth.Device, error) {
	row, err := db.SelectOne[deviceRow](ctx,
		"select id, operator_id, token_hash, expires_at, revoked_at, last_used_at, created_ip, created_at from operator_devices where token_hash = ?",
		tokenHash,
	)
	if err != nil {
		return auth.Device{}, mapDBError(err)
	}
	return auth.Device{
		ID:         row.ID,
		OperatorID: row.OperatorID,
		TokenHash:  row.TokenHash,
		ExpiresAt:  row.ExpiresAt.UTC(),
		RevokedAt:  row.RevokedAt,
		LastUsedAt: row.LastUsedAt,
		CreatedIP:  row.CreatedIP,
		CreatedAt:  row.CreatedAt.UTC(),
	}, nil
}

// TouchDevice records the last use of a device.
func (AuthStore) TouchDevice(ctx context.Context, deviceID int64, usedAt time.Time) error {
	_, err := db.Exec(ctx, "update operator_devices set last_used_at = ? where id = ?", usedAt.UTC(), deviceID)
	return mapDBError(err)
}

// PruneOperatorDevices deletes the revoked and expired devices of operatorID
// and all but the keep most recently used live ones.
func (AuthStore) PruneOperatorDevices(ctx context.Context, operatorID int64, now time.Time, keep int) error {
	_, err := db.Exec(ctx,
		"delete from operator_devices where operator_id = ? and id not in ("+
			"select id from operator_devices where operator_id = ? and revoked_at is null and expires_at > ? "+
			"order by coalesce(last_used_at, created_at) desc, id desc limit ?)",
		operatorID, operatorID, now.UTC(), keep,
	)
	return mapDBError(err)
}

// RevokeOperatorSessions revokes every still-active session of operatorID.
func (AuthStore) RevokeOperatorSessions(ctx context.Context, operatorID int64, revokedAt time.Time) error {
	_, err := db.Exec(ctx,
		"update operator_sessions set revoked_at = ? where operator_id = ? and revoked_at is null",
		revokedAt.UTC(), operatorID,
	)
	return mapDBError(err)
}

// RevokeDevice only affects the browser presented by its owner on logout.
func (AuthStore) RevokeDevice(ctx context.Context, operatorID int64, tokenHash string, revokedAt time.Time) error {
	_, err := db.Exec(ctx, "update operator_devices set revoked_at = ? where operator_id = ? and token_hash = ? and revoked_at is null", revokedAt.UTC(), operatorID, tokenHash)
	return mapDBError(err)
}

// RevokeOperatorDevices revokes every still-active device of operatorID.
func (AuthStore) RevokeOperatorDevices(ctx context.Context, operatorID int64, revokedAt time.Time) error {
	_, err := db.Exec(ctx,
		"update operator_devices set revoked_at = ? where operator_id = ? and revoked_at is null",
		revokedAt.UTC(), operatorID,
	)
	return mapDBError(err)
}

type realtimeLeaseRow struct {
	ID           int64      `db:"id"`
	SessionID    int64      `db:"session_id"`
	OperatorID   int64      `db:"operator_id"`
	NetworkID    string     `db:"network_id"`
	SocketID     string     `db:"socket_id"`
	MemberID     string     `db:"member_id"`
	AuthorizedAt time.Time  `db:"authorized_at"`
	ExpiresAt    time.Time  `db:"expires_at"`
	RevokedAt    *time.Time `db:"revoked_at"`
	RetainUntil  *time.Time `db:"retain_until"`
}

const realtimeLeaseColumns = `id, session_id, operator_id, network_id, socket_id, member_id, authorized_at, expires_at, revoked_at, retain_until`

func toDomainRealtimeLease(row realtimeLeaseRow) auth.RealtimeLease {
	var revokedAt, retainUntil *time.Time
	if row.RevokedAt != nil {
		t := row.RevokedAt.UTC()
		revokedAt = &t
	}
	if row.RetainUntil != nil {
		t := row.RetainUntil.UTC()
		retainUntil = &t
	}
	return auth.RealtimeLease{
		ID:           row.ID,
		SessionID:    row.SessionID,
		OperatorID:   row.OperatorID,
		NetworkID:    row.NetworkID,
		SocketID:     row.SocketID,
		MemberID:     row.MemberID,
		AuthorizedAt: row.AuthorizedAt.UTC(),
		ExpiresAt:    row.ExpiresAt.UTC(),
		RevokedAt:    revokedAt,
		RetainUntil:  retainUntil,
	}
}

// FindRealtimeLease loads a persisted realtime lease by (sessionID, networkID, socketID).
func (AuthStore) FindRealtimeLease(ctx context.Context, sessionID int64, networkID, socketID string) (auth.RealtimeLease, error) {
	row, err := db.SelectOne[realtimeLeaseRow](ctx,
		"select "+realtimeLeaseColumns+" from operator_realtime_leases where session_id = ? and network_id = ? and socket_id = ?",
		sessionID, networkID, socketID,
	)
	if err != nil {
		return auth.RealtimeLease{}, mapDBError(err)
	}
	return toDomainRealtimeLease(row), nil
}

// CreateRealtimeLease inserts a new realtime lease row and populates lease.ID.
func (AuthStore) CreateRealtimeLease(ctx context.Context, lease *auth.RealtimeLease) error {
	id, err := db.Table("operator_realtime_leases").InsertGetID(ctx, db.Values{
		"session_id":    lease.SessionID,
		"operator_id":   lease.OperatorID,
		"network_id":    lease.NetworkID,
		"socket_id":     lease.SocketID,
		"member_id":     lease.MemberID,
		"authorized_at": lease.AuthorizedAt.UTC(),
		"expires_at":    lease.ExpiresAt.UTC(),
		"revoked_at":    lease.RevokedAt,
		"retain_until":  lease.RetainUntil,
	})
	if err != nil {
		return mapDBError(err)
	}
	lease.ID = id
	return nil
}

// RevokeRealtimeLeasesForSession marks active leases of sessionID revoked with
// retainUntil and returns all member IDs associated with sessionID.
func (AuthStore) RevokeRealtimeLeasesForSession(ctx context.Context, sessionID int64, revokedAt, retainUntil time.Time) ([]string, error) {
	type memberRow struct {
		MemberID string `db:"member_id"`
	}
	rows, err := db.Select[memberRow](ctx,
		"select member_id from operator_realtime_leases where session_id = ? order by id asc",
		sessionID,
	)
	if err != nil {
		return nil, mapDBError(err)
	}
	if _, err := db.Exec(ctx,
		"update operator_realtime_leases set revoked_at = ?, retain_until = ? where session_id = ? and revoked_at is null",
		revokedAt.UTC(), retainUntil.UTC(), sessionID,
	); err != nil {
		return nil, mapDBError(err)
	}
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.MemberID)
	}
	return out, nil
}

// RevokeRealtimeLeasesForOperator marks active leases of operatorID revoked with
// retainUntil and returns all member IDs associated with operatorID.
func (AuthStore) RevokeRealtimeLeasesForOperator(ctx context.Context, operatorID int64, revokedAt, retainUntil time.Time) ([]string, error) {
	type memberRow struct {
		MemberID string `db:"member_id"`
	}
	rows, err := db.Select[memberRow](ctx,
		"select member_id from operator_realtime_leases where operator_id = ? order by id asc",
		operatorID,
	)
	if err != nil {
		return nil, mapDBError(err)
	}
	if _, err := db.Exec(ctx,
		"update operator_realtime_leases set revoked_at = ?, retain_until = ? where operator_id = ? and revoked_at is null",
		revokedAt.UTC(), retainUntil.UTC(), operatorID,
	); err != nil {
		return nil, mapDBError(err)
	}
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.MemberID)
	}
	return out, nil
}

// ListRealtimeLeases returns up to limit leases in ascending ID order after afterID.
func (AuthStore) ListRealtimeLeases(ctx context.Context, afterID int64, limit int) ([]auth.RealtimeLease, error) {
	rows, err := db.Select[realtimeLeaseRow](ctx,
		"select "+realtimeLeaseColumns+" from operator_realtime_leases where id > ? order by id asc limit ?",
		afterID, limit,
	)
	if err != nil {
		return nil, mapDBError(err)
	}
	out := make([]auth.RealtimeLease, 0, len(rows))
	for _, row := range rows {
		out = append(out, toDomainRealtimeLease(row))
	}
	return out, nil
}

// MarkRealtimeLeaseRevoked marks leaseID revoked with retainUntil if still active.
func (AuthStore) MarkRealtimeLeaseRevoked(ctx context.Context, leaseID int64, revokedAt, retainUntil time.Time) error {
	_, err := db.Exec(ctx,
		"update operator_realtime_leases set revoked_at = ?, retain_until = ? where id = ? and revoked_at is null",
		revokedAt.UTC(), retainUntil.UTC(), leaseID,
	)
	return mapDBError(err)
}

// DeleteRealtimeLease deletes leaseID once its retention window has elapsed.
func (AuthStore) DeleteRealtimeLease(ctx context.Context, leaseID int64) error {
	_, err := db.Exec(ctx, "delete from operator_realtime_leases where id = ?", leaseID)
	return mapDBError(err)
}
