package dbstore

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"go.laravel.com/db"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/core/oplog"
)

// SignerStore implements controlplane.SignerStore using go.laravel.com/db.
type SignerStore struct{}

var _ controlplane.SignerStore = SignerStore{}

type signerRow struct {
	NetworkID           string    `db:"network_id"`
	KeyID               string    `db:"key_id"`
	KeyRole             string    `db:"key_role"`
	Incarnation         int64     `db:"incarnation"`
	LastSeq             int64     `db:"last_seq"`
	PrevOpHash          string    `db:"prev_op_hash"`
	EncryptedPrivateKey []byte    `db:"encrypted_private_key"`
	AuthorityPeersJSON  string    `db:"authority_peers_json"`
	CreatedAt           time.Time `db:"created_at"`
	UpdatedAt           time.Time `db:"updated_at"`
}

type pendingOpRow struct {
	NetworkID   string    `db:"network_id"`
	Incarnation int64     `db:"incarnation"`
	Seq         int64     `db:"seq"`
	OpHash      string    `db:"op_hash"`
	OpBytes     []byte    `db:"op_bytes"`
	CreatedAt   time.Time `db:"created_at"`
}

const signerSelectColumns = `
	network_id, key_id, key_role, incarnation, last_seq, prev_op_hash,
	encrypted_private_key, authority_peers_json, created_at, updated_at
`

func selectSigner(ctx context.Context, networkID string, forUpdate bool) (signerRow, error) {
	query := "select " + signerSelectColumns + " from network_signers where network_id = ?"
	if forUpdate && db.From(ctx).Dialect() == db.Postgres {
		query += " for update"
	}
	row, err := db.SelectOne[signerRow](ctx, query, networkID)
	if err != nil {
		return signerRow{}, mapDBError(err)
	}
	return row, nil
}

func selectPendingOp(ctx context.Context, networkID string) (*controlplane.PendingOp, error) {
	row, err := db.SelectOne[pendingOpRow](ctx,
		"select network_id, incarnation, seq, op_hash, op_bytes, created_at from network_signer_pending_ops where network_id = ?",
		networkID,
	)
	if err != nil {
		var notFound *db.NotFoundError
		if errors.As(err, &notFound) {
			return nil, nil
		}
		return nil, mapDBError(err)
	}
	if row.Incarnation < 1 || row.Seq < 1 || len(row.OpHash) != 64 || len(row.OpBytes) == 0 {
		return nil, controlplane.ErrChainConflict
	}
	return &controlplane.PendingOp{
		Incarnation: uint64(row.Incarnation),
		Seq:         uint64(row.Seq),
		OpHash:      row.OpHash,
		Op:          bytes.Clone(row.OpBytes),
		CreatedAt:   row.CreatedAt.UTC(),
	}, nil
}

// ListNetworkIDs returns all network IDs that have a persisted delegated signer.
func (SignerStore) ListNetworkIDs(ctx context.Context) ([]string, error) {
	type netRow struct {
		NetworkID string `db:"network_id"`
	}
	rows, err := db.Select[netRow](ctx, "select network_id from network_signers order by network_id asc")
	if err != nil {
		return nil, mapDBError(err)
	}
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.NetworkID)
	}
	return out, nil
}

type signerWithPendingRow struct {
	NetworkID           string     `db:"network_id"`
	KeyID               string     `db:"key_id"`
	KeyRole             string     `db:"key_role"`
	Incarnation         int64      `db:"incarnation"`
	LastSeq             int64      `db:"last_seq"`
	PrevOpHash          string     `db:"prev_op_hash"`
	EncryptedPrivateKey []byte     `db:"encrypted_private_key"`
	AuthorityPeersJSON  string     `db:"authority_peers_json"`
	CreatedAt           time.Time  `db:"created_at"`
	UpdatedAt           time.Time  `db:"updated_at"`
	PendingIncarnation  *int64     `db:"pending_incarnation"`
	PendingSeq          *int64     `db:"pending_seq"`
	PendingOpHash       *string    `db:"pending_op_hash"`
	PendingOpBytes      []byte     `db:"pending_op_bytes"`
	PendingCreatedAt    *time.Time `db:"pending_created_at"`
}

// GetSigner returns the stored signer state and any pending op for networkID
// from a single atomic snapshot.
func (SignerStore) GetSigner(ctx context.Context, networkID string) (controlplane.SignerState, error) {
	row, err := db.SelectOne[signerWithPendingRow](ctx, `
		select s.network_id, s.key_id, s.key_role, s.incarnation, s.last_seq, s.prev_op_hash,
		       s.encrypted_private_key, s.authority_peers_json, s.created_at, s.updated_at,
		       p.incarnation as pending_incarnation, p.seq as pending_seq, p.op_hash as pending_op_hash,
		       p.op_bytes as pending_op_bytes, p.created_at as pending_created_at
		from network_signers s
		left join network_signer_pending_ops p on p.network_id = s.network_id
		where s.network_id = ?
	`, networkID)
	if err != nil {
		return controlplane.SignerState{}, mapDBError(err)
	}
	var peers []controlplane.AuthorityPeer
	if row.AuthorityPeersJSON != "" {
		if err := json.Unmarshal([]byte(row.AuthorityPeersJSON), &peers); err != nil {
			return controlplane.SignerState{}, fmt.Errorf("decode authority_peers_json for network %s: %w", networkID, err)
		}
	}
	var pending *controlplane.PendingOp
	if row.PendingIncarnation != nil || row.PendingSeq != nil || row.PendingOpHash != nil || len(row.PendingOpBytes) > 0 {
		if row.PendingIncarnation == nil || row.PendingSeq == nil || row.PendingOpHash == nil ||
			*row.PendingIncarnation < 1 || *row.PendingSeq < 1 || len(*row.PendingOpHash) != 64 ||
			len(row.PendingOpBytes) == 0 || row.PendingCreatedAt == nil {
			return controlplane.SignerState{}, controlplane.ErrChainConflict
		}
		pending = &controlplane.PendingOp{
			Incarnation: uint64(*row.PendingIncarnation),
			Seq:         uint64(*row.PendingSeq),
			OpHash:      *row.PendingOpHash,
			Op:          bytes.Clone(row.PendingOpBytes),
			CreatedAt:   row.PendingCreatedAt.UTC(),
		}
	}
	return controlplane.SignerState{
		NetworkID:           row.NetworkID,
		KeyID:               row.KeyID,
		KeyRole:             row.KeyRole,
		Incarnation:         uint64(max(row.Incarnation, 0)),
		LastSeq:             uint64(max(row.LastSeq, 0)),
		PrevOpHash:          row.PrevOpHash,
		PendingOp:           pending,
		EncryptedPrivateKey: bytes.Clone(row.EncryptedPrivateKey),
		AuthorityPeers:      peers,
		CreatedAt:           row.CreatedAt.UTC(),
		UpdatedAt:           row.UpdatedAt.UTC(),
	}, nil
}

func prepareSignerWrite(st controlplane.SignerState) (peersJSON string, incarnationDB, lastSeqDB int64, created, now time.Time, err error) {
	if st.KeyRole != "admin" && st.KeyRole != "service" {
		return "", 0, 0, time.Time{}, time.Time{}, fmt.Errorf("%w: invalid key_role %q", controlplane.ErrChainConflict, st.KeyRole)
	}
	if st.Incarnation < 1 || st.Incarnation > math.MaxInt64 {
		return "", 0, 0, time.Time{}, time.Time{}, fmt.Errorf("%w: invalid incarnation %d", controlplane.ErrChainConflict, st.Incarnation)
	}
	if st.LastSeq > math.MaxInt64 {
		return "", 0, 0, time.Time{}, time.Time{}, fmt.Errorf("%w: last_seq exceeds int64", controlplane.ErrChainConflict)
	}
	if (st.LastSeq == 0) != (st.PrevOpHash == "") || (st.LastSeq > 0 && len(st.PrevOpHash) != 64) {
		return "", 0, 0, time.Time{}, time.Time{}, controlplane.ErrInvalidChainHead
	}
	peers := st.AuthorityPeers
	if peers == nil {
		peers = []controlplane.AuthorityPeer{}
	}
	rawPeers, err := json.Marshal(peers)
	if err != nil {
		return "", 0, 0, time.Time{}, time.Time{}, fmt.Errorf("encode authority_peers_json: %w", err)
	}
	now = st.UpdatedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	created = st.CreatedAt.UTC()
	if created.IsZero() {
		created = now
	}
	return string(rawPeers), int64(st.Incarnation), int64(st.LastSeq), created, now, nil
}

// SaveSigner inserts a new signer row for st.NetworkID. It refuses to overwrite
// an existing signer row (returning controlplane.ErrPendingOpExists if an op is
// pending, or controlplane.ErrChainConflict otherwise). Use ReplaceSigner for
// explicit conditional rotation.
func (SignerStore) SaveSigner(ctx context.Context, st controlplane.SignerState) error {
	peersJSON, incarnationDB, lastSeqDB, created, now, err := prepareSignerWrite(st)
	if err != nil {
		return err
	}

	return db.Transaction(ctx, func(txCtx context.Context) error {
		existing, err := selectSigner(txCtx, st.NetworkID, true)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		if errors.Is(err, domain.ErrNotFound) {
			if _, err := db.Exec(txCtx, `
				insert into network_signers (
					network_id, key_id, key_role, incarnation, last_seq, prev_op_hash,
					encrypted_private_key, authority_peers_json, created_at, updated_at
				) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			`,
				st.NetworkID,
				st.KeyID,
				st.KeyRole,
				incarnationDB,
				lastSeqDB,
				st.PrevOpHash,
				bytes.Clone(st.EncryptedPrivateKey),
				peersJSON,
				created,
				now,
			); err != nil {
				if db.IsUniqueViolation(err) {
					return fmt.Errorf("%w: signer already exists for network %s", controlplane.ErrChainConflict, st.NetworkID)
				}
				return mapDBError(err)
			}
			return nil
		}

		pending, err := selectPendingOp(txCtx, existing.NetworkID)
		if err != nil {
			return err
		}
		if pending != nil {
			return controlplane.ErrPendingOpExists
		}
		return fmt.Errorf("%w: signer already exists for network %s; explicit rotation required", controlplane.ErrChainConflict, st.NetworkID)
	})
}

// ReplaceSigner atomically replaces an existing signer row only when there is
// no pending op and the persisted row still matches expected (key_id, key_role,
// incarnation, last_seq, prev_op_hash, and authority peers). For the same
// (key_id, incarnation), it refuses to regress the author-chain cursor.
func (SignerStore) ReplaceSigner(ctx context.Context, expected, st controlplane.SignerState) error {
	if expected.NetworkID == "" || expected.NetworkID != st.NetworkID {
		return fmt.Errorf("%w: expected network_id mismatch", controlplane.ErrChainConflict)
	}
	peersJSON, incarnationDB, lastSeqDB, _, now, err := prepareSignerWrite(st)
	if err != nil {
		return err
	}
	expectedPeers := expected.AuthorityPeers
	if expectedPeers == nil {
		expectedPeers = []controlplane.AuthorityPeer{}
	}

	return db.Transaction(ctx, func(txCtx context.Context) error {
		existing, err := selectSigner(txCtx, st.NetworkID, true)
		if err != nil {
			return err
		}
		pending, err := selectPendingOp(txCtx, existing.NetworkID)
		if err != nil {
			return err
		}
		if pending != nil {
			return controlplane.ErrPendingOpExists
		}
		if existing.KeyID != expected.KeyID ||
			existing.KeyRole != expected.KeyRole ||
			uint64(max(existing.Incarnation, 0)) != expected.Incarnation ||
			uint64(max(existing.LastSeq, 0)) != expected.LastSeq ||
			existing.PrevOpHash != expected.PrevOpHash {
			return fmt.Errorf("%w: signer state changed concurrently", controlplane.ErrChainConflict)
		}
		var existingPeers []controlplane.AuthorityPeer
		if existing.AuthorityPeersJSON != "" {
			if err := json.Unmarshal([]byte(existing.AuthorityPeersJSON), &existingPeers); err != nil {
				return fmt.Errorf("decode authority_peers_json for network %s: %w", st.NetworkID, err)
			}
		}
		if existingPeers == nil {
			existingPeers = []controlplane.AuthorityPeer{}
		}
		if !slices.Equal(existingPeers, expectedPeers) {
			return fmt.Errorf("%w: signer authority peers changed concurrently", controlplane.ErrChainConflict)
		}
		if st.KeyID == existing.KeyID && st.Incarnation == uint64(max(existing.Incarnation, 0)) {
			curSeq := uint64(max(existing.LastSeq, 0))
			if st.LastSeq < curSeq || (st.LastSeq == curSeq && st.PrevOpHash != existing.PrevOpHash) {
				return fmt.Errorf("%w: refusing to regress author cursor for key %s incarnation %d", controlplane.ErrChainConflict, st.KeyID, st.Incarnation)
			}
		}
		res, err := db.Exec(txCtx, `
			update network_signers
			set key_id = ?, key_role = ?, incarnation = ?, last_seq = ?, prev_op_hash = ?,
			    encrypted_private_key = ?, authority_peers_json = ?, updated_at = ?
			where network_id = ?
			  and key_id = ?
			  and key_role = ?
			  and incarnation = ?
			  and last_seq = ?
			  and prev_op_hash = ?
			  and authority_peers_json = ?
		`,
			st.KeyID,
			st.KeyRole,
			incarnationDB,
			lastSeqDB,
			st.PrevOpHash,
			bytes.Clone(st.EncryptedPrivateKey),
			peersJSON,
			now,
			st.NetworkID,
			existing.KeyID,
			existing.KeyRole,
			existing.Incarnation,
			existing.LastSeq,
			existing.PrevOpHash,
			existing.AuthorityPeersJSON,
		)
		if err != nil {
			return mapDBError(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("%w: signer state changed concurrently", controlplane.ErrChainConflict)
		}
		return nil
	})
}

// ReservePendingOp atomically reserves a pending oplog slot for networkID.
func (SignerStore) ReservePendingOp(ctx context.Context, networkID string, incarnation, expectedLastSeq uint64, pending controlplane.PendingOp) error {
	if incarnation < 1 || incarnation > math.MaxInt64 || expectedLastSeq > math.MaxInt64 {
		return controlplane.ErrChainConflict
	}
	if pending.Incarnation != incarnation || pending.Seq != expectedLastSeq+1 || pending.Seq > math.MaxInt64 {
		return controlplane.ErrChainConflict
	}
	if len(pending.OpHash) != 64 || len(pending.Op) == 0 {
		return controlplane.ErrChainConflict
	}
	pendingIncDB := int64(incarnation)
	pendingSeqDB := int64(pending.Seq)
	created := pending.CreatedAt.UTC()
	if created.IsZero() {
		created = time.Now().UTC()
	}

	inserted := false
	err := db.Transaction(ctx, func(txCtx context.Context) error {
		row, err := selectSigner(txCtx, networkID, true)
		if err != nil {
			return err
		}
		if row.Incarnation < 0 || row.LastSeq < 0 || uint64(row.Incarnation) != incarnation || uint64(row.LastSeq) != expectedLastSeq {
			return controlplane.ErrChainConflict
		}
		existing, err := selectPendingOp(txCtx, networkID)
		if err != nil {
			return err
		}
		if existing != nil {
			return controlplane.ErrPendingOpExists
		}
		if _, err := db.Exec(txCtx, `
			insert into network_signer_pending_ops (
				network_id, incarnation, seq, op_hash, op_bytes, created_at
			) values (?, ?, ?, ?, ?, ?)
		`,
			networkID,
			pendingIncDB,
			pendingSeqDB,
			pending.OpHash,
			bytes.Clone(pending.Op),
			created,
		); err != nil {
			if db.IsUniqueViolation(err) {
				return controlplane.ErrPendingOpExists
			}
			return mapDBError(err)
		}
		inserted = true
		return nil
	})
	if err == nil || errors.Is(err, controlplane.ErrPendingOpExists) || errors.Is(err, controlplane.ErrChainConflict) {
		return err
	}
	if !inserted {
		// The transaction never reached COMMIT.
		return errors.Join(controlplane.ErrReservationRolledBack, err)
	}
	// A lost COMMIT reply may precede visibility on another connection.
	// Wait for the original signer lock before allowing a read-back.
	if db.From(ctx).Dialect() == db.Postgres {
		if _, lockErr := selectSigner(context.WithoutCancel(ctx), networkID, true); lockErr != nil {
			return errors.Join(controlplane.ErrAmbiguousSubmit, err, lockErr)
		}
	}
	return err
}

// CommitPendingOp deletes the matching pending op and advances the chain head atomically.
func (SignerStore) CommitPendingOp(ctx context.Context, networkID string, incarnation, seq uint64, opHash string, updatedAt time.Time) error {
	if incarnation < 1 || seq < 1 || incarnation > math.MaxInt64 || seq > math.MaxInt64 || len(opHash) != 64 {
		return controlplane.ErrChainConflict
	}
	incarnationDB := int64(incarnation)
	seqDB := int64(seq)
	now := updatedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	return db.Transaction(ctx, func(txCtx context.Context) error {
		row, err := selectSigner(txCtx, networkID, true)
		if err != nil {
			return err
		}
		if row.Incarnation < 0 || row.LastSeq < 0 || uint64(row.Incarnation) != incarnation || uint64(row.LastSeq)+1 != seq {
			return controlplane.ErrChainConflict
		}
		res, err := db.Exec(txCtx,
			"delete from network_signer_pending_ops where network_id = ? and incarnation = ? and seq = ? and op_hash = ?",
			networkID, incarnationDB, seqDB, opHash,
		)
		if err != nil {
			return mapDBError(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return controlplane.ErrChainConflict
		}
		upd, err := db.Exec(txCtx,
			"update network_signers set last_seq = ?, prev_op_hash = ?, updated_at = ? where network_id = ? and incarnation = ? and last_seq = ?",
			seqDB, opHash, now, networkID, incarnationDB, row.LastSeq,
		)
		if err != nil {
			return mapDBError(err)
		}
		n, err = upd.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return controlplane.ErrChainConflict
		}
		return nil
	})
}

// ClearPendingOp removes a rejected pending op without advancing the chain head
// and releases any matching device slot reservation for that rejected op.
func (SignerStore) ClearPendingOp(ctx context.Context, networkID string, incarnation, seq uint64, opHash string, updatedAt time.Time) error {
	if incarnation < 1 || seq < 1 || incarnation > math.MaxInt64 || seq > math.MaxInt64 || len(opHash) != 64 {
		return controlplane.ErrChainConflict
	}
	incarnationDB := int64(incarnation)
	seqDB := int64(seq)
	now := updatedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	return db.Transaction(ctx, func(txCtx context.Context) error {
		if _, err := selectSigner(txCtx, networkID, true); err != nil {
			return err
		}
		type pendingBytesRow struct {
			OpBytes []byte `db:"op_bytes"`
		}
		pRow, err := db.SelectOne[pendingBytesRow](txCtx,
			"select op_bytes from network_signer_pending_ops where network_id = ? and incarnation = ? and seq = ? and op_hash = ?",
			networkID, incarnationDB, seqDB, opHash,
		)
		if err != nil {
			var notFound *db.NotFoundError
			if errors.As(err, &notFound) {
				return controlplane.ErrChainConflict
			}
			return mapDBError(err)
		}
		res, err := db.Exec(txCtx,
			"delete from network_signer_pending_ops where network_id = ? and incarnation = ? and seq = ? and op_hash = ?",
			networkID, incarnationDB, seqDB, opHash,
		)
		if err != nil {
			return mapDBError(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return controlplane.ErrChainConflict
		}
		if _, err := db.Exec(txCtx,
			"update network_signers set updated_at = ? where network_id = ?",
			now, networkID,
		); err != nil {
			return mapDBError(err)
		}
		if op, decErr := oplog.Decode(pRow.OpBytes); decErr == nil &&
			op.Body.Entity.Type == oplog.EntityDevice &&
			op.Body.Action == oplog.ActionPut &&
			len(op.Body.Entity.ID) > 0 {
			deviceID := hex.EncodeToString(op.Body.Entity.ID)
			if _, err := db.Exec(txCtx,
				"delete from device_slot_reservations where network_id = ? and device_id = ?",
				networkID, deviceID,
			); err != nil {
				return mapDBError(err)
			}
		}
		return nil
	})
}

// UpdateChainHead advances the stored last_seq and prev_op_hash with optimistic concurrency.
func (SignerStore) UpdateChainHead(ctx context.Context, networkID string, incarnation, expectedLastSeq, newSeq uint64, prevOpHash string, updatedAt time.Time) error {
	if incarnation < 1 || incarnation > math.MaxInt64 || expectedLastSeq > math.MaxInt64 || newSeq > math.MaxInt64 {
		return controlplane.ErrChainConflict
	}
	if newSeq <= expectedLastSeq || len(prevOpHash) != 64 {
		return controlplane.ErrInvalidChainHead
	}
	now := updatedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	res, err := db.Exec(ctx,
		"update network_signers set last_seq = ?, prev_op_hash = ?, updated_at = ? where network_id = ? and incarnation = ? and last_seq = ?",
		int64(newSeq), prevOpHash, now, networkID, int64(incarnation), int64(expectedLastSeq),
	)
	if err != nil {
		return mapDBError(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return controlplane.ErrChainConflict
	}
	return nil
}

// StartNewIncarnation advances the signer incarnation and clears sequence state and pending ops.
func (SignerStore) StartNewIncarnation(ctx context.Context, networkID string, incarnation uint64, updatedAt time.Time) error {
	if incarnation < 1 || incarnation > math.MaxInt64 {
		return controlplane.ErrChainConflict
	}
	incarnationDB := int64(incarnation)
	now := updatedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	return db.Transaction(ctx, func(txCtx context.Context) error {
		row, err := selectSigner(txCtx, networkID, true)
		if err != nil {
			return err
		}
		if row.Incarnation < 0 || incarnation <= uint64(row.Incarnation) {
			return controlplane.ErrChainConflict
		}
		if _, err := db.Exec(txCtx,
			"delete from network_signer_pending_ops where network_id = ?",
			networkID,
		); err != nil {
			return mapDBError(err)
		}
		if _, err := db.Exec(txCtx,
			"update network_signers set incarnation = ?, last_seq = 0, prev_op_hash = '', updated_at = ? where network_id = ?",
			incarnationDB, now, networkID,
		); err != nil {
			return mapDBError(err)
		}
		return nil
	})
}
