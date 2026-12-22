package dbstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"go.laravel.com/db"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/controlplane"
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

func (SignerStore) GetSigner(ctx context.Context, networkID string) (controlplane.SignerState, error) {
	row, err := selectSigner(ctx, networkID, false)
	if err != nil {
		return controlplane.SignerState{}, err
	}
	var peers []controlplane.AuthorityPeer
	if row.AuthorityPeersJSON != "" {
		if err := json.Unmarshal([]byte(row.AuthorityPeersJSON), &peers); err != nil {
			return controlplane.SignerState{}, fmt.Errorf("decode authority_peers_json for network %s: %w", networkID, err)
		}
	}
	pending, err := selectPendingOp(ctx, networkID)
	if err != nil {
		return controlplane.SignerState{}, err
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

func (SignerStore) SaveSigner(ctx context.Context, st controlplane.SignerState) error {
	if st.KeyRole != "admin" && st.KeyRole != "service" {
		return fmt.Errorf("%w: invalid key_role %q", controlplane.ErrChainConflict, st.KeyRole)
	}
	if st.Incarnation < 1 || st.Incarnation > math.MaxInt64 {
		return fmt.Errorf("%w: invalid incarnation %d", controlplane.ErrChainConflict, st.Incarnation)
	}
	if st.LastSeq > math.MaxInt64 {
		return fmt.Errorf("%w: last_seq exceeds int64", controlplane.ErrChainConflict)
	}
	if (st.LastSeq == 0) != (st.PrevOpHash == "") || (st.LastSeq > 0 && len(st.PrevOpHash) != 64) {
		return controlplane.ErrInvalidChainHead
	}
	peers := st.AuthorityPeers
	if peers == nil {
		peers = []controlplane.AuthorityPeer{}
	}
	peersJSON, err := json.Marshal(peers)
	if err != nil {
		return fmt.Errorf("encode authority_peers_json: %w", err)
	}
	now := st.UpdatedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	created := st.CreatedAt.UTC()
	if created.IsZero() {
		created = now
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
				int64(st.Incarnation),
				int64(st.LastSeq),
				st.PrevOpHash,
				bytes.Clone(st.EncryptedPrivateKey),
				string(peersJSON),
				created,
				now,
			); err != nil {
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
		if _, err := db.Exec(txCtx, `
			update network_signers
			set key_id = ?, key_role = ?, incarnation = ?, last_seq = ?, prev_op_hash = ?,
			    encrypted_private_key = ?, authority_peers_json = ?, updated_at = ?
			where network_id = ?
		`,
			st.KeyID,
			st.KeyRole,
			int64(st.Incarnation),
			int64(st.LastSeq),
			st.PrevOpHash,
			bytes.Clone(st.EncryptedPrivateKey),
			string(peersJSON),
			now,
			st.NetworkID,
		); err != nil {
			return mapDBError(err)
		}
		return nil
	})
}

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
	created := pending.CreatedAt.UTC()
	if created.IsZero() {
		created = time.Now().UTC()
	}

	return db.Transaction(ctx, func(txCtx context.Context) error {
		row, err := selectSigner(txCtx, networkID, true)
		if err != nil {
			return err
		}
		if uint64(row.Incarnation) != incarnation || uint64(row.LastSeq) != expectedLastSeq {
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
			int64(pending.Incarnation),
			int64(pending.Seq),
			pending.OpHash,
			bytes.Clone(pending.Op),
			created,
		); err != nil {
			if db.IsUniqueViolation(err) {
				return controlplane.ErrPendingOpExists
			}
			return mapDBError(err)
		}
		return nil
	})
}

func (SignerStore) CommitPendingOp(ctx context.Context, networkID string, incarnation, seq uint64, opHash string, updatedAt time.Time) error {
	if incarnation < 1 || seq < 1 || incarnation > math.MaxInt64 || seq > math.MaxInt64 || len(opHash) != 64 {
		return controlplane.ErrChainConflict
	}
	now := updatedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	return db.Transaction(ctx, func(txCtx context.Context) error {
		row, err := selectSigner(txCtx, networkID, true)
		if err != nil {
			return err
		}
		if uint64(row.Incarnation) != incarnation || uint64(row.LastSeq)+1 != seq {
			return controlplane.ErrChainConflict
		}
		res, err := db.Exec(txCtx,
			"delete from network_signer_pending_ops where network_id = ? and incarnation = ? and seq = ? and op_hash = ?",
			networkID, int64(incarnation), int64(seq), opHash,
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
			int64(seq), opHash, now, networkID, int64(incarnation), row.LastSeq,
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

func (SignerStore) ClearPendingOp(ctx context.Context, networkID string, incarnation, seq uint64, opHash string, updatedAt time.Time) error {
	if incarnation < 1 || seq < 1 || incarnation > math.MaxInt64 || seq > math.MaxInt64 || len(opHash) != 64 {
		return controlplane.ErrChainConflict
	}
	now := updatedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	return db.Transaction(ctx, func(txCtx context.Context) error {
		if _, err := selectSigner(txCtx, networkID, true); err != nil {
			return err
		}
		res, err := db.Exec(txCtx,
			"delete from network_signer_pending_ops where network_id = ? and incarnation = ? and seq = ? and op_hash = ?",
			networkID, int64(incarnation), int64(seq), opHash,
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
		return nil
	})
}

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

func (SignerStore) StartNewIncarnation(ctx context.Context, networkID string, incarnation uint64, updatedAt time.Time) error {
	if incarnation < 1 || incarnation > math.MaxInt64 {
		return controlplane.ErrChainConflict
	}
	now := updatedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	return db.Transaction(ctx, func(txCtx context.Context) error {
		row, err := selectSigner(txCtx, networkID, true)
		if err != nil {
			return err
		}
		if incarnation <= uint64(row.Incarnation) {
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
			int64(incarnation), now, networkID,
		); err != nil {
			return mapDBError(err)
		}
		return nil
	})
}
