package dbstore_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"

	"meshvpn.local/admin-api/internal/adapter/dbstore"
	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/testenv"
)

func TestSignerStoreLifecycle(t *testing.T) {
	dbURL, _ := testenv.NewIsolatedDB(t, "signer")
	ctx, _ := openSharedDBInstance(t, dbURL, true)

	store := dbstore.SignerStore{}
	now := time.Unix(1_700_000_000, 0).UTC()
	netID := strings.Repeat("11", 32)
	keyID := strings.Repeat("22", 32)
	opHash1 := strings.Repeat("aa", 32)
	opHash2 := strings.Repeat("bb", 32)
	sealed := bytes.Repeat([]byte{0x5a}, 61)
	peers := []controlplane.AuthorityPeer{{
		URL:     "https://auth.example.invalid:8443",
		SignKey: strings.Repeat("33", 32),
		Enabled: true,
	}}

	// Missing signer returns domain.ErrNotFound.
	if _, err := store.GetSigner(ctx, netID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing GetSigner: got %v, want ErrNotFound", err)
	}

	// Root and recovery roles are rejected.
	for _, badRole := range []string{"root", "recovery", "session"} {
		err := store.SaveSigner(ctx, controlplane.SignerState{
			NetworkID:           netID,
			KeyID:               keyID,
			KeyRole:             badRole,
			Incarnation:         1,
			EncryptedPrivateKey: sealed,
			AuthorityPeers:      peers,
			CreatedAt:           now,
			UpdatedAt:           now,
		})
		if !errors.Is(err, controlplane.ErrChainConflict) {
			t.Fatalf("SaveSigner role %q: got %v, want ErrChainConflict", badRole, err)
		}
	}

	// Valid insert and round-trip.
	if err := store.SaveSigner(ctx, controlplane.SignerState{
		NetworkID:           netID,
		KeyID:               keyID,
		KeyRole:             "service",
		Incarnation:         1,
		EncryptedPrivateKey: sealed,
		AuthorityPeers:      peers,
		CreatedAt:           now,
		UpdatedAt:           now,
	}); err != nil {
		t.Fatalf("SaveSigner: %v", err)
	}

	// Repeated SaveSigner refuses to silently overwrite existing key, peers, or cursor.
	otherKeyID := strings.Repeat("44", 32)
	otherSealed := bytes.Repeat([]byte{0x6b}, 61)
	otherPeers := []controlplane.AuthorityPeer{{
		URL:     "https://other.example.invalid:8443",
		SignKey: strings.Repeat("55", 32),
		Enabled: true,
	}}
	if err := store.SaveSigner(ctx, controlplane.SignerState{
		NetworkID:           netID,
		KeyID:               otherKeyID,
		KeyRole:             "admin",
		Incarnation:         1,
		EncryptedPrivateKey: otherSealed,
		AuthorityPeers:      otherPeers,
		UpdatedAt:           now.Add(time.Second),
	}); !errors.Is(err, controlplane.ErrChainConflict) {
		t.Fatalf("repeated SaveSigner: got %v, want ErrChainConflict", err)
	}

	got, err := store.GetSigner(ctx, netID)
	if err != nil {
		t.Fatalf("GetSigner: %v", err)
	}
	if got.KeyID != keyID || got.KeyRole != "service" || got.Incarnation != 1 || got.LastSeq != 0 || got.PrevOpHash != "" || got.PendingOp != nil {
		t.Fatalf("unexpected signer state: %+v", got)
	}
	if !bytes.Equal(got.EncryptedPrivateKey, sealed) || len(got.AuthorityPeers) != 1 || got.AuthorityPeers[0].URL != peers[0].URL {
		t.Fatalf("round-trip mismatch: %+v", got)
	}

	if db.From(ctx).Dialect() == db.SQLite {
		if _, err := db.Exec(ctx, "create trigger fail_pending before insert on network_signer_pending_ops begin select raise(abort, 'write failed'); end"); err != nil {
			t.Fatal(err)
		}
		err := store.ReservePendingOp(ctx, netID, 1, 0, controlplane.PendingOp{Incarnation: 1, Seq: 1, OpHash: opHash1, Op: []byte{1}})
		if !errors.Is(err, controlplane.ErrReservationRolledBack) {
			t.Fatalf("expected confirmed rollback: %v", err)
		}
		if _, err := db.Exec(ctx, "drop trigger fail_pending"); err != nil {
			t.Fatal(err)
		}
	}

	// ReservePendingOp persists exact bytes and blocks concurrent reservation and SaveSigner overwrite.
	op1Bytes := []byte{0x01, 0x02, 0x03, 0x04}
	if err := store.ReservePendingOp(ctx, netID, 1, 0, controlplane.PendingOp{
		Incarnation: 1,
		Seq:         1,
		OpHash:      opHash1,
		Op:          op1Bytes,
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("ReservePendingOp: %v", err)
	}

	got, err = store.GetSigner(ctx, netID)
	if err != nil {
		t.Fatalf("GetSigner with pending: %v", err)
	}
	if got.PendingOp == nil || got.PendingOp.Seq != 1 || got.PendingOp.OpHash != opHash1 || !bytes.Equal(got.PendingOp.Op, op1Bytes) {
		t.Fatalf("unexpected pending op: %+v", got.PendingOp)
	}

	if err := store.ReservePendingOp(ctx, netID, 1, 0, controlplane.PendingOp{
		Incarnation: 1,
		Seq:         1,
		OpHash:      opHash2,
		Op:          []byte{0x09},
		CreatedAt:   now,
	}); !errors.Is(err, controlplane.ErrPendingOpExists) {
		t.Fatalf("second ReservePendingOp: got %v, want ErrPendingOpExists", err)
	}

	if err := store.SaveSigner(ctx, controlplane.SignerState{
		NetworkID:           netID,
		KeyID:               keyID,
		KeyRole:             "admin",
		Incarnation:         1,
		EncryptedPrivateKey: sealed,
		AuthorityPeers:      peers,
		UpdatedAt:           now.Add(time.Second),
	}); !errors.Is(err, controlplane.ErrPendingOpExists) {
		t.Fatalf("SaveSigner while pending: got %v, want ErrPendingOpExists", err)
	}

	// CommitPendingOp rejects mismatched hash, then commits matching op.
	if err := store.CommitPendingOp(ctx, netID, 1, 1, opHash2, now.Add(time.Second)); !errors.Is(err, controlplane.ErrChainConflict) {
		t.Fatalf("CommitPendingOp wrong hash: got %v, want ErrChainConflict", err)
	}
	if err := store.CommitPendingOp(ctx, netID, 1, 1, opHash1, now.Add(time.Second)); err != nil {
		t.Fatalf("CommitPendingOp: %v", err)
	}

	got, err = store.GetSigner(ctx, netID)
	if err != nil {
		t.Fatalf("GetSigner after commit: %v", err)
	}
	if got.LastSeq != 1 || got.PrevOpHash != opHash1 || got.PendingOp != nil {
		t.Fatalf("unexpected state after commit: %+v", got)
	}

	// Reserve and ClearPendingOp leaves chain head untouched.
	if err := store.ReservePendingOp(ctx, netID, 1, 1, controlplane.PendingOp{
		Incarnation: 1,
		Seq:         2,
		OpHash:      opHash2,
		Op:          []byte{0x0a},
		CreatedAt:   now.Add(2 * time.Second),
	}); err != nil {
		t.Fatalf("ReservePendingOp seq 2: %v", err)
	}
	if err := store.ClearPendingOp(ctx, netID, 1, 2, opHash2, now.Add(3*time.Second)); err != nil {
		t.Fatalf("ClearPendingOp: %v", err)
	}
	got, err = store.GetSigner(ctx, netID)
	if err != nil {
		t.Fatalf("GetSigner after clear: %v", err)
	}
	if got.LastSeq != 1 || got.PrevOpHash != opHash1 || got.PendingOp != nil {
		t.Fatalf("unexpected state after clear: %+v", got)
	}

	// UpdateChainHead advances monotonically with optimistic expectedLastSeq check.
	if err := store.UpdateChainHead(ctx, netID, 1, 0, 2, opHash2, now.Add(4*time.Second)); !errors.Is(err, controlplane.ErrChainConflict) {
		t.Fatalf("UpdateChainHead stale seq: got %v, want ErrChainConflict", err)
	}
	if err := store.UpdateChainHead(ctx, netID, 1, 1, 2, opHash2, now.Add(4*time.Second)); err != nil {
		t.Fatalf("UpdateChainHead: %v", err)
	}

	// StartNewIncarnation rejects non-increasing incarnation, then resets head and clears pending op.
	if err := store.ReservePendingOp(ctx, netID, 1, 2, controlplane.PendingOp{
		Incarnation: 1,
		Seq:         3,
		OpHash:      strings.Repeat("cc", 32),
		Op:          []byte{0x0b},
		CreatedAt:   now.Add(5 * time.Second),
	}); err != nil {
		t.Fatalf("ReservePendingOp seq 3: %v", err)
	}
	if err := store.StartNewIncarnation(ctx, netID, 1, now.Add(6*time.Second)); !errors.Is(err, controlplane.ErrChainConflict) {
		t.Fatalf("StartNewIncarnation non-increasing: got %v, want ErrChainConflict", err)
	}
	if err := store.StartNewIncarnation(ctx, netID, 2, now.Add(6*time.Second)); err != nil {
		t.Fatalf("StartNewIncarnation: %v", err)
	}
	got, err = store.GetSigner(ctx, netID)
	if err != nil {
		t.Fatalf("GetSigner after new incarnation: %v", err)
	}
	if got.Incarnation != 2 || got.LastSeq != 0 || got.PrevOpHash != "" || got.PendingOp != nil {
		t.Fatalf("unexpected state after new incarnation: %+v", got)
	}

	// ReplaceSigner fails on missing network, pending op, stale expectation, and cursor regression.
	missingNet := strings.Repeat("99", 32)
	if err := store.ReplaceSigner(ctx,
		controlplane.SignerState{NetworkID: missingNet, KeyID: keyID, KeyRole: "service", Incarnation: 1},
		controlplane.SignerState{NetworkID: missingNet, KeyID: otherKeyID, KeyRole: "admin", Incarnation: 1, EncryptedPrivateKey: otherSealed, AuthorityPeers: otherPeers},
	); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("ReplaceSigner missing network: got %v, want ErrNotFound", err)
	}

	if err := store.UpdateChainHead(ctx, netID, 2, 0, 1, opHash1, now.Add(7*time.Second)); err != nil {
		t.Fatalf("UpdateChainHead inc 2: %v", err)
	}
	current, err := store.GetSigner(ctx, netID)
	if err != nil {
		t.Fatalf("GetSigner current: %v", err)
	}

	stalePeers := current
	stalePeers.AuthorityPeers = otherPeers
	if err := store.ReplaceSigner(ctx, stalePeers, controlplane.SignerState{
		NetworkID: netID, KeyID: otherKeyID, KeyRole: "admin", Incarnation: 1,
		EncryptedPrivateKey: otherSealed, AuthorityPeers: otherPeers, UpdatedAt: now.Add(8 * time.Second),
	}); !errors.Is(err, controlplane.ErrChainConflict) {
		t.Fatalf("ReplaceSigner stale peers: got %v, want ErrChainConflict", err)
	}

	staleSeq := current
	staleSeq.LastSeq = 0
	staleSeq.PrevOpHash = ""
	if err := store.ReplaceSigner(ctx, staleSeq, controlplane.SignerState{
		NetworkID: netID, KeyID: otherKeyID, KeyRole: "admin", Incarnation: 1,
		EncryptedPrivateKey: otherSealed, AuthorityPeers: otherPeers, UpdatedAt: now.Add(8 * time.Second),
	}); !errors.Is(err, controlplane.ErrChainConflict) {
		t.Fatalf("ReplaceSigner stale seq: got %v, want ErrChainConflict", err)
	}

	// Refuse cursor regression for the same (key_id, incarnation).
	if err := store.ReplaceSigner(ctx, current, controlplane.SignerState{
		NetworkID: netID, KeyID: current.KeyID, KeyRole: current.KeyRole, Incarnation: current.Incarnation,
		LastSeq: 0, PrevOpHash: "", EncryptedPrivateKey: current.EncryptedPrivateKey, AuthorityPeers: otherPeers,
		UpdatedAt: now.Add(8 * time.Second),
	}); !errors.Is(err, controlplane.ErrChainConflict) {
		t.Fatalf("ReplaceSigner cursor regression: got %v, want ErrChainConflict", err)
	}

	// Refuse rotation while a pending op exists.
	if err := store.ReservePendingOp(ctx, netID, 2, 1, controlplane.PendingOp{
		Incarnation: 2, Seq: 2, OpHash: opHash2, Op: []byte{0x0c}, CreatedAt: now.Add(8 * time.Second),
	}); err != nil {
		t.Fatalf("ReservePendingOp before replace: %v", err)
	}
	if err := store.ReplaceSigner(ctx, current, controlplane.SignerState{
		NetworkID: netID, KeyID: otherKeyID, KeyRole: "admin", Incarnation: 1,
		EncryptedPrivateKey: otherSealed, AuthorityPeers: otherPeers, UpdatedAt: now.Add(9 * time.Second),
	}); !errors.Is(err, controlplane.ErrPendingOpExists) {
		t.Fatalf("ReplaceSigner while pending: got %v, want ErrPendingOpExists", err)
	}
	if err := store.ClearPendingOp(ctx, netID, 2, 2, opHash2, now.Add(9*time.Second)); err != nil {
		t.Fatalf("ClearPendingOp before replace: %v", err)
	}

	// Matching expectation atomically rotates key, role, peers, and cursor.
	if err := store.ReplaceSigner(ctx, current, controlplane.SignerState{
		NetworkID: netID, KeyID: otherKeyID, KeyRole: "admin", Incarnation: 1,
		EncryptedPrivateKey: otherSealed, AuthorityPeers: otherPeers, UpdatedAt: now.Add(10 * time.Second),
	}); err != nil {
		t.Fatalf("ReplaceSigner valid rotation: %v", err)
	}
	rotated, err := store.GetSigner(ctx, netID)
	if err != nil {
		t.Fatalf("GetSigner after rotate: %v", err)
	}
	if rotated.KeyID != otherKeyID || rotated.KeyRole != "admin" || rotated.Incarnation != 1 ||
		rotated.LastSeq != 0 || rotated.PrevOpHash != "" || !bytes.Equal(rotated.EncryptedPrivateKey, otherSealed) ||
		len(rotated.AuthorityPeers) != 1 || rotated.AuthorityPeers[0].URL != otherPeers[0].URL {
		t.Fatalf("unexpected state after rotate: %+v", rotated)
	}
}
