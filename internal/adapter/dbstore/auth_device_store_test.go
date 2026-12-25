package dbstore_test

import (
	"context"
	"errors"
	"strings"
	gosync "sync"
	"testing"
	"time"

	"meshvpn.local/admin-api/internal/adapter/dbstore"
	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/testenv"
)

func TestAuthStoreDeviceLifecycle(t *testing.T) {
	dbURL, _ := testenv.NewIsolatedDB(t, "auth_devices")
	ctx, _ := openSharedDBInstance(t, dbURL, true)
	store := dbstore.AuthStore{}
	now := time.Unix(1_700_000_000, 0).UTC()

	var ops [2]auth.Operator
	for i, handle := range []string{"alice", "bob"} {
		ops[i] = auth.Operator{Handle: handle, Role: authz.RoleOwner, PasswordHash: "x", CreatedAt: now, UpdatedAt: now}
		if err := store.CreateOperator(ctx, &ops[i]); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := store.FindDeviceByTokenHash(ctx, strings.Repeat("0", 64)); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing device: got %v, want ErrNotFound", err)
	}

	devs := make([]auth.Device, 3)
	owners := []int64{ops[0].ID, ops[0].ID, ops[1].ID}
	for i := range devs {
		devs[i] = auth.Device{
			OperatorID: owners[i],
			TokenHash:  strings.Repeat(string(rune('a'+i)), 64),
			ExpiresAt:  now.Add(24 * time.Hour),
			CreatedAt:  now,
		}
		if err := store.CreateDevice(ctx, &devs[i]); err != nil {
			t.Fatal(err)
		}
		if devs[i].ID == 0 {
			t.Fatal("device ID not populated")
		}
	}
	if err := store.CreateDevice(ctx, &auth.Device{OperatorID: ops[0].ID, TokenHash: devs[0].TokenHash, ExpiresAt: now, CreatedAt: now}); err == nil {
		t.Fatal("duplicate token hash accepted")
	}

	got, err := store.FindDeviceByTokenHash(ctx, devs[0].TokenHash)
	if err != nil || got.OperatorID != ops[0].ID || got.RevokedAt != nil || !got.ExpiresAt.Equal(devs[0].ExpiresAt) {
		t.Fatalf("find: %+v, %v", got, err)
	}

	used := now.Add(time.Hour)
	if err := store.TouchDevice(ctx, devs[0].ID, used); err != nil {
		t.Fatal(err)
	}
	got, _ = store.FindDeviceByTokenHash(ctx, devs[0].TokenHash)
	if got.LastUsedAt == nil || !got.LastUsedAt.Equal(used) {
		t.Fatalf("last_used_at = %v", got.LastUsedAt)
	}

	if err := store.RevokeOperatorDevices(ctx, ops[0].ID, used); err != nil {
		t.Fatal(err)
	}
	for i, wantRevoked := range []bool{true, true, false} {
		d, _ := store.FindDeviceByTokenHash(ctx, devs[i].TokenHash)
		if (d.RevokedAt != nil) != wantRevoked {
			t.Fatalf("device %d revoked=%v, want %v", i, d.RevokedAt != nil, wantRevoked)
		}
	}

	// Pruning drops revoked and expired rows and keeps the most recently used.
	live := func(hashChar string, expires time.Time, used *time.Time) auth.Device {
		d := auth.Device{
			OperatorID: ops[0].ID, TokenHash: strings.Repeat(hashChar, 64),
			ExpiresAt: expires, LastUsedAt: used, CreatedAt: now,
		}
		if err := store.CreateDevice(ctx, &d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	recent := now.Add(2 * time.Hour)
	inUse := live("k", now.Add(48*time.Hour), &recent)
	idle := live("l", now.Add(48*time.Hour), nil)
	expired := live("m", now.Add(time.Minute), &recent)
	fresh := live("n", now.Add(48*time.Hour), &used)
	if err := store.PruneOperatorDevices(ctx, ops[0].ID, used, 2); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]struct {
		hash string
		kept bool
	}{
		"revoked": {devs[0].TokenHash, false},
		"expired": {expired.TokenHash, false},
		"idle":    {idle.TokenHash, false},
		"in use":  {inUse.TokenHash, true},
		"fresh":   {fresh.TokenHash, true},
		"foreign": {devs[2].TokenHash, true},
	} {
		_, err := store.FindDeviceByTokenHash(ctx, want.hash)
		if (err == nil) != want.kept {
			t.Fatalf("%s device: kept=%v, want %v (%v)", name, err == nil, want.kept, err)
		}
	}
}

func TestAuthStoreLockOperator(t *testing.T) {
	dbURL, _ := testenv.NewIsolatedDB(t, "auth_lock")
	ctx, _ := openSharedDBInstance(t, dbURL, true)
	store := dbstore.AuthStore{}
	now := time.Unix(1_700_000_000, 0).UTC()
	op := auth.Operator{Handle: "alice", Role: authz.RoleOwner, PasswordHash: "x", CreatedAt: now, UpdatedAt: now}
	if err := store.CreateOperator(ctx, &op); err != nil {
		t.Fatal(err)
	}
	err := dbstore.TxRunner{}.InTx(ctx, func(txCtx context.Context) error {
		got, err := store.LockOperator(txCtx, op.ID)
		if err != nil || got.PasswordHash != "x" || got.DisabledAt != nil {
			t.Fatalf("lock: %+v, %v", got, err)
		}
		if _, err := store.LockOperator(txCtx, op.ID+1); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("missing operator: got %v, want ErrNotFound", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAuthStoreConcurrentLockOperatorAcrossInstances(t *testing.T) {
	dbURL, _ := testenv.NewIsolatedDB(t, "auth_lock_conc")
	ctxA, _ := openSharedDBInstance(t, dbURL, true)
	ctxB, _ := openSharedDBInstance(t, dbURL, false)

	store := dbstore.AuthStore{}
	now := time.Unix(1_700_000_000, 0).UTC()
	op := auth.Operator{Handle: "alice-lock", Role: authz.RoleOwner, PasswordHash: "v1", CreatedAt: now, UpdatedAt: now}
	if err := store.CreateOperator(ctxA, &op); err != nil {
		t.Fatal(err)
	}

	lockedA := make(chan struct{})
	releaseA := make(chan struct{})
	errA := make(chan error, 1)
	go func() {
		errA <- dbstore.TxRunner{}.InTx(ctxA, func(txCtx context.Context) error {
			if _, err := store.LockOperator(txCtx, op.ID); err != nil {
				return err
			}
			close(lockedA)
			<-releaseA
			return store.UpdateOperatorPasswordHash(txCtx, op.ID, "v2", now.Add(time.Second))
		})
	}()
	<-lockedA

	type resB struct {
		hash string
		err  error
	}
	outB := make(chan resB, 1)
	var wg gosync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var hash string
		err := dbstore.TxRunner{}.InTx(ctxB, func(txCtx context.Context) error {
			got, err := store.LockOperator(txCtx, op.ID)
			if err != nil {
				return err
			}
			hash = got.PasswordHash
			return nil
		})
		outB <- resB{hash: hash, err: err}
	}()

	time.Sleep(50 * time.Millisecond)
	close(releaseA)
	if err := <-errA; err != nil {
		t.Fatalf("tx A failed: %v", err)
	}
	wg.Wait()
	gotB := <-outB
	if gotB.err != nil {
		t.Fatalf("tx B failed: %v", gotB.err)
	}
	if gotB.hash != "v2" {
		t.Fatalf("tx B saw hash=%q, want v2 after lock release", gotB.hash)
	}
}
