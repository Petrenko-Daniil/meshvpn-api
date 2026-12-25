package dbstore_test

import (
	"errors"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"

	"meshvpn.local/admin-api/database/migrations"
	"meshvpn.local/admin-api/internal/adapter/dbstore"
	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/users"
)

func TestUsersStoreLifecycleAndSlotReservation(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{
		Drivers:    []db.Driver{sqlite.Driver},
		Migrations: migrations.All,
	}, laraveltest.Env(map[string]string{
		"APP_ENV":              "testing",
		"DATABASE_URL":         "sqlite::memory:",
		"CACHE_STORE":          "memory",
		"QUEUE_CONNECTION":     "sync",
		"BROADCAST_CONNECTION": "discard",
		"OTEL_SDK_DISABLED":    "true",
	}), laraveltest.RefreshDatabase)

	ctx := client.Context()
	now := time.Now().UTC()
	netID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if _, err := db.Table("networks").InsertGetID(ctx, db.Values{
		"id":             netID,
		"name":           "users-store-net",
		"authority_node": "192.0.2.10:8443",
		"peers_count":    1,
		"region":         "eu-central",
		"created_at":     now,
		"updated_at":     now,
	}); err != nil {
		t.Fatal(err)
	}

	store := dbstore.UsersStore{}
	u1 := users.User{
		ID:          "11111111111111111111111111111111",
		DisplayName: "alice",
		Status:      users.UserStatusActive,
		CredGen:     0,
		Groups:      []string{},
		Tags:        []string{"team:core"},
		UpdatedAt:   now.UnixMilli(),
	}
	u2 := users.User{
		ID:          "22222222222222222222222222222222",
		DisplayName: "bob",
		Status:      users.UserStatusSuspended,
		CredGen:     1,
		Groups:      []string{},
		Tags:        []string{},
		UpdatedAt:   now.UnixMilli() + 10,
	}
	if err := store.SaveUser(ctx, netID, u1); err != nil {
		t.Fatalf("SaveUser u1: %v", err)
	}
	if err := store.SaveUser(ctx, netID, u2); err != nil {
		t.Fatalf("SaveUser u2: %v", err)
	}
	// Duplicate user fails with ErrConflict.
	if err := store.SaveUser(ctx, netID, u1); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("duplicate SaveUser: got %v, want ErrConflict", err)
	}

	all, err := store.ListUsers(ctx, netID, "")
	if err != nil || len(all) != 2 {
		t.Fatalf("ListUsers all: len=%d err=%v", len(all), err)
	}
	suspended, err := store.ListUsers(ctx, netID, users.UserStatusSuspended)
	if err != nil || len(suspended) != 1 || suspended[0].ID != u2.ID {
		t.Fatalf("ListUsers suspended: %+v err=%v", suspended, err)
	}

	// Reserve two slots concurrently/sequentially -> slot 0, then slot 1.
	r0, err := store.ReserveDeviceSlot(ctx, netID, u1.ID, "d1111111111111111111111111111111", now.UnixMilli())
	if err != nil || r0.Slot != 0 {
		t.Fatalf("ReserveDeviceSlot 0: %+v err=%v", r0, err)
	}
	r1, err := store.ReserveDeviceSlot(ctx, netID, u1.ID, "d2222222222222222222222222222222", now.UnixMilli()+1)
	if err != nil || r1.Slot != 1 {
		t.Fatalf("ReserveDeviceSlot 1: %+v err=%v", r1, err)
	}
	// Release r1 and confirm next reservation reuses slot 1.
	if err := store.ReleaseDeviceSlotReservation(ctx, netID, r1.DeviceID); err != nil {
		t.Fatalf("ReleaseDeviceSlotReservation: %v", err)
	}
	boxKey := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if err := store.CommitDeviceSlot(ctx, netID, users.Device{
		ID:        r0.DeviceID,
		UserID:    u1.ID,
		Kind:      users.DeviceKindLinux,
		Label:     "laptop",
		BoxKey:    &boxKey,
		Slot:      r0.Slot,
		SlotGen:   0,
		Manual:    false,
		UpdatedAt: now.UnixMilli() + 2,
	}); err != nil {
		t.Fatalf("CommitDeviceSlot 0: %v", err)
	}
	r1Again, err := store.ReserveDeviceSlot(ctx, netID, u1.ID, "d3333333333333333333333333333333", now.UnixMilli()+3)
	if err != nil || r1Again.Slot != 1 {
		t.Fatalf("ReserveDeviceSlot 1 again: %+v err=%v", r1Again, err)
	}
	if err := store.CommitDeviceSlot(ctx, netID, users.Device{
		ID:        r1Again.DeviceID,
		UserID:    u1.ID,
		Kind:      users.DeviceKindAndroid,
		Label:     "manual-phone",
		Slot:      r1Again.Slot,
		SlotGen:   0,
		Manual:    true,
		UpdatedAt: now.UnixMilli() + 4,
	}); err != nil {
		t.Fatalf("CommitDeviceSlot 1: %v", err)
	}

	devs, err := store.ListDevices(ctx, netID, u1.ID)
	if err != nil || len(devs) != 2 || devs[0].Slot != 0 || devs[1].Slot != 1 {
		t.Fatalf("ListDevices: %+v err=%v", devs, err)
	}

	// Revoke device once succeeds, second time returns ErrConflict.
	opHash := "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	if err := store.MarkDeviceRevoked(ctx, netID, r0.DeviceID, opHash, now.UnixMilli()+5); err != nil {
		t.Fatalf("MarkDeviceRevoked: %v", err)
	}
	if err := store.MarkDeviceRevoked(ctx, netID, r0.DeviceID, opHash, now.UnixMilli()+6); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("second MarkDeviceRevoked: got %v, want ErrConflict", err)
	}

	// Revoke user prevents further updates and slot reservations.
	if err := store.MarkUserRevoked(ctx, netID, u1.ID, opHash, now.UnixMilli()+7); err != nil {
		t.Fatalf("MarkUserRevoked: %v", err)
	}
	if err := store.UpdateUser(ctx, netID, u1); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("UpdateUser after revoke: got %v, want ErrConflict", err)
	}
	if _, err := store.ReserveDeviceSlot(ctx, netID, u1.ID, "d4444444444444444444444444444444", now.UnixMilli()+8); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("ReserveDeviceSlot on revoked user: got %v, want ErrConflict", err)
	}
}
