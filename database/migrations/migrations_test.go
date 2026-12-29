package migrations_test

import (
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/schema"

	"meshvpn.local/admin-api/database/migrations"
	"meshvpn.local/admin-api/internal/testenv"
)

func TestMigrationsRunAndAuditLogsAreAppendOnly(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{
		Drivers:    testenv.Drivers(),
		Migrations: migrations.All,
	}, laraveltest.Env(testenv.AppEnv(nil)), laraveltest.RefreshDatabase)

	ctx := client.Context()
	now := time.Now().UTC()

	if _, err := db.Exec(ctx,
		"insert into audit_logs (occurred_at, actor_handle, action, outcome, details_json) values (?, ?, ?, ?, ?)",
		now, "op-admin", "test.event", "success", "{}",
	); err != nil {
		t.Fatalf("insert audit_log failed: %v", err)
	}

	if _, err := db.Exec(ctx, "update audit_logs set outcome = ? where actor_handle = ?", "failure", "op-admin"); err == nil {
		t.Fatal("expected UPDATE on audit_logs to fail, but it succeeded")
	}

	if _, err := db.Exec(ctx, "delete from audit_logs where actor_handle = ?", "op-admin"); err == nil {
		t.Fatal("expected DELETE on audit_logs to fail, but it succeeded")
	}

	netID := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	keyID := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	opHash := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	sealed := make([]byte, 61)

	if _, err := db.Exec(ctx,
		`insert into network_signers (network_id, key_id, key_role, incarnation, last_seq, prev_op_hash, encrypted_private_key, authority_peers_json, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, keyID, "service", 1, 0, "", sealed, "[]", now, now,
	); err != nil {
		t.Fatalf("insert valid network_signer failed: %v", err)
	}

	if _, err := db.Exec(ctx,
		"update network_signers set last_seq = ?, prev_op_hash = ?, updated_at = ? where network_id = ? and incarnation = ? and last_seq = ?",
		1, opHash, now, netID, 1, 0,
	); err != nil {
		t.Fatalf("advance network_signer chain head failed: %v", err)
	}

	// Root and recovery keys must be rejected by the CHECK constraint.
	for _, role := range []string{"root", "recovery", "session"} {
		badNet := role + "0000000000000000000000000000000000000000000000000000000000000"
		if _, err := db.Exec(ctx,
			`insert into network_signers (network_id, key_id, key_role, incarnation, last_seq, prev_op_hash, encrypted_private_key, authority_peers_json, created_at, updated_at)
			 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			badNet[:64], keyID, role, 1, 0, "", sealed, "[]", now, now,
		); err == nil {
			t.Fatalf("expected role %q to be rejected by network_signers CHECK constraint", role)
		}
	}

	// Incarnation < 1 must be rejected.
	if _, err := db.Exec(ctx,
		`insert into network_signers (network_id, key_id, key_role, incarnation, last_seq, prev_op_hash, encrypted_private_key, authority_peers_json, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"1111111111111111111111111111111111111111111111111111111111111111", keyID, "admin", 0, 0, "", sealed, "[]", now, now,
	); err == nil {
		t.Fatal("expected incarnation 0 to be rejected")
	}

	// Inconsistent (last_seq, prev_op_hash) must be rejected.
	if _, err := db.Exec(ctx,
		`insert into network_signers (network_id, key_id, key_role, incarnation, last_seq, prev_op_hash, encrypted_private_key, authority_peers_json, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"2222222222222222222222222222222222222222222222222222222222222222", keyID, "admin", 1, 1, "", sealed, "[]", now, now,
	); err == nil {
		t.Fatal("expected last_seq=1 with empty prev_op_hash to be rejected")
	}
	if _, err := db.Exec(ctx,
		`insert into network_signers (network_id, key_id, key_role, incarnation, last_seq, prev_op_hash, encrypted_private_key, authority_peers_json, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"3333333333333333333333333333333333333333333333333333333333333333", keyID, "admin", 1, 0, opHash, sealed, "[]", now, now,
	); err == nil {
		t.Fatal("expected last_seq=0 with non-empty prev_op_hash to be rejected")
	}

	// Seat lease reservation uniqueness and seat_leases partial unique index.
	if err := db.Table("networks").Insert(ctx, db.Values{
		"id":             netID,
		"name":           "mig-net",
		"authority_node": "192.0.2.10:8443",
		"peers_count":    1,
		"region":         "eu-central",
		"created_at":     now,
		"updated_at":     now,
	}); err != nil {
		t.Fatalf("insert network failed: %v", err)
	}
	resID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	holderID := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if _, err := db.Exec(ctx,
		`insert into seat_lease_reservations (network_id, resource_id, seat_idx, lease_epoch, seat_id, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?)`,
		netID, resID, 0, 1, "1111111111111111111111111111111111111111111111111111111111111111", now, now,
	); err != nil {
		t.Fatalf("insert valid seat_lease_reservation failed: %v", err)
	}
	if _, err := db.Exec(ctx,
		`insert into seat_lease_reservations (network_id, resource_id, seat_idx, lease_epoch, seat_id, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?)`,
		netID, resID, 0, 2, "2222222222222222222222222222222222222222222222222222222222222222", now, now,
	); err == nil {
		t.Fatal("expected duplicate seat_lease_reservation for same seat_idx to fail")
	}

	if _, err := db.Exec(ctx,
		`insert into seat_leases (network_id, resource_id, seat_id, seat_idx, lease_epoch, holder_kind, holder_id, state, source_gen, op_hash, updated_at_ms, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, resID, "3333333333333333333333333333333333333333333333333333333333333333", 0, 1, "node", holderID, "released", 0, opHash, 1, now, now,
	); err != nil {
		t.Fatalf("insert released seat lease epoch 1 failed: %v", err)
	}
	if _, err := db.Exec(ctx,
		`insert into seat_leases (network_id, resource_id, seat_id, seat_idx, lease_epoch, holder_kind, holder_id, state, source_gen, op_hash, updated_at_ms, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, resID, "4444444444444444444444444444444444444444444444444444444444444444", 0, 2, "node", holderID, "released", 0, opHash, 2, now, now,
	); err != nil {
		t.Fatalf("insert released seat lease epoch 2 failed: %v", err)
	}
	if _, err := db.Exec(ctx,
		`insert into seat_leases (network_id, resource_id, seat_id, seat_idx, lease_epoch, holder_kind, holder_id, state, source_gen, op_hash, updated_at_ms, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, resID, "5555555555555555555555555555555555555555555555555555555555555555", 0, 3, "node", holderID, "active", 0, opHash, 3, now, now,
	); err != nil {
		t.Fatalf("insert active seat lease epoch 3 failed: %v", err)
	}
	if _, err := db.Exec(ctx,
		`insert into seat_leases (network_id, resource_id, seat_id, seat_idx, lease_epoch, holder_kind, holder_id, state, source_gen, op_hash, updated_at_ms, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, resID, "6666666666666666666666666666666666666666666666666666666666666666", 0, 4, "node", holderID, "draining", 0, opHash, 4, now, now,
	); err == nil {
		t.Fatal("expected second active/draining seat lease for same seat_idx to fail")
	}

	// network_signer_pending_ops enforces uniqueness, bounds, and hash length.
	if _, err := db.Exec(ctx,
		`insert into network_signer_pending_ops (network_id, incarnation, seq, op_hash, op_bytes, created_at)
		 values (?, ?, ?, ?, ?, ?)`,
		netID, 1, 2, opHash, []byte{0xa0}, now,
	); err != nil {
		t.Fatalf("insert valid network_signer_pending_ops failed: %v", err)
	}
	if _, err := db.Exec(ctx,
		`insert into network_signer_pending_ops (network_id, incarnation, seq, op_hash, op_bytes, created_at)
		 values (?, ?, ?, ?, ?, ?)`,
		netID, 1, 3, opHash, []byte{0xa1}, now,
	); err == nil {
		t.Fatal("expected duplicate pending op for same network_id to fail")
	}
	if _, err := db.Exec(ctx, "delete from network_signers where network_id = ?", netID); err != nil {
		t.Fatalf("delete network_signers failed: %v", err)
	}
	type cntRow struct {
		Cnt int `db:"cnt"`
	}
	remaining, err := db.SelectOne[cntRow](ctx, "select count(*) as cnt from network_signer_pending_ops where network_id = ?", netID)
	if err != nil {
		t.Fatalf("count pending ops after cascade delete: %v", err)
	}
	if remaining.Cnt != 0 {
		t.Fatalf("expected cascade delete of pending op, got %d remaining", remaining.Cnt)
	}

	// users, devices, and device_slot_reservations CHECK & UNIQUE constraints.
	userID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	dev1 := "11111111111111111111111111111111"
	dev2 := "22222222222222222222222222222222"
	boxKey := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

	if _, err := db.Exec(ctx,
		`insert into users (network_id, user_id, display_name, status, cred_gen, groups_json, tags_json, revoked, creator_key, id_nonce, create_op_hash, op_hash, updated_at_ms, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, userID, "alice", "active", 0, "[]", "[]", false, "", "", "", "", 1, now, now,
	); err != nil {
		t.Fatalf("insert valid user failed: %v", err)
	}
	if _, err := db.Exec(ctx,
		`insert into users (network_id, user_id, display_name, status, cred_gen, groups_json, tags_json, revoked, creator_key, id_nonce, create_op_hash, op_hash, updated_at_ms, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "bad-status", "deleted", 0, "[]", "[]", false, "", "", "", "", 1, now, now,
	); err == nil {
		t.Fatal("expected invalid user status to be rejected")
	}
	if _, err := db.Exec(ctx,
		`insert into users (network_id, user_id, display_name, status, cred_gen, groups_json, tags_json, revoked, creator_key, id_nonce, create_op_hash, op_hash, updated_at_ms, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, "cccccccccccccccccccccccccccccccc", "half-creator", "active", 0, "[]", "[]", false, keyID, "", "", "", 1, now, now,
	); err == nil {
		t.Fatal("expected unpaired creator_key without id_nonce to be rejected")
	}

	// Native device requires 64-hex box_key; manual device requires NULL box_key.
	if _, err := db.Exec(ctx,
		`insert into devices (network_id, device_id, user_id, kind, label, box_key, slot, slot_gen, manual, revoked, creator_key, id_nonce, op_hash, updated_at_ms, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, dev1, userID, "linux", "laptop", boxKey, 0, 0, false, false, "", "", "", 1, now, now,
	); err != nil {
		t.Fatalf("insert valid native device failed: %v", err)
	}
	if _, err := db.Exec(ctx,
		`insert into devices (network_id, device_id, user_id, kind, label, box_key, slot, slot_gen, manual, revoked, creator_key, id_nonce, op_hash, updated_at_ms, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, dev2, userID, "android", "manual-phone", nil, 1, 0, true, false, "", "", "", 2, now, now,
	); err != nil {
		t.Fatalf("insert valid manual device failed: %v", err)
	}
	// Native device without box_key rejected.
	if _, err := db.Exec(ctx,
		`insert into devices (network_id, device_id, user_id, kind, label, box_key, slot, slot_gen, manual, revoked, creator_key, id_nonce, op_hash, updated_at_ms, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, "33333333333333333333333333333333", userID, "linux", "no-key", nil, 2, 0, false, false, "", "", "", 3, now, now,
	); err == nil {
		t.Fatal("expected native device without box_key to be rejected")
	}
	// Manual device with box_key rejected.
	if _, err := db.Exec(ctx,
		`insert into devices (network_id, device_id, user_id, kind, label, box_key, slot, slot_gen, manual, revoked, creator_key, id_nonce, op_hash, updated_at_ms, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, "44444444444444444444444444444444", userID, "linux", "manual-with-key", boxKey, 3, 0, true, false, "", "", "", 4, now, now,
	); err == nil {
		t.Fatal("expected manual device with box_key to be rejected")
	}
	// Duplicate slot for same user rejected.
	if _, err := db.Exec(ctx,
		`insert into devices (network_id, device_id, user_id, kind, label, box_key, slot, slot_gen, manual, revoked, creator_key, id_nonce, op_hash, updated_at_ms, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, "55555555555555555555555555555555", userID, "windows", "dup-slot", boxKey, 0, 0, false, false, "", "", "", 5, now, now,
	); err == nil {
		t.Fatal("expected duplicate device slot for same user to be rejected")
	}

	// entity_mutation_reservations UNIQUE and CHECK constraints.
	if _, err := db.Exec(ctx,
		`insert into entity_mutation_reservations (network_id, entity_type, entity_id, action, expected_op_hash, expected_op_time, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, "user", userID, "update", "", 0, now, now,
	); err != nil {
		t.Fatalf("insert valid entity_mutation_reservation failed: %v", err)
	}
	if _, err := db.Exec(ctx,
		`insert into entity_mutation_reservations (network_id, entity_type, entity_id, action, expected_op_hash, expected_op_time, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, "user", userID, "revoke", "", 0, now, now,
	); err == nil {
		t.Fatal("expected duplicate entity_mutation_reservation for same user to be rejected")
	}
	if _, err := db.Exec(ctx,
		`insert into entity_mutation_reservations (network_id, entity_type, entity_id, action, expected_op_hash, expected_op_time, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, "invalid", userID, "update", "", 0, now, now,
	); err == nil {
		t.Fatal("expected invalid entity_type to be rejected")
	}
	if _, err := db.Exec(ctx,
		`insert into entity_mutation_reservations (network_id, entity_type, entity_id, action, expected_op_hash, expected_op_time, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, "device", dev1, "invalid", "", 0, now, now,
	); err == nil {
		t.Fatal("expected invalid mutation action to be rejected")
	}
	if _, err := db.Exec(ctx,
		`insert into entity_mutation_reservations (network_id, entity_type, entity_id, action, expected_op_hash, expected_op_time, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, "device", dev1, "tombstone", "", -1, now, now,
	); err == nil {
		t.Fatal("expected negative expected_op_time to be rejected")
	}
	if _, err := db.Exec(ctx,
		`insert into entity_mutation_reservations (network_id, entity_type, entity_id, action, state, expected_op_hash, expected_op_time, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, "device", dev1, "tombstone", "bogus", "", 0, now, now,
	); err == nil {
		t.Fatal("expected invalid reservation state to be rejected")
	}
	if _, err := db.Exec(ctx,
		`insert into entity_mutation_reservations (network_id, entity_type, entity_id, action, expected_op_hash, expected_op_time, pending_op_time, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, "device", dev1, "tombstone", "", 0, -1, now, now,
	); err == nil {
		t.Fatal("expected negative pending_op_time to be rejected")
	}
	if _, err := db.Exec(ctx,
		`insert into entity_mutation_reservations (network_id, entity_type, entity_id, action, expected_op_hash, expected_op_time, pending_updated_at_ms, created_at, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		netID, "device", dev1, "tombstone", "", 0, -1, now, now,
	); err == nil {
		t.Fatal("expected negative pending_updated_at_ms to be rejected")
	}
	// oplog_projection_watermarks and oplog_projection_watermark_ops constraints + cascade.
	if _, err := db.Exec(ctx,
		`insert into oplog_projection_watermarks (network_id, chain_head, ops_digest, op_count, max_hlc, authors_json, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?)`,
		netID, opHash, opHash, 1, 10, "[]", now,
	); err != nil {
		t.Fatalf("insert valid oplog_projection_watermark failed: %v", err)
	}
	if _, err := db.Exec(ctx,
		`insert into oplog_projection_watermarks (network_id, chain_head, ops_digest, op_count, max_hlc, authors_json, updated_at)
		 values (?, ?, ?, ?, ?, ?, ?)`,
		netID, opHash, "short", 1, 10, "[]", now,
	); err == nil {
		t.Fatal("expected short ops_digest to be rejected")
	}
	if _, err := db.Exec(ctx,
		`insert into oplog_projection_watermark_ops (network_id, op_hash) values (?, ?)`,
		netID, opHash,
	); err != nil {
		t.Fatalf("insert valid watermark op hash failed: %v", err)
	}
	if _, err := db.Exec(ctx,
		`insert into oplog_projection_watermark_ops (network_id, op_hash) values (?, ?)`,
		netID, opHash,
	); err == nil {
		t.Fatal("expected duplicate watermark op hash to be rejected")
	}
	if _, err := db.Exec(ctx, "delete from oplog_projection_watermarks where network_id = ?", netID); err != nil {
		t.Fatalf("delete watermark failed: %v", err)
	}
	wmOpsLeft, err := db.SelectOne[cntRow](ctx, "select count(*) as cnt from oplog_projection_watermark_ops where network_id = ?", netID)
	if err != nil {
		t.Fatalf("count watermark ops after cascade delete: %v", err)
	}
	if wmOpsLeft.Cnt != 0 {
		t.Fatalf("expected cascade delete of watermark ops, got %d remaining", wmOpsLeft.Cnt)
	}

	// servers monitoring columns added by migration 000016 exist with safe defaults.
	for _, col := range []string{
		"freshness",
		"last_contact_at",
		"stale",
		"stale_since",
		"consecutive_failures",
		"first_failure_at",
		"traffic_status",
		"authority_health_json",
		"poll_managed",
	} {
		has, err := schema.HasColumn(ctx, "servers", col)
		if err != nil || !has {
			t.Fatalf("expected servers.%s to exist: ok=%v err=%v", col, has, err)
		}
	}
}

func TestMigrationsFromScratchAndRerun(t *testing.T) {
	dbURL, drivers := testenv.NewIsolatedDB(t, "mig_fresh")
	conn, err := db.Open(db.Config{URL: dbURL}, drivers...)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	ctx := t.Context()
	migrator := db.Migrator{DB: conn, Migrations: migrations.All}
	ran, err := migrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("initial migrate from scratch: %v", err)
	}
	if ran != len(migrations.All) {
		t.Fatalf("initial migrate ran %d migrations, want %d", ran, len(migrations.All))
	}

	ranAgain, err := migrator.Migrate(ctx)
	if err != nil {
		t.Fatalf("second migrate run: %v", err)
	}
	if ranAgain != 0 {
		t.Fatalf("second migrate ran %d migrations, want 0", ranAgain)
	}

	dbCtx := conn.Context(ctx)
	if ok, err := schema.HasUnique(dbCtx, "idempotency_keys", "actor_operator_id", "method", "path", "idempotency_key"); err != nil || !ok {
		t.Fatalf("missing idempotency uniqueness: %v", err)
	}
	if conn.Dialect() == db.Postgres {
		if ok, err := schema.HasUnique(dbCtx, "idempotency_keys", "idempotency_actor_request_unique"); err != nil || !ok {
			t.Fatalf("unexpected idempotency constraint name: %v", err)
		}
	}
	for _, tbl := range []string{
		"operators",
		"networks",
		"operator_sessions",
		"operator_network_grants",
		"servers",
		"audit_logs",
		"network_signers",
		"resources",
		"seat_leases",
		"seat_lease_reservations",
		"network_signer_pending_ops",
		"operator_devices",
		"users",
		"devices",
		"device_slot_reservations",
		"entity_mutation_reservations",
		"oplog_projection_watermarks",
		"oplog_projection_watermark_ops",
		"operator_realtime_leases",
	} {
		has, err := schema.HasTable(dbCtx, tbl)
		if err != nil || !has {
			t.Fatalf("expected table %s to exist: ok=%v err=%v", tbl, has, err)
		}
	}
}

func TestMigration000014RetrySafeAfterMidwayFailure(t *testing.T) {
	const targetName = "0001_01_01_000014_add_user_device_mutation_reservations"

	var before14 []db.Migration
	var mig14 db.Migration
	found := false
	for _, m := range migrations.All {
		if m.Name == targetName {
			mig14 = m
			found = true
			break
		}
		before14 = append(before14, m)
	}
	if !found {
		t.Fatalf("migration %s not found in migrations.All", targetName)
	}

	requiredResvCols := []string{
		"state",
		"pending_op_hash",
		"pending_op_time",
		"pending_author_key",
		"pending_updated_at_ms",
		"pending_state_json",
	}

	cases := []struct {
		name  string
		setup func(t *testing.T, conn *db.DB)
	}{
		{
			name: "failed after altering users",
			setup: func(t *testing.T, conn *db.DB) {
				t.Helper()
				if err := schema.Alter(conn.Context(t.Context()), "users", func(table *schema.Blueprint) {
					table.BigInteger("op_time").Default(0)
				}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "failed after altering users and devices",
			setup: func(t *testing.T, conn *db.DB) {
				t.Helper()
				ctx := conn.Context(t.Context())
				if err := schema.Alter(ctx, "users", func(table *schema.Blueprint) {
					table.BigInteger("op_time").Default(0)
				}); err != nil {
					t.Fatal(err)
				}
				if err := schema.Alter(ctx, "devices", func(table *schema.Blueprint) {
					table.BigInteger("op_time").Default(0)
				}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "failed after creating earlier reservation table without pending columns",
			setup: func(t *testing.T, conn *db.DB) {
				t.Helper()
				ctx := conn.Context(t.Context())
				if err := schema.Alter(ctx, "users", func(table *schema.Blueprint) {
					table.BigInteger("op_time").Default(0)
				}); err != nil {
					t.Fatal(err)
				}
				if err := schema.Alter(ctx, "devices", func(table *schema.Blueprint) {
					table.BigInteger("op_time").Default(0)
				}); err != nil {
					t.Fatal(err)
				}
				if err := schema.Create(ctx, "entity_mutation_reservations", func(table *schema.Blueprint) {
					table.ID()
					table.String("network_id").Length(128)
					table.String("entity_type").Length(16)
					table.String("entity_id").Length(64)
					table.String("action").Length(16)
					table.String("expected_op_hash").Length(64).Default("")
					table.BigInteger("expected_op_time").Default(0)
					table.TimestampTZ("created_at")
					table.TimestampTZ("updated_at")
				}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "failed after full DDL before recording migration row",
			setup: func(t *testing.T, conn *db.DB) {
				t.Helper()
				if err := mig14.Run(conn.Context(t.Context())); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dbURL, drivers := testenv.NewIsolatedDB(t, "mig14")
			conn, err := db.Open(db.Config{URL: dbURL}, drivers...)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()

			ctx := t.Context()
			if _, err := (db.Migrator{DB: conn, Migrations: before14}).Migrate(ctx); err != nil {
				t.Fatalf("migrate 0..13: %v", err)
			}
			tc.setup(t, conn)

			// Retry full migration set including 000014 and any subsequent migrations.
			ran, err := (db.Migrator{DB: conn, Migrations: migrations.All}).Migrate(ctx)
			if err != nil {
				t.Fatalf("retry migration 000014: %v", err)
			}
			wantRan := len(migrations.All) - len(before14)
			if ran != wantRan {
				t.Fatalf("expected %d migrations applied on retry, got %d", wantRan, ran)
			}

			// Re-running migration 000014 body directly must also remain idempotent.
			if err := mig14.Run(conn.Context(ctx)); err != nil {
				t.Fatalf("second direct run of migration 000014 failed: %v", err)
			}

			dbCtx := conn.Context(ctx)
			for _, pair := range [][2]string{{"users", "op_time"}, {"devices", "op_time"}} {
				ok, err := schema.HasColumn(dbCtx, pair[0], pair[1])
				if err != nil || !ok {
					t.Fatalf("expected column %s.%s to exist: ok=%v err=%v", pair[0], pair[1], ok, err)
				}
			}
			ok, err := schema.HasTable(dbCtx, "entity_mutation_reservations")
			if err != nil || !ok {
				t.Fatalf("expected table entity_mutation_reservations to exist: ok=%v err=%v", ok, err)
			}
			for _, col := range requiredResvCols {
				has, err := schema.HasColumn(dbCtx, "entity_mutation_reservations", col)
				if err != nil || !has {
					t.Fatalf("expected column entity_mutation_reservations.%s to exist: ok=%v err=%v", col, has, err)
				}
			}
		})
	}
}
