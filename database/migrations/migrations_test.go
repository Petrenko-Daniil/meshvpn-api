package migrations_test

import (
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"

	"meshvpn.local/admin-api/database/migrations"
)

func TestMigrationsRunAndAuditLogsAreAppendOnly(t *testing.T) {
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
}
