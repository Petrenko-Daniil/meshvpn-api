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
}
