package migrations

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

func createAuditLogsTable(ctx context.Context) error {
	if err := schema.Create(ctx, "audit_logs", func(table *schema.Blueprint) {
		table.ID()
		table.TimestampTZ("occurred_at")
		table.BigInteger("actor_operator_id").Nullable()
		table.String("actor_handle").Length(128)
		table.String("action").Length(128)
		table.String("outcome").Length(32)
		table.String("network_id").Length(128).Nullable()
		table.String("target_type").Length(64).Nullable()
		table.String("target_id").Length(128).Nullable()
		table.String("remote_ip").Length(64).Nullable()
		table.Text("details_json").Default("{}")

		table.Index("occurred_at")
		table.Index("actor_operator_id", "occurred_at")
		table.Index("network_id", "occurred_at")
		table.Index("action")
	}); err != nil {
		return err
	}

	// Enforce append-only immutability at the database level.
	switch db.From(ctx).Dialect() {
	case db.Postgres:
		if _, err := db.Exec(ctx, `
			create or replace function audit_logs_prevent_mutation()
			returns trigger as $$
			begin
				raise exception 'audit_logs is append-only';
			end;
			$$ language plpgsql
		`); err != nil {
			return err
		}
		_, err := db.Exec(ctx, `
			create trigger audit_logs_no_update_or_delete
			before update or delete on audit_logs
			for each row execute function audit_logs_prevent_mutation()
		`)
		return err
	case db.SQLite:
		if _, err := db.Exec(ctx, `
			create trigger audit_logs_no_update
			before update on audit_logs
			begin
				select raise(abort, 'audit_logs is append-only');
			end
		`); err != nil {
			return err
		}
		_, err := db.Exec(ctx, `
			create trigger audit_logs_no_delete
			before delete on audit_logs
			begin
				select raise(abort, 'audit_logs is append-only');
			end
		`)
		return err
	default:
		return nil
	}
}
