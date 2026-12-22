package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func createOperatorDevicesTable(ctx context.Context) error {
	return schema.Create(ctx, "operator_devices", func(table *schema.Blueprint) {
		table.ID()
		table.ForeignID("operator_id").Constrained().CascadeOnDelete()
		table.String("token_hash").Length(64).Unique()
		table.TimestampTZ("expires_at")
		table.TimestampTZ("revoked_at").Nullable()
		table.TimestampTZ("last_used_at").Nullable()
		table.String("created_ip").Length(64).Nullable()
		table.TimestampTZ("created_at")

		table.Index("operator_id")
	})
}
