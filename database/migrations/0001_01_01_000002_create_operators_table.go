// Package migrations defines the database schema migrations for the admin API.
package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func createOperatorsTable(ctx context.Context) error {
	return schema.Create(ctx, "operators", func(table *schema.Blueprint) {
		table.ID()
		table.String("handle").Length(128).Unique()
		table.String("role").Length(64)
		table.String("password_hash").Length(255)
		table.TimestampTZ("disabled_at").Nullable()
		table.TimestampTZ("created_at")
		table.TimestampTZ("updated_at")
	})
}
