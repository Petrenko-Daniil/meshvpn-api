package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func createNetworksTable(ctx context.Context) error {
	return schema.Create(ctx, "networks", func(table *schema.Blueprint) {
		table.String("id").Length(128).Primary()
		table.String("name").Length(255)
		table.String("authority_node").Length(128)
		table.String("region").Length(64)
		table.Integer("peers_count").Default(0)
		table.TimestampTZ("created_at")
		table.TimestampTZ("updated_at")
	})
}
