package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func createOperatorNetworkGrantsTable(ctx context.Context) error {
	return schema.Create(ctx, "operator_network_grants", func(table *schema.Blueprint) {
		table.ID()
		table.ForeignID("operator_id").Constrained().CascadeOnDelete()
		table.String("network_id").Length(128)
		table.String("role").Length(64)
		table.TimestampTZ("created_at")

		table.Foreign("network_id").References("networks", "id").CascadeOnDelete()
		table.Unique("operator_id", "network_id")
		table.Index("network_id")
	})
}
