package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func createOperatorRealtimeLeasesTable(ctx context.Context) error {
	exists, err := schema.HasTable(ctx, "operator_realtime_leases")
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	return schema.Create(ctx, "operator_realtime_leases", func(table *schema.Blueprint) {
		table.ID()
		table.BigInteger("session_id")
		table.BigInteger("operator_id")
		table.String("network_id").Length(128)
		table.String("socket_id").Length(64)
		table.String("member_id").Length(64).Unique()
		table.TimestampTZ("authorized_at")
		table.TimestampTZ("expires_at")
		table.TimestampTZ("revoked_at").Nullable()
		table.TimestampTZ("retain_until").Nullable()

		table.Unique("session_id", "network_id", "socket_id").Name("operator_realtime_leases_session_net_socket_unique")
		table.Index("session_id")
		table.Index("operator_id")
		table.Index("revoked_at")
		table.Index("expires_at")
	})
}
