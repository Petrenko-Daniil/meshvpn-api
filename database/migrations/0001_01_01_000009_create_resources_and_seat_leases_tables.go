package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func createResourcesAndSeatLeasesTables(ctx context.Context) error {
	if err := schema.Create(ctx, "resources", func(table *schema.Blueprint) {
		table.ID()
		table.String("network_id").Length(128)
		table.String("resource_id").Length(32)
		table.String("label").Length(64)
		table.String("provider").Length(64).Nullable()
		table.String("kind").Length(16)
		table.String("delivery").Length(16)
		table.String("capacity_mode").Length(16)
		table.Integer("capacity").Nullable()
		table.BigInteger("source_gen").Default(0)
		table.BigInteger("expire_at").Nullable()
		table.String("status").Length(16).Default("active")
		table.Text("tags_json").Default("[]")
		table.BigInteger("updated_at_ms").Default(0)
		table.TimestampTZ("created_at")
		table.TimestampTZ("updated_at")

		table.Foreign("network_id").References("networks", "id").CascadeOnDelete()
		table.Unique("network_id", "resource_id")
		table.Check("resources_kind_check", "kind IN ('ext_sub', 'node_traffic')")
		table.Check("resources_delivery_check", "delivery IN ('gateway', 'direct')")
		table.Check("resources_capacity_mode_check", "capacity_mode IN ('fixed', 'unknown', 'unlimited')")
		table.Check("resources_status_check", "status IN ('active', 'paused', 'drained')")
	}); err != nil {
		return err
	}

	return schema.Create(ctx, "seat_leases", func(table *schema.Blueprint) {
		table.ID()
		table.String("network_id").Length(128)
		table.String("resource_id").Length(32)
		table.String("seat_id").Length(64)
		table.BigInteger("seat_idx")
		table.BigInteger("lease_epoch")
		table.String("holder_kind").Length(16)
		table.String("holder_id").Length(64)
		table.BigInteger("slot").Nullable()
		table.String("state").Length(16)
		table.BigInteger("cooldown_until").Nullable()
		table.String("beneficiary_user_id").Length(32).Nullable()
		table.BigInteger("source_gen").Default(0)
		table.BigInteger("not_after").Nullable()
		table.BigInteger("loan_of_epoch").Nullable()
		table.String("op_hash").Length(64).Default("")
		table.BigInteger("updated_at_ms").Default(0)
		table.TimestampTZ("created_at")
		table.TimestampTZ("updated_at")

		table.Foreign("network_id").References("networks", "id").CascadeOnDelete()
		table.Unique("network_id", "seat_id")
		table.Unique("network_id", "resource_id", "seat_idx", "lease_epoch")
		table.Index("network_id", "resource_id", "state")
		table.Check("seat_leases_holder_kind_check", "holder_kind IN ('device', 'node')")
		table.Check("seat_leases_state_check", "state IN ('active', 'cooldown', 'released', 'draining')")
		table.Check("seat_leases_seat_idx_check", "seat_idx >= 0 AND seat_idx <= 65534")
		table.Check("seat_leases_epoch_check", "lease_epoch >= 0")
	})
}
