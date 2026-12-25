package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func addUserDeviceMutationReservations(ctx context.Context) error {
	if err := schema.Alter(ctx, "users", func(table *schema.Blueprint) {
		table.BigInteger("op_time").Default(0)
	}); err != nil {
		return err
	}

	if err := schema.Alter(ctx, "devices", func(table *schema.Blueprint) {
		table.BigInteger("op_time").Default(0)
	}); err != nil {
		return err
	}

	return schema.Create(ctx, "entity_mutation_reservations", func(table *schema.Blueprint) {
		table.ID()
		table.String("network_id").Length(128)
		table.String("entity_type").Length(16)
		table.String("entity_id").Length(64)
		table.String("action").Length(16)
		table.String("expected_op_hash").Length(64).Default("")
		table.BigInteger("expected_op_time").Default(0)
		table.TimestampTZ("created_at")
		table.TimestampTZ("updated_at")

		table.Foreign("network_id").References("networks", "id").CascadeOnDelete()
		table.Unique("network_id", "entity_type", "entity_id")
		table.Check("entity_mutation_reservations_type_check", "entity_type IN ('user', 'device')")
		table.Check("entity_mutation_reservations_action_check", "action IN ('update', 'revoke', 'tombstone')")
		table.Check("entity_mutation_reservations_op_time_check", "expected_op_time >= 0")
	})
}
