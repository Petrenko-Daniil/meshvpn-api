package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func addUserDeviceMutationReservations(ctx context.Context) error {
	hasUsersOpTime, err := schema.HasColumn(ctx, "users", "op_time")
	if err != nil {
		return err
	}
	if !hasUsersOpTime {
		if err := schema.Alter(ctx, "users", func(table *schema.Blueprint) {
			table.BigInteger("op_time").Default(0)
		}); err != nil {
			return err
		}
	}

	hasDevicesOpTime, err := schema.HasColumn(ctx, "devices", "op_time")
	if err != nil {
		return err
	}
	if !hasDevicesOpTime {
		if err := schema.Alter(ctx, "devices", func(table *schema.Blueprint) {
			table.BigInteger("op_time").Default(0)
		}); err != nil {
			return err
		}
	}

	hasResvTable, err := schema.HasTable(ctx, "entity_mutation_reservations")
	if err != nil {
		return err
	}
	if !hasResvTable {
		return schema.Create(ctx, "entity_mutation_reservations", func(table *schema.Blueprint) {
			table.ID()
			table.String("network_id").Length(128)
			table.String("entity_type").Length(16)
			table.String("entity_id").Length(64)
			table.String("action").Length(16)
			table.String("state").Length(16).Default("pending")
			table.String("expected_op_hash").Length(64).Default("")
			table.BigInteger("expected_op_time").Default(0)
			table.String("pending_op_hash").Length(64).Default("")
			table.BigInteger("pending_op_time").Default(0)
			table.String("pending_author_key").Length(64).Default("")
			table.BigInteger("pending_updated_at_ms").Default(0)
			table.Text("pending_state_json").Default("")
			table.TimestampTZ("created_at")
			table.TimestampTZ("updated_at")

			table.Foreign("network_id").References("networks", "id").CascadeOnDelete()
			table.Unique("network_id", "entity_type", "entity_id")
			table.Check("entity_mutation_reservations_type_check", "entity_type IN ('user', 'device')")
			table.Check("entity_mutation_reservations_action_check", "action IN ('update', 'revoke', 'tombstone')")
			table.Check("entity_mutation_reservations_state_check", "state IN ('pending', 'ambiguous')")
			table.Check("entity_mutation_reservations_op_time_check", "expected_op_time >= 0")
			table.Check("entity_mutation_reservations_pending_op_time_check", "pending_op_time >= 0")
			table.Check("entity_mutation_reservations_pending_updated_check", "pending_updated_at_ms >= 0")
		})
	}

	// If entity_mutation_reservations already exists (e.g., partial failure retry
	// or earlier schema revision), ensure every required column is present.
	type colSpec struct {
		name string
		add  func(table *schema.Blueprint)
	}
	cols := []colSpec{
		{name: "state", add: func(t *schema.Blueprint) { t.String("state").Length(16).Default("pending") }},
		{name: "pending_op_hash", add: func(t *schema.Blueprint) { t.String("pending_op_hash").Length(64).Default("") }},
		{name: "pending_op_time", add: func(t *schema.Blueprint) { t.BigInteger("pending_op_time").Default(0) }},
		{name: "pending_author_key", add: func(t *schema.Blueprint) { t.String("pending_author_key").Length(64).Default("") }},
		{name: "pending_updated_at_ms", add: func(t *schema.Blueprint) { t.BigInteger("pending_updated_at_ms").Default(0) }},
		{name: "pending_state_json", add: func(t *schema.Blueprint) { t.Text("pending_state_json").Default("") }},
	}
	for _, col := range cols {
		exists, err := schema.HasColumn(ctx, "entity_mutation_reservations", col.name)
		if err != nil {
			return err
		}
		if exists {
			continue
		}
		if err := schema.Alter(ctx, "entity_mutation_reservations", col.add); err != nil {
			return err
		}
	}
	return nil
}
