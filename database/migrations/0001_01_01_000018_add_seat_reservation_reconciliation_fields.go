package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func addSeatReservationReconciliationFields(ctx context.Context) error {
	type colSpec struct {
		name string
		add  func(table *schema.Blueprint)
	}
	cols := []colSpec{
		{name: "action", add: func(t *schema.Blueprint) { t.String("action").Length(16).Default("unknown") }},
		{name: "state", add: func(t *schema.Blueprint) { t.String("state").Length(16).Default("legacy") }},
		{name: "pending_op_hash", add: func(t *schema.Blueprint) { t.String("pending_op_hash").Length(64).Default("") }},
		{name: "pending_updated_at_ms", add: func(t *schema.Blueprint) { t.BigInteger("pending_updated_at_ms").Default(0) }},
		{name: "pending_state_json", add: func(t *schema.Blueprint) { t.Text("pending_state_json").Default("") }},
	}
	for _, col := range cols {
		exists, err := schema.HasColumn(ctx, "seat_lease_reservations", col.name)
		if err != nil {
			return err
		}
		if exists {
			continue
		}
		if err := schema.Alter(ctx, "seat_lease_reservations", col.add); err != nil {
			return err
		}
	}
	return nil
}
