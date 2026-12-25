package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func addFleetMonitoringFields(ctx context.Context) error {
	type colSpec struct {
		name string
		add  func(table *schema.Blueprint)
	}
	cols := []colSpec{
		{name: "freshness", add: func(t *schema.Blueprint) { t.String("freshness").Length(32).Default("never_reported") }},
		{name: "last_contact_at", add: func(t *schema.Blueprint) { t.BigInteger("last_contact_at").Nullable() }},
		{name: "stale", add: func(t *schema.Blueprint) { t.Boolean("stale").Default(false) }},
		{name: "stale_since", add: func(t *schema.Blueprint) { t.BigInteger("stale_since").Nullable() }},
		{name: "consecutive_failures", add: func(t *schema.Blueprint) { t.Integer("consecutive_failures").Default(0) }},
		{name: "first_failure_at", add: func(t *schema.Blueprint) { t.BigInteger("first_failure_at").Nullable() }},
		{name: "traffic_status", add: func(t *schema.Blueprint) { t.String("traffic_status").Length(32).Default("unavailable") }},
		{name: "authority_health_json", add: func(t *schema.Blueprint) { t.Text("authority_health_json").Nullable() }},
	}
	for _, col := range cols {
		exists, err := schema.HasColumn(ctx, "servers", col.name)
		if err != nil {
			return err
		}
		if exists {
			continue
		}
		if err := schema.Alter(ctx, "servers", col.add); err != nil {
			return err
		}
	}
	return nil
}
