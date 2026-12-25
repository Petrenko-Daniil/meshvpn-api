package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func addServerPollManaged(ctx context.Context) error {
	exists, err := schema.HasColumn(ctx, "servers", "poll_managed")
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	return schema.Alter(ctx, "servers", func(table *schema.Blueprint) {
		table.Boolean("poll_managed").Default(false)
	})
}
