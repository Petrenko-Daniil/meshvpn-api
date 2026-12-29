package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func createIdempotencyKeysTable(ctx context.Context) error {
	exists, err := schema.HasTable(ctx, "idempotency_keys")
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	return schema.Create(ctx, "idempotency_keys", func(table *schema.Blueprint) {
		table.ID()
		table.BigInteger("actor_operator_id")
		table.String("method").Length(16)
		table.String("path").Length(512)
		table.String("idempotency_key").Length(128)
		table.String("request_hash").Length(64)
		table.String("state").Length(16).Default("unresolved")
		table.Integer("status_code").Nullable()
		table.String("content_type").Length(128).Default("")
		table.Text("response_body").Default("")
		table.TimestampTZ("expires_at")
		table.TimestampTZ("created_at")
		table.TimestampTZ("updated_at")

		table.Foreign("actor_operator_id").References("operators", "id").CascadeOnDelete()
		table.Unique("actor_operator_id", "method", "path", "idempotency_key").Name("idempotency_actor_request_unique")
		table.Index("expires_at")
		table.Check("idempotency_keys_state_check", "state IN ('unresolved', 'completed')")
		table.Check("idempotency_keys_hash_len_check", "length(request_hash) = 64")
	})
}
