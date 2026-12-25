package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func createOplogProjectionWatermarksTables(ctx context.Context) error {
	hasWM, err := schema.HasTable(ctx, "oplog_projection_watermarks")
	if err != nil {
		return err
	}
	if !hasWM {
		if err := schema.Create(ctx, "oplog_projection_watermarks", func(table *schema.Blueprint) {
			table.String("network_id").Length(128).Primary()
			table.String("chain_head").Length(64).Default("")
			table.String("ops_digest").Length(64)
			table.BigInteger("op_count").Default(0)
			table.BigInteger("max_hlc").Default(0)
			table.Text("authors_json").Default("[]")
			table.TimestampTZ("updated_at")

			table.Foreign("network_id").References("networks", "id").CascadeOnDelete()
			table.Check("oplog_proj_wm_ops_digest_check", "length(ops_digest) = 64")
			table.Check("oplog_proj_wm_op_count_check", "op_count >= 0")
			table.Check("oplog_proj_wm_max_hlc_check", "max_hlc >= 0")
		}); err != nil {
			return err
		}
	}

	hasOps, err := schema.HasTable(ctx, "oplog_projection_watermark_ops")
	if err != nil {
		return err
	}
	if !hasOps {
		return schema.Create(ctx, "oplog_projection_watermark_ops", func(table *schema.Blueprint) {
			table.ID()
			table.String("network_id").Length(128)
			table.String("op_hash").Length(64)

			table.Foreign("network_id").References("oplog_projection_watermarks", "network_id").CascadeOnDelete()
			table.Unique("network_id", "op_hash")
			table.Check("oplog_proj_wm_ops_hash_check", "length(op_hash) = 64")
		})
	}
	return nil
}
