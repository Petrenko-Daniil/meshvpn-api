package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func createNetworkSignerPendingOpsTable(ctx context.Context) error {
	return schema.Create(ctx, "network_signer_pending_ops", func(table *schema.Blueprint) {
		table.String("network_id").Length(64).Primary()
		table.BigInteger("incarnation")
		table.BigInteger("seq")
		table.String("op_hash").Length(64)
		table.Binary("op_bytes")
		table.TimestampTZ("created_at")

		table.Foreign("network_id").References("network_signers", "network_id").CascadeOnDelete()
		table.Check("network_signer_pending_ops_incarnation_check", "incarnation >= 1")
		table.Check("network_signer_pending_ops_seq_check", "seq >= 1")
		table.Check("network_signer_pending_ops_hash_len_check", "length(op_hash) = 64")
	})
}
