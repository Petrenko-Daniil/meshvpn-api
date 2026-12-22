package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func createNetworkSignersTable(ctx context.Context) error {
	return schema.Create(ctx, "network_signers", func(table *schema.Blueprint) {
		table.String("network_id").Length(64).Primary()
		table.String("key_id").Length(64)
		table.String("key_role").Length(16)
		table.BigInteger("incarnation")
		table.BigInteger("last_seq").Default(0)
		table.String("prev_op_hash").Length(64).Default("")
		table.Binary("encrypted_private_key")
		table.Text("authority_peers_json").Default("[]")
		table.TimestampTZ("created_at")
		table.TimestampTZ("updated_at")

		table.Index("key_id")
		table.Check("network_signers_role_check", "key_role IN ('admin', 'service')")
		table.Check("network_signers_incarnation_check", "incarnation >= 1")
		table.Check("network_signers_last_seq_check", "last_seq >= 0")
		table.Check(
			"network_signers_chain_head_check",
			"(last_seq = 0 AND prev_op_hash = '') OR (last_seq > 0 AND length(prev_op_hash) = 64)",
		)
	})
}
