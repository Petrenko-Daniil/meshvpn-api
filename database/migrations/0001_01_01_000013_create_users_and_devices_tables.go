package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func createUsersAndDevicesTables(ctx context.Context) error {
	if err := schema.Create(ctx, "users", func(table *schema.Blueprint) {
		table.ID()
		table.String("network_id").Length(128)
		table.String("user_id").Length(64)
		table.String("display_name").Length(255)
		table.String("status").Length(16).Default("active")
		table.BigInteger("cred_gen").Default(0)
		table.BigInteger("cred_grace_sec").Nullable()
		table.Text("groups_json").Default("[]")
		table.Text("tags_json").Default("[]")
		table.Boolean("revoked").Default(false)
		table.String("creator_key").Length(64).Default("")
		table.String("id_nonce").Length(32).Default("")
		table.String("create_op_hash").Length(64).Default("")
		table.String("op_hash").Length(64).Default("")
		table.BigInteger("updated_at_ms").Default(0)
		table.TimestampTZ("created_at")
		table.TimestampTZ("updated_at")

		table.Foreign("network_id").References("networks", "id").CascadeOnDelete()
		table.Unique("network_id", "user_id")
		table.Index("network_id", "status")
		table.Check("users_status_check", "status IN ('active', 'suspended')")
		table.Check("users_cred_gen_check", "cred_gen >= 0")
		table.Check("users_cred_grace_check", "cred_grace_sec IS NULL OR cred_grace_sec >= 0")
		table.Check(
			"users_creator_pair_check",
			"(creator_key = '' AND id_nonce = '') OR (length(creator_key) = 64 AND length(id_nonce) = 32)",
		)
	}); err != nil {
		return err
	}

	if err := schema.Create(ctx, "devices", func(table *schema.Blueprint) {
		table.ID()
		table.String("network_id").Length(128)
		table.String("device_id").Length(64)
		table.String("user_id").Length(64)
		table.String("kind").Length(16)
		table.String("label").Length(255)
		table.String("box_key").Length(64).Nullable()
		table.BigInteger("slot")
		table.BigInteger("slot_gen").Default(0)
		table.BigInteger("slot_grace_sec").Nullable()
		table.Boolean("manual").Default(false)
		table.Boolean("revoked").Default(false)
		table.String("creator_key").Length(64).Default("")
		table.String("id_nonce").Length(32).Default("")
		table.String("op_hash").Length(64).Default("")
		table.BigInteger("updated_at_ms").Default(0)
		table.TimestampTZ("created_at")
		table.TimestampTZ("updated_at")

		table.Foreign("network_id").References("networks", "id").CascadeOnDelete()
		table.Unique("network_id", "device_id")
		table.Unique("network_id", "user_id", "slot")
		table.Index("network_id", "user_id")
		table.Check("devices_kind_check", "kind IN ('android', 'windows', 'linux', 'openwrt')")
		table.Check("devices_slot_check", "slot >= 0")
		table.Check("devices_slot_gen_check", "slot_gen >= 0")
		table.Check("devices_slot_grace_check", "slot_grace_sec IS NULL OR slot_grace_sec >= 0")
		table.Check("devices_box_key_check", "(manual AND box_key IS NULL) OR (NOT manual AND box_key IS NOT NULL AND length(box_key) = 64)")
		table.Check(
			"devices_creator_pair_check",
			"(creator_key = '' AND id_nonce = '') OR (length(creator_key) = 64 AND length(id_nonce) = 32)",
		)
	}); err != nil {
		return err
	}

	return schema.Create(ctx, "device_slot_reservations", func(table *schema.Blueprint) {
		table.ID()
		table.String("network_id").Length(128)
		table.String("user_id").Length(64)
		table.String("device_id").Length(64)
		table.BigInteger("slot")
		table.TimestampTZ("created_at")
		table.TimestampTZ("updated_at")

		table.Foreign("network_id").References("networks", "id").CascadeOnDelete()
		table.Unique("network_id", "user_id", "slot")
		table.Unique("network_id", "device_id")
		table.Check("device_slot_reservations_slot_check", "slot >= 0")
	})
}
