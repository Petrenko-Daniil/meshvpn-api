package migrations

import (
	"context"

	"go.laravel.com/schema"
)

func createServersTable(ctx context.Context) error {
	return schema.Create(ctx, "servers", func(table *schema.Blueprint) {
		table.ID()
		table.String("network_id").Length(128)
		table.String("server_id").Length(128)
		table.String("name").Length(255)
		table.String("ip").Length(64)
		table.String("role").Length(32)
		table.String("owner").Length(32)
		table.String("owner_label").Length(255).Default("")
		table.String("region").Length(64)
		table.String("country_code").Length(8)
		table.Integer("trust_level").Default(0)
		table.Boolean("residential").Default(false)
		table.String("status").Length(32).Default("healthy")
		table.Double("cpu").Default(0)
		table.Double("ram").Default(0)
		table.Integer("ram_total_gb").Default(0)
		table.Double("disk").Default(0)
		table.Double("rx_mbps").Default(0)
		table.Double("tx_mbps").Default(0)
		table.Integer("connections").Default(0)
		table.Integer("p95_latency_ms").Default(0)
		table.BigInteger("uptime_sec").Default(0)
		table.String("version").Length(64).Default("")
		table.Integer("routing_weight").Default(0)
		table.Integer("bandwidth_cap_mbps").Default(0)
		table.Text("protocols_json").Default("[]")
		table.String("pub_key_fingerprint").Length(128).Default("")
		table.Text("reports_json").Nullable()
		table.Boolean("stream_frozen").Default(false)
		table.TimestampTZ("telemetry_updated_at")
		table.TimestampTZ("created_at")
		table.TimestampTZ("updated_at")

		table.Foreign("network_id").References("networks", "id").CascadeOnDelete()
		table.Unique("network_id", "server_id")
		table.Index("network_id", "status")
	})
}
