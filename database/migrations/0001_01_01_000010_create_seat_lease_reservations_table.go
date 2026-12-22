package migrations

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

func createSeatLeaseReservationsTable(ctx context.Context) error {
	if err := schema.Create(ctx, "seat_lease_reservations", func(table *schema.Blueprint) {
		table.ID()
		table.String("network_id").Length(128)
		table.String("resource_id").Length(32)
		table.BigInteger("seat_idx")
		table.BigInteger("lease_epoch")
		table.String("seat_id").Length(64)
		table.TimestampTZ("created_at")
		table.TimestampTZ("updated_at")

		table.Foreign("network_id").References("networks", "id").CascadeOnDelete()
		table.Unique("network_id", "resource_id", "seat_idx")
		table.Unique("network_id", "seat_id")
		table.Check("seat_lease_reservations_seat_idx_check", "seat_idx >= 0 AND seat_idx <= 65534")
		table.Check("seat_lease_reservations_epoch_check", "lease_epoch >= 1")
	}); err != nil {
		return err
	}

	// Supported on both PostgreSQL and SQLite: prevent two active/draining leases
	// for the same seat index even under concurrent writers.
	_, err := db.Exec(ctx, `
		create unique index seat_leases_one_active_idx
		on seat_leases (network_id, resource_id, seat_idx)
		where state in ('active', 'draining')
	`)
	return err
}
