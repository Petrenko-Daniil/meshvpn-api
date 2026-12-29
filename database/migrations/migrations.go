package migrations

import (
	"go.laravel.com/cache"
	"go.laravel.com/db"
	"go.laravel.com/queue"
)

// All lists the application's forward-only database migrations in execution order.
var All = []db.Migration{
	{Name: "0001_01_01_000000_create_cache_tables", Run: cache.CreateTables},
	{Name: "0001_01_01_000001_create_queue_tables", Run: queue.CreateTables},
	{Name: "0001_01_01_000002_create_operators_table", Run: createOperatorsTable},
	{Name: "0001_01_01_000003_create_networks_table", Run: createNetworksTable},
	{Name: "0001_01_01_000004_create_operator_sessions_table", Run: createOperatorSessionsTable},
	{Name: "0001_01_01_000005_create_operator_network_grants_table", Run: createOperatorNetworkGrantsTable},
	{Name: "0001_01_01_000006_create_servers_table", Run: createServersTable},
	{Name: "0001_01_01_000007_create_audit_logs_table", Run: createAuditLogsTable},
	{Name: "0001_01_01_000008_create_network_signers_table", Run: createNetworkSignersTable},
	{Name: "0001_01_01_000009_create_resources_and_seat_leases_tables", Run: createResourcesAndSeatLeasesTables},
	{Name: "0001_01_01_000010_create_seat_lease_reservations_table", Run: createSeatLeaseReservationsTable},
	{Name: "0001_01_01_000011_create_network_signer_pending_ops_table", Run: createNetworkSignerPendingOpsTable},
	{Name: "0001_01_01_000012_create_operator_devices_table", Run: createOperatorDevicesTable},
	{Name: "0001_01_01_000013_create_users_and_devices_tables", Run: createUsersAndDevicesTables},
	{Name: "0001_01_01_000014_add_user_device_mutation_reservations", Run: addUserDeviceMutationReservations},
	{Name: "0001_01_01_000015_create_oplog_projection_watermarks_table", Run: createOplogProjectionWatermarksTables},
	{Name: "0001_01_01_000016_add_fleet_monitoring_fields", Run: addFleetMonitoringFields},
	{Name: "0001_01_01_000017_add_server_poll_managed", Run: addServerPollManaged},
	{Name: "0001_01_01_000018_add_seat_reservation_reconciliation_fields", Run: addSeatReservationReconciliationFields},
	{Name: "0001_01_01_000019_create_idempotency_keys_table", Run: createIdempotencyKeysTable},
	{Name: "0001_01_01_000020_create_operator_realtime_leases_table", Run: createOperatorRealtimeLeasesTable},
}
