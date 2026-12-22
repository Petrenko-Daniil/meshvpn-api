package dbstore

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"go.laravel.com/db"

	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/fleet"
)

// FleetStore implements domain/fleet.Store using go.laravel.com/db.
type FleetStore struct{}

// ListNetworksForOperator returns the networks granted to operatorID.
func (FleetStore) ListNetworksForOperator(ctx context.Context, operatorID int64) ([]fleet.Network, error) {
	type netRow struct {
		ID            string    `db:"id"`
		Name          string    `db:"name"`
		AuthorityNode string    `db:"authority_node"`
		Role          string    `db:"role"`
		PeersCount    int       `db:"peers_count"`
		Region        string    `db:"region"`
		UpdatedAt     time.Time `db:"updated_at"`
	}
	rows, err := db.Select[netRow](ctx, `
		select n.id, n.name, n.authority_node, g.role, n.peers_count, n.region, n.updated_at
		from networks n
		inner join operator_network_grants g on g.network_id = n.id
		where g.operator_id = ?
		order by n.id asc
	`, operatorID)
	if err != nil {
		return nil, mapDBError(err)
	}
	items := make([]fleet.Network, 0, len(rows))
	for _, r := range rows {
		items = append(items, fleet.Network{
			ID:            r.ID,
			Name:          r.Name,
			AuthorityNode: r.AuthorityNode,
			Role:          authz.Role(r.Role),
			PeersCount:    r.PeersCount,
			Region:        r.Region,
			UpdatedAt:     r.UpdatedAt.UTC(),
		})
	}
	return items, nil
}

type serverRow struct {
	ServerID           string    `db:"server_id"`
	Name               string    `db:"name"`
	IP                 string    `db:"ip"`
	Role               string    `db:"role"`
	Owner              string    `db:"owner"`
	OwnerLabel         string    `db:"owner_label"`
	Region             string    `db:"region"`
	CountryCode        string    `db:"country_code"`
	TrustLevel         int       `db:"trust_level"`
	Residential        bool      `db:"residential"`
	Status             string    `db:"status"`
	CPU                float64   `db:"cpu"`
	RAM                float64   `db:"ram"`
	RAMTotalGB         int       `db:"ram_total_gb"`
	Disk               float64   `db:"disk"`
	RxMbps             float64   `db:"rx_mbps"`
	TxMbps             float64   `db:"tx_mbps"`
	Connections        int       `db:"connections"`
	P95LatencyMs       int       `db:"p95_latency_ms"`
	UptimeSec          int64     `db:"uptime_sec"`
	Version            string    `db:"version"`
	RoutingWeight      int       `db:"routing_weight"`
	BandwidthCapMbps   int       `db:"bandwidth_cap_mbps"`
	ProtocolsJSON      string    `db:"protocols_json"`
	PubKeyFingerprint  string    `db:"pub_key_fingerprint"`
	ReportsJSON        *string   `db:"reports_json"`
	StreamFrozen       bool      `db:"stream_frozen"`
	TelemetryUpdatedAt time.Time `db:"telemetry_updated_at"`
}

func toDomainServer(r serverRow) (fleet.ServerNode, error) {
	protocols := []string{}
	if r.ProtocolsJSON != "" {
		if err := json.Unmarshal([]byte(r.ProtocolsJSON), &protocols); err != nil {
			return fleet.ServerNode{}, fmt.Errorf("decode protocols_json for server %s: %w", r.ServerID, err)
		}
	}

	var reports *fleet.ServerReports
	if r.ReportsJSON != nil && *r.ReportsJSON != "" {
		var parsed fleet.ServerReports
		if err := json.Unmarshal([]byte(*r.ReportsJSON), &parsed); err != nil {
			return fleet.ServerNode{}, fmt.Errorf("decode reports_json for server %s: %w", r.ServerID, err)
		}
		if parsed.Trust.Penalties == nil {
			parsed.Trust.Penalties = []string{}
		}
		reports = &parsed
	}

	return fleet.ServerNode{
		ID:                r.ServerID,
		Name:              r.Name,
		IP:                r.IP,
		Role:              r.Role,
		Owner:             r.Owner,
		OwnerLabel:        r.OwnerLabel,
		Region:            r.Region,
		CountryCode:       r.CountryCode,
		TrustLevel:        r.TrustLevel,
		Residential:       r.Residential,
		Status:            r.Status,
		CPU:               r.CPU,
		RAM:               r.RAM,
		RAMTotalGB:        r.RAMTotalGB,
		Disk:              r.Disk,
		RxMbps:            r.RxMbps,
		TxMbps:            r.TxMbps,
		Connections:       r.Connections,
		P95LatencyMs:      r.P95LatencyMs,
		UptimeSec:         r.UptimeSec,
		Version:           r.Version,
		UpdatedAt:         r.TelemetryUpdatedAt.UTC().UnixMilli(),
		StreamFrozen:      r.StreamFrozen,
		RoutingWeight:     r.RoutingWeight,
		BandwidthCapMbps:  r.BandwidthCapMbps,
		Protocols:         protocols,
		PubKeyFingerprint: r.PubKeyFingerprint,
		Reports:           reports,
	}, nil
}

const serverSelectColumns = `
	server_id, name, ip, role, owner, owner_label, region, country_code,
	trust_level, residential, status, cpu, ram, ram_total_gb, disk,
	rx_mbps, tx_mbps, connections, p95_latency_ms, uptime_sec, version,
	routing_weight, bandwidth_cap_mbps, protocols_json, pub_key_fingerprint,
	reports_json, stream_frozen, telemetry_updated_at
`

// ListServers returns all server nodes belonging to networkID.
func (FleetStore) ListServers(ctx context.Context, networkID string) ([]fleet.ServerNode, error) {
	rows, err := db.Select[serverRow](ctx,
		"select "+serverSelectColumns+" from servers where network_id = ? order by server_id asc",
		networkID,
	)
	if err != nil {
		return nil, mapDBError(err)
	}
	items := make([]fleet.ServerNode, 0, len(rows))
	for _, r := range rows {
		node, err := toDomainServer(r)
		if err != nil {
			return nil, err
		}
		items = append(items, node)
	}
	return items, nil
}

// GetServer loads a single server node in networkID by serverID.
func (FleetStore) GetServer(ctx context.Context, networkID, serverID string) (fleet.ServerNode, error) {
	row, err := db.SelectOne[serverRow](ctx,
		"select "+serverSelectColumns+" from servers where network_id = ? and server_id = ?",
		networkID, serverID,
	)
	if err != nil {
		return fleet.ServerNode{}, mapDBError(err)
	}
	return toDomainServer(row)
}
