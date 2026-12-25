package dbstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"go.laravel.com/db"

	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/fleet"
)

const (
	maxServerIDLen   = 128
	maxServerIPLen   = 64
	maxServerNameLen = 255
)

// FleetStore implements domain/fleet.Store using go.laravel.com/db.
type FleetStore struct{}

var _ fleet.Store = FleetStore{}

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
	NetworkID           string    `db:"network_id"`
	ServerID            string    `db:"server_id"`
	Name                string    `db:"name"`
	IP                  string    `db:"ip"`
	Role                string    `db:"role"`
	Owner               string    `db:"owner"`
	OwnerLabel          string    `db:"owner_label"`
	Region              string    `db:"region"`
	CountryCode         string    `db:"country_code"`
	TrustLevel          int       `db:"trust_level"`
	Residential         bool      `db:"residential"`
	Status              string    `db:"status"`
	Freshness           string    `db:"freshness"`
	LastContactAt       *int64    `db:"last_contact_at"`
	Stale               bool      `db:"stale"`
	StaleSince          *int64    `db:"stale_since"`
	ConsecutiveFailures int       `db:"consecutive_failures"`
	FirstFailureAt      *int64    `db:"first_failure_at"`
	TrafficStatus       string    `db:"traffic_status"`
	CPU                 float64   `db:"cpu"`
	RAM                 float64   `db:"ram"`
	RAMTotalGB          int       `db:"ram_total_gb"`
	Disk                float64   `db:"disk"`
	RxMbps              float64   `db:"rx_mbps"`
	TxMbps              float64   `db:"tx_mbps"`
	Connections         int       `db:"connections"`
	P95LatencyMs        int       `db:"p95_latency_ms"`
	UptimeSec           int64     `db:"uptime_sec"`
	Version             string    `db:"version"`
	RoutingWeight       int       `db:"routing_weight"`
	BandwidthCapMbps    int       `db:"bandwidth_cap_mbps"`
	ProtocolsJSON       string    `db:"protocols_json"`
	PubKeyFingerprint   string    `db:"pub_key_fingerprint"`
	ReportsJSON         *string   `db:"reports_json"`
	AuthorityHealthJSON *string   `db:"authority_health_json"`
	StreamFrozen        bool      `db:"stream_frozen"`
	PollManaged         bool      `db:"poll_managed"`
	TelemetryUpdatedAt  time.Time `db:"telemetry_updated_at"`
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

	var authority *fleet.AuthorityHealth
	if r.AuthorityHealthJSON != nil && *r.AuthorityHealthJSON != "" {
		var parsed fleet.AuthorityHealth
		if err := json.Unmarshal([]byte(*r.AuthorityHealthJSON), &parsed); err != nil {
			return fleet.ServerNode{}, fmt.Errorf("decode authority_health_json for server %s: %w", r.ServerID, err)
		}
		authority = &parsed
	}

	var rxPtr, txPtr *float64
	trafficStatus := r.TrafficStatus
	if trafficStatus == "" {
		trafficStatus = fleet.TrafficUnavailable
	}
	if trafficStatus == fleet.TrafficAvailable {
		rx := r.RxMbps
		tx := r.TxMbps
		rxPtr = &rx
		txPtr = &tx
	}

	node := fleet.ServerNode{
		ID:                  r.ServerID,
		Name:                r.Name,
		IP:                  r.IP,
		Role:                r.Role,
		Owner:               r.Owner,
		OwnerLabel:          r.OwnerLabel,
		Region:              r.Region,
		CountryCode:         r.CountryCode,
		TrustLevel:          r.TrustLevel,
		Residential:         r.Residential,
		Status:              r.Status,
		Freshness:           fleet.Freshness(r.Freshness),
		LastContactAt:       r.LastContactAt,
		Stale:               r.Stale,
		StaleSince:          r.StaleSince,
		TrafficStatus:       trafficStatus,
		CPU:                 r.CPU,
		RAM:                 r.RAM,
		RAMTotalGB:          r.RAMTotalGB,
		Disk:                r.Disk,
		RxMbps:              rxPtr,
		TxMbps:              txPtr,
		Connections:         r.Connections,
		P95LatencyMs:        r.P95LatencyMs,
		UptimeSec:           r.UptimeSec,
		Version:             r.Version,
		UpdatedAt:           r.TelemetryUpdatedAt.UTC().UnixMilli(),
		StreamFrozen:        r.StreamFrozen,
		RoutingWeight:       r.RoutingWeight,
		BandwidthCapMbps:    r.BandwidthCapMbps,
		Protocols:           protocols,
		PubKeyFingerprint:   r.PubKeyFingerprint,
		Reports:             reports,
		Authority:           authority,
		ConsecutiveFailures: max(r.ConsecutiveFailures, 0),
		FirstFailureAt:      r.FirstFailureAt,
		PollManaged:         r.PollManaged,
	}
	return fleet.NormalizeServerDefaults(node), nil
}

const serverSelectColumns = `
	network_id, server_id, name, ip, role, owner, owner_label, region, country_code,
	trust_level, residential, status, freshness, last_contact_at, stale, stale_since,
	consecutive_failures, first_failure_at, traffic_status, cpu, ram, ram_total_gb, disk,
	rx_mbps, tx_mbps, connections, p95_latency_ms, uptime_sec, version,
	routing_weight, bandwidth_cap_mbps, protocols_json, pub_key_fingerprint,
	reports_json, authority_health_json, stream_frozen, poll_managed, telemetry_updated_at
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

func encodeAuthorityHealthJSON(ah *fleet.AuthorityHealth) (*string, error) {
	if ah == nil {
		return nil, nil
	}
	raw, err := json.Marshal(ah)
	if err != nil {
		return nil, fmt.Errorf("encode authority_health_json: %w", err)
	}
	s := string(raw)
	return &s, nil
}

// ApplyNetworkPoll atomically merges poll reports into networkID's servers rows,
// preserving last known values on connection loss, enforcing monotonicity on
// ObservedAt, pruning poll-managed authorities removed from peers configuration,
// and reporting state transitions.
func (FleetStore) ApplyNetworkPoll(
	ctx context.Context,
	poll fleet.NetworkPollResult,
	now time.Time,
	policy fleet.FreshnessPolicy,
) (fleet.PollTransitionResult, error) {
	var out fleet.PollTransitionResult
	nowUTC := now.UTC()
	networkID := poll.NetworkID

	err := db.Transaction(ctx, func(txCtx context.Context) error {
		if err := lockNetworkRow(txCtx, networkID); err != nil {
			return err
		}

		query := "select " + serverSelectColumns + " from servers where network_id = ? order by server_id asc"
		if db.From(txCtx).Dialect() == db.Postgres {
			query += " for update"
		}
		rows, err := db.Select[serverRow](txCtx, query, networkID)
		if err != nil {
			return mapDBError(err)
		}

		existingList := make([]fleet.ServerNode, 0, len(rows))
		byID := make(map[string]fleet.ServerNode, len(rows)+len(poll.Reports))
		for _, r := range rows {
			node, err := toDomainServer(r)
			if err != nil {
				return err
			}
			existingList = append(existingList, node)
			byID[node.ID] = node
		}
		out.PrevDigest = fleet.BuildAuthorityDigestSummary(existingList)

		for _, rep := range poll.Reports {
			if rep.ServerID == "" || len(rep.ServerID) > maxServerIDLen {
				continue
			}
			var exPtr *fleet.ServerNode
			if ex, ok := byID[rep.ServerID]; ok {
				if fleet.IsStaleObservation(ex, rep, nowUTC) {
					continue
				}
				cp := ex
				exPtr = &cp
			}
			updated, tr := fleet.ApplyReportToNode(exPtr, rep, nowUTC, policy)
			updated.IP = clampColumnUTF8(updated.IP, maxServerIPLen)
			updated.Name = clampColumnUTF8(updated.Name, maxServerNameLen)
			authJSON, err := encodeAuthorityHealthJSON(updated.Authority)
			if err != nil {
				return err
			}

			telemetryUpdatedAt := nowUTC
			if updated.UpdatedAt > 0 {
				telemetryUpdatedAt = time.UnixMilli(updated.UpdatedAt).UTC()
			}

			if exPtr == nil {
				updated.PollManaged = true
				protocolsJSON := "[]"
				if len(updated.Protocols) > 0 {
					rawP, err := json.Marshal(updated.Protocols)
					if err != nil {
						return err
					}
					protocolsJSON = string(rawP)
				}
				if _, err := db.Table("servers").InsertGetID(txCtx, db.Values{
					"network_id":            networkID,
					"server_id":             updated.ID,
					"name":                  updated.Name,
					"ip":                    updated.IP,
					"role":                  updated.Role,
					"owner":                 updated.Owner,
					"owner_label":           updated.OwnerLabel,
					"region":                updated.Region,
					"country_code":          updated.CountryCode,
					"trust_level":           updated.TrustLevel,
					"residential":           updated.Residential,
					"status":                updated.Status,
					"freshness":             string(updated.Freshness),
					"last_contact_at":       updated.LastContactAt,
					"stale":                 updated.Stale,
					"stale_since":           updated.StaleSince,
					"consecutive_failures":  updated.ConsecutiveFailures,
					"first_failure_at":      updated.FirstFailureAt,
					"traffic_status":        updated.TrafficStatus,
					"protocols_json":        protocolsJSON,
					"pub_key_fingerprint":   updated.PubKeyFingerprint,
					"authority_health_json": authJSON,
					"stream_frozen":         updated.StreamFrozen,
					"poll_managed":          true,
					"telemetry_updated_at":  telemetryUpdatedAt,
					"created_at":            nowUTC,
					"updated_at":            nowUTC,
				}); err != nil {
					return mapDBError(err)
				}
			} else {
				updated.PollManaged = exPtr.PollManaged
				if _, err := db.Exec(txCtx, `
					update servers
					set ip = ?,
					    status = ?,
					    freshness = ?,
					    last_contact_at = ?,
					    stale = ?,
					    stale_since = ?,
					    consecutive_failures = ?,
					    first_failure_at = ?,
					    authority_health_json = ?,
					    telemetry_updated_at = ?,
					    updated_at = ?
					where network_id = ? and server_id = ?
				`,
					updated.IP,
					updated.Status,
					string(updated.Freshness),
					updated.LastContactAt,
					updated.Stale,
					updated.StaleSince,
					updated.ConsecutiveFailures,
					updated.FirstFailureAt,
					authJSON,
					telemetryUpdatedAt,
					nowUTC,
					networkID,
					updated.ID,
				); err != nil {
					return mapDBError(err)
				}
			}

			byID[updated.ID] = updated
			if tr != nil {
				tr.NetworkID = networkID
				out.Transitions = append(out.Transitions, *tr)
			}
		}

		if poll.HasConfiguredPeers {
			configured := make(map[string]struct{}, len(poll.ConfiguredAuthorityIDs))
			for _, id := range poll.ConfiguredAuthorityIDs {
				if id != "" {
					configured[id] = struct{}{}
				}
			}
			for id, node := range byID {
				if !node.PollManaged {
					continue
				}
				if _, ok := configured[id]; ok {
					continue
				}
				if _, err := db.Exec(txCtx,
					"delete from servers where network_id = ? and server_id = ? and poll_managed = ?",
					networkID, id, true,
				); err != nil {
					return mapDBError(err)
				}
				delete(byID, id)
			}
		}

		nextList := make([]fleet.ServerNode, 0, len(byID))
		for _, n := range byID {
			nextList = append(nextList, n)
		}
		out.NextDigest = fleet.BuildAuthorityDigestSummary(nextList)
		return nil
	})
	if err != nil {
		return fleet.PollTransitionResult{}, err
	}
	return out, nil
}

func clampColumnUTF8(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxBytes {
		return s
	}
	end := 0
	for i, r := range s {
		rLen := utf8.RuneLen(r)
		if i+rLen > maxBytes {
			break
		}
		end = i + rLen
	}
	return s[:end]
}

// SweepStaleServers marks persisted servers whose last_contact_at has exceeded
// policy.StaleAfter as stale while preserving all last known values.
func (FleetStore) SweepStaleServers(
	ctx context.Context,
	now time.Time,
	policy fleet.FreshnessPolicy,
) ([]fleet.ServerTransition, error) {
	policy = policy.Normalized()
	nowUTC := now.UTC()
	cutoffMs := nowUTC.Add(-policy.StaleAfter).UnixMilli()

	type countRow struct {
		Cnt int `db:"cnt"`
	}
	cnt, err := db.SelectOne[countRow](ctx,
		"select count(*) as cnt from servers where freshness in ('fresh', 'confirmed_down') and stale = ? and last_contact_at is not null and last_contact_at <= ?",
		false, cutoffMs,
	)
	if err != nil {
		return nil, mapDBError(err)
	}
	if cnt.Cnt == 0 {
		return nil, nil
	}

	var transitions []fleet.ServerTransition
	err = db.Transaction(ctx, func(txCtx context.Context) error {
		query := "select " + serverSelectColumns + " from servers where freshness in ('fresh', 'confirmed_down') and stale = ? and last_contact_at is not null and last_contact_at <= ? order by network_id asc, server_id asc"
		if db.From(txCtx).Dialect() == db.Postgres {
			query += " for update"
		}
		rows, err := db.Select[serverRow](txCtx, query, false, cutoffMs)
		if err != nil {
			return mapDBError(err)
		}
		for _, r := range rows {
			node, err := toDomainServer(r)
			if err != nil {
				return err
			}
			updated, tr := fleet.EvaluateNodeFreshness(node, nowUTC, policy)
			if tr == nil {
				continue
			}
			res, err := db.Exec(txCtx, `
				update servers
				set freshness = ?, stale = ?, stale_since = ?, updated_at = ?
				where network_id = ? and server_id = ? and stale = ?
			`,
				string(updated.Freshness),
				updated.Stale,
				updated.StaleSince,
				nowUTC,
				r.NetworkID,
				r.ServerID,
				false,
			)
			if err != nil {
				return mapDBError(err)
			}
			affected, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if affected == 1 {
				tr.NetworkID = r.NetworkID
				transitions = append(transitions, *tr)
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		return nil, err
	}
	return transitions, err
}
