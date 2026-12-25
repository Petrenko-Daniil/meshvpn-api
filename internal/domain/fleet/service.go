package fleet

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/realtime"
)

// Store provides read and monitoring-state persistence for networks and servers.
type Store interface {
	ListNetworksForOperator(ctx context.Context, operatorID int64) ([]Network, error)
	ListServers(ctx context.Context, networkID string) ([]ServerNode, error)
	GetServer(ctx context.Context, networkID, serverID string) (ServerNode, error)
	ApplyNetworkPoll(ctx context.Context, networkID string, reports []NodeReport, now time.Time, policy FreshnessPolicy) (PollTransitionResult, error)
	SweepStaleServers(ctx context.Context, now time.Time, policy FreshnessPolicy) ([]ServerTransition, error)
}

// ReportSource fetches node health observations for a network (for example, via
// authority GET /v1/health).
type ReportSource interface {
	PollNetwork(ctx context.Context, networkID string) (NetworkPollResult, error)
}

// NetworkLister lists network IDs that should be polled periodically.
type NetworkLister func(ctx context.Context) ([]string, error)

// Options configures optional monitoring dependencies on Service.
type Options struct {
	Clock         domain.Clock
	ReportSource  ReportSource
	Realtime      realtime.Publisher
	NetworkLister NetworkLister
	Policy        FreshnessPolicy
}

// Service implements authorized reads of networks, servers, and fleet summaries,
// as well as periodic health polling, staleness sweeping, and realtime event emission.
type Service struct {
	store         Store
	policy        *authz.Policy
	clock         domain.Clock
	source        ReportSource
	realtime      realtime.Publisher
	networkLister NetworkLister
	freshness     FreshnessPolicy
	seq           atomic.Int64
}

// NewService constructs a fleet Service.
func NewService(store Store, policy *authz.Policy) *Service {
	return &Service{
		store:     store,
		policy:    policy,
		clock:     domain.SystemClock{},
		freshness: FreshnessPolicy{}.Normalized(),
	}
}

// Configure applies optional runtime dependencies for polling, clock injection,
// freshness thresholds, and realtime event publishing.
func (s *Service) Configure(opts Options) {
	if opts.Clock != nil {
		s.clock = opts.Clock
	}
	if opts.ReportSource != nil {
		s.source = opts.ReportSource
	}
	if opts.Realtime != nil {
		s.realtime = opts.Realtime
	}
	if opts.NetworkLister != nil {
		s.networkLister = opts.NetworkLister
	}
	if opts.Policy != (FreshnessPolicy{}) {
		s.freshness = opts.Policy.Normalized()
	}
}

// SetClock sets the injectable clock used by fleet operations.
func (s *Service) SetClock(clk domain.Clock) {
	if clk != nil {
		s.clock = clk
	}
}

// SetReportSource configures the ReportSource used by PollNetwork and PollAllNetworks.
func (s *Service) SetReportSource(src ReportSource) {
	s.source = src
}

// SetRealtime configures the realtime publisher for status and staleness events.
func (s *Service) SetRealtime(pub realtime.Publisher) {
	s.realtime = pub
}

// SetNetworkLister configures the callback used by PollAllNetworks.
func (s *Service) SetNetworkLister(fn NetworkLister) {
	s.networkLister = fn
}

// SetFreshnessPolicy configures the stale and confirmed-down thresholds.
func (s *Service) SetFreshnessPolicy(p FreshnessPolicy) {
	s.freshness = p.Normalized()
}

// ListNetworks returns only networks granted to sub.
func (s *Service) ListNetworks(ctx context.Context, sub *authz.Subject) ([]Network, error) {
	if err := s.policy.Authorize(sub, authz.PermNetworksList); err != nil {
		return nil, err
	}
	items, err := s.store.ListNetworksForOperator(ctx, sub.OperatorID)
	if err != nil {
		return nil, err
	}
	if items == nil {
		items = []Network{}
	}
	return items, nil
}

// ListServers returns servers in networkID if sub is granted access to networkID.
// An ungranted networkID returns domain.ErrNotFound (404), never 403.
func (s *Service) ListServers(ctx context.Context, sub *authz.Subject, networkID string) (ServerListResponse, error) {
	if err := s.policy.AuthorizeNetwork(sub, networkID, authz.PermServersRead); err != nil {
		return ServerListResponse{}, err
	}
	items, err := s.store.ListServers(ctx, networkID)
	if err != nil {
		return ServerListResponse{}, err
	}
	if items == nil {
		items = []ServerNode{}
	}
	now := s.currentTime(ctx)
	var newest int64
	for i := range items {
		items[i], _ = EvaluateNodeFreshness(items[i], now, s.freshness)
		if items[i].UpdatedAt > newest {
			newest = items[i].UpdatedAt
		}
	}
	return ServerListResponse{
		Items:     items,
		UpdatedAt: newest,
	}, nil
}

const maxServerIDLen = 128

// GetServer returns one server in networkID if sub is granted access to networkID.
// An ungranted networkID or unknown serverID returns domain.ErrNotFound (404).
func (s *Service) GetServer(ctx context.Context, sub *authz.Subject, networkID, serverID string) (ServerNode, error) {
	if err := s.policy.AuthorizeNetwork(sub, networkID, authz.PermServersRead); err != nil {
		return ServerNode{}, err
	}
	if serverID == "" || len(serverID) > maxServerIDLen {
		return ServerNode{}, domain.ErrNotFound
	}
	srv, err := s.store.GetServer(ctx, networkID, serverID)
	if err != nil {
		return ServerNode{}, err
	}
	srv, _ = EvaluateNodeFreshness(srv, s.currentTime(ctx), s.freshness)
	return srv, nil
}

// GetSummary returns the fleet monitoring summary for networkID if sub is
// granted access to networkID with PermServersRead.
func (s *Service) GetSummary(ctx context.Context, sub *authz.Subject, networkID string) (FleetSummary, error) {
	if err := s.policy.AuthorizeNetwork(sub, networkID, authz.PermServersRead); err != nil {
		return FleetSummary{}, err
	}
	items, err := s.store.ListServers(ctx, networkID)
	if err != nil {
		return FleetSummary{}, err
	}
	return BuildSummary(networkID, items, s.currentTime(ctx), s.freshness), nil
}

// PollNetwork polls the configured ReportSource for networkID, persists the
// updated server states, and publishes realtime events for any state transitions.
func (s *Service) PollNetwork(ctx context.Context, networkID string) (PollTransitionResult, error) {
	if s.source == nil {
		return PollTransitionResult{}, domain.ErrUnavailable
	}
	pollRes, err := s.source.PollNetwork(ctx, networkID)
	if err != nil {
		return PollTransitionResult{}, err
	}
	now := s.currentTime(ctx)
	res, err := s.store.ApplyNetworkPoll(ctx, networkID, pollRes.Reports, now, s.freshness)
	if err != nil {
		return PollTransitionResult{}, err
	}
	if err := s.publishPollTransitions(ctx, networkID, res, now); err != nil {
		return res, err
	}
	return res, nil
}

// PollAllNetworks polls every network discovered by NetworkLister and sweeps
// elapsed staleness thresholds across all networks.
func (s *Service) PollAllNetworks(ctx context.Context) PollReport {
	var report PollReport
	if s.networkLister != nil && s.source != nil {
		networks, err := s.networkLister(ctx)
		if err != nil {
			report.Errors = append(report.Errors, err)
		} else {
			report.Networks = len(networks)
			for _, netID := range networks {
				res, err := s.PollNetwork(ctx, netID)
				if err != nil {
					report.Failed++
					report.Errors = append(report.Errors, fmt.Errorf("poll fleet network %s: %w", netID, err))
					continue
				}
				report.Polled++
				report.Events += len(res.Transitions)
			}
		}
	}

	swept, err := s.SweepStale(ctx)
	report.Events += len(swept)
	if err != nil {
		report.Errors = append(report.Errors, fmt.Errorf("sweep stale servers: %w", err))
	}
	return report
}

// SweepStale checks persisted fresh servers against the injectable clock and
// marks any expired entries as stale while preserving last known telemetry and
// publishing realtime stale events.
func (s *Service) SweepStale(ctx context.Context) ([]ServerTransition, error) {
	now := s.currentTime(ctx)
	transitions, err := s.store.SweepStaleServers(ctx, now, s.freshness)
	if err != nil {
		return nil, err
	}
	var pubErr error
	for _, tr := range transitions {
		if err := s.publishServerTransition(ctx, tr, now); err != nil && pubErr == nil {
			pubErr = err
		}
	}
	return transitions, pubErr
}

func (s *Service) publishPollTransitions(ctx context.Context, networkID string, res PollTransitionResult, now time.Time) error {
	for _, tr := range res.Transitions {
		tr.NetworkID = networkID
		if err := s.publishServerTransition(ctx, tr, now); err != nil {
			return err
		}
	}
	if res.PrevDigest.Status != res.NextDigest.Status || res.PrevDigest.Divergent != res.NextDigest.Divergent {
		if err := s.publishDigestChange(ctx, networkID, res.PrevDigest, res.NextDigest, now); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) publishServerTransition(ctx context.Context, tr ServerTransition, now time.Time) error {
	if s.realtime == nil {
		return nil
	}
	evType := EventServerStatusChanged
	if tr.NewFreshness == FreshnessStale || (tr.Stale && tr.Reason == "timer") {
		evType = EventServerStale
	}
	ev := realtime.Event{
		Type:      evType,
		NetworkID: tr.NetworkID,
		Seq:       s.seq.Add(1),
		SentAt:    now.UTC().UnixMilli(),
		Payload: map[string]any{
			"serverId":          tr.ServerID,
			"previousFreshness": tr.PreviousFreshness,
			"freshness":         tr.NewFreshness,
			"previousStatus":    tr.PreviousStatus,
			"status":            tr.NewStatus,
			"stale":             tr.Stale,
			"staleSince":        tr.StaleSince,
			"lastContactAt":     tr.LastContactAt,
			"reason":            tr.Reason,
		},
	}
	return s.realtime.Publish(ctx, ev)
}

func (s *Service) publishDigestChange(ctx context.Context, networkID string, prev, next AuthorityDigestSummary, now time.Time) error {
	if s.realtime == nil {
		return nil
	}
	ev := realtime.Event{
		Type:      EventAuthorityDigestChanged,
		NetworkID: networkID,
		Seq:       s.seq.Add(1),
		SentAt:    now.UTC().UnixMilli(),
		Payload: map[string]any{
			"previousStatus":     prev.Status,
			"status":             next.Status,
			"divergent":          next.Divergent,
			"chainHeadMatch":     next.ChainHeadMatch,
			"opsDigestMatch":     next.OpsDigestMatch,
			"authorityCount":     next.AuthorityCount,
			"reportingCount":     next.ReportingCount,
			"distinctChainHeads": next.DistinctHeads,
			"distinctOpsDigests": next.DistinctDigests,
		},
	}
	return s.realtime.Publish(ctx, ev)
}

func (s *Service) currentTime(ctx context.Context) time.Time {
	if s.clock == nil {
		return time.Now().UTC()
	}
	return s.clock.NowUTC(ctx)
}
