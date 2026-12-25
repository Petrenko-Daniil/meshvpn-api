package fleet_test

import (
	"context"
	"errors"
	"math"
	gosync "sync"
	"testing"
	"time"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/fleet"
	"meshvpn.local/admin-api/internal/domain/realtime"
)

type fakeClock struct {
	mu syncTimeMu
	t  time.Time
}

type syncTimeMu = gosync.Mutex

func (c *fakeClock) NowUTC(context.Context) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
	return c.t
}

type fakePublisher struct {
	mu     gosync.Mutex
	events []realtime.Event
}

func (p *fakePublisher) Publish(_ context.Context, ev realtime.Event) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.events = append(p.events, ev)
	return nil
}

func (p *fakePublisher) Take() []realtime.Event {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := append([]realtime.Event(nil), p.events...)
	p.events = nil
	return out
}

type fakeReportSource struct {
	mu      gosync.Mutex
	results map[string]fleet.NetworkPollResult
	errs    map[string]error
}

func (s *fakeReportSource) PollNetwork(_ context.Context, networkID string) (fleet.NetworkPollResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err, ok := s.errs[networkID]; ok && err != nil {
		return fleet.NetworkPollResult{}, err
	}
	return s.results[networkID], nil
}

type memFleetStore struct {
	mu       gosync.Mutex
	networks map[string]fleet.Network
	servers  map[string]map[string]fleet.ServerNode
}

func newMemFleetStore(nets ...string) *memFleetStore {
	s := &memFleetStore{
		networks: make(map[string]fleet.Network),
		servers:  make(map[string]map[string]fleet.ServerNode),
	}
	for _, n := range nets {
		s.networks[n] = fleet.Network{ID: n, Name: n}
		s.servers[n] = make(map[string]fleet.ServerNode)
	}
	return s
}

func (s *memFleetStore) SeedServer(networkID string, n fleet.ServerNode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.servers[networkID] == nil {
		s.servers[networkID] = make(map[string]fleet.ServerNode)
	}
	s.servers[networkID][n.ID] = fleet.NormalizeServerDefaults(n)
}

func (s *memFleetStore) ListNetworksForOperator(context.Context, int64) ([]fleet.Network, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []fleet.Network
	for _, n := range s.networks {
		out = append(out, n)
	}
	return out, nil
}

func (s *memFleetStore) ListServers(_ context.Context, networkID string) ([]fleet.ServerNode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	byID := s.servers[networkID]
	out := make([]fleet.ServerNode, 0, len(byID))
	for _, n := range byID {
		out = append(out, n)
	}
	return out, nil
}

func (s *memFleetStore) GetServer(_ context.Context, networkID, serverID string) (fleet.ServerNode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.servers[networkID][serverID]
	if !ok {
		return fleet.ServerNode{}, domain.ErrNotFound
	}
	return n, nil
}

func (s *memFleetStore) ApplyNetworkPoll(
	_ context.Context,
	poll fleet.NetworkPollResult,
	now time.Time,
	policy fleet.FreshnessPolicy,
) (fleet.PollTransitionResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	networkID := poll.NetworkID
	byID, ok := s.servers[networkID]
	if !ok {
		return fleet.PollTransitionResult{}, domain.ErrNotFound
	}
	prevList := make([]fleet.ServerNode, 0, len(byID))
	for _, n := range byID {
		prevList = append(prevList, n)
	}
	out := fleet.PollTransitionResult{
		PrevDigest: fleet.BuildAuthorityDigestSummary(prevList),
	}
	for _, rep := range poll.Reports {
		var exPtr *fleet.ServerNode
		if ex, ok := byID[rep.ServerID]; ok {
			if fleet.IsStaleObservation(ex, rep, now) {
				continue
			}
			cp := ex
			exPtr = &cp
		}
		updated, tr := fleet.ApplyReportToNode(exPtr, rep, now, policy)
		if exPtr != nil {
			updated.PollManaged = exPtr.PollManaged
		} else {
			updated.PollManaged = true
		}
		byID[rep.ServerID] = updated
		if tr != nil {
			tr.NetworkID = networkID
			out.Transitions = append(out.Transitions, *tr)
		}
	}
	if poll.HasConfiguredPeers {
		configured := make(map[string]struct{}, len(poll.ConfiguredAuthorityIDs))
		for _, id := range poll.ConfiguredAuthorityIDs {
			configured[id] = struct{}{}
		}
		for id, n := range byID {
			if !n.PollManaged {
				continue
			}
			if _, ok := configured[id]; !ok {
				delete(byID, id)
			}
		}
	}
	nextList := make([]fleet.ServerNode, 0, len(byID))
	for _, n := range byID {
		nextList = append(nextList, n)
	}
	out.NextDigest = fleet.BuildAuthorityDigestSummary(nextList)
	return out, nil
}

func (s *memFleetStore) SweepStaleServers(_ context.Context, now time.Time, policy fleet.FreshnessPolicy) ([]fleet.ServerTransition, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []fleet.ServerTransition
	for netID, byID := range s.servers {
		for id, n := range byID {
			updated, tr := fleet.EvaluateNodeFreshness(n, now, policy)
			if tr != nil {
				byID[id] = updated
				tr.NetworkID = netID
				out = append(out, *tr)
			}
		}
	}
	return out, nil
}

func ownerSubject(netID string) *authz.Subject {
	return &authz.Subject{
		OperatorID:   1,
		Handle:       "owner-1",
		GlobalRole:   authz.RoleOwner,
		NetworkRoles: map[string]authz.Role{netID: authz.RoleOwner},
	}
}

func TestFreshnessLifecycleTimerAndConnectionLossPreserveLastValues(t *testing.T) {
	ctx := context.Background()
	netID := "net-freshness-01"
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	clk := &fakeClock{t: t0}
	pub := &fakePublisher{}
	store := newMemFleetStore(netID)
	src := &fakeReportSource{results: map[string]fleet.NetworkPollResult{}}

	// Seed a regular exit node that has never reported (awaits ADR-0038).
	store.SeedServer(netID, fleet.ServerNode{
		ID:     "exit-node-1",
		Name:   "exit-1",
		IP:     "198.51.100.10",
		Role:   "exit",
		Status: fleet.StatusUnknown,
	})

	svc := fleet.NewService(store, authz.NewDefaultPolicy())
	svc.Configure(fleet.Options{
		Clock:        clk,
		ReportSource: src,
		Realtime:     pub,
		Policy: fleet.FreshnessPolicy{
			StaleAfter:   60 * time.Second,
			DownAfter:    180 * time.Second,
			DownFailures: 3,
		},
	})

	sub := ownerSubject(netID)

	// 1. Before any authority poll: exit-node-1 is never_reported, traffic is unavailable.
	sum0, err := svc.GetSummary(ctx, sub, netID)
	if err != nil {
		t.Fatalf("GetSummary initial: %v", err)
	}
	if sum0.StatusCounts.Total != 1 || sum0.StatusCounts.NeverReported != 1 {
		t.Fatalf("unexpected initial counts: %+v", sum0.StatusCounts)
	}
	if sum0.Traffic.Status != fleet.TrafficUnavailable || sum0.Traffic.RxMbps != nil || sum0.Traffic.TxMbps != nil {
		t.Fatalf("expected unavailable traffic with nil rates, got %+v", sum0.Traffic)
	}

	// Advancing clock does NOT make never_reported become stale.
	clk.Advance(120 * time.Second)
	swept, err := svc.SweepStale(ctx)
	if err != nil || len(swept) != 0 {
		t.Fatalf("never_reported must not sweep to stale: swept=%+v err=%v", swept, err)
	}

	// 2. First healthy poll for authority auth-1 -> transitions to fresh and emits event.
	tPoll1 := clk.NowUTC(ctx)
	src.results[netID] = fleet.NetworkPollResult{
		NetworkID: netID,
		Reports: []fleet.NodeReport{{
			ServerID:   "auth-1",
			Name:       "authority-1",
			Address:    "192.0.2.10",
			Role:       "authority",
			Reachable:  true,
			Healthy:    true,
			ObservedAt: tPoll1,
			Authority: &fleet.AuthorityHealth{
				OK:          true,
				NetworkID:   netID,
				AuthorityID: "auth-1",
				TimeHLC:     123456,
				ChainHead:   "head-aaa",
				OpsDigest:   "ops-111",
				ProtoMin:    1,
				ProtoMax:    1,
			},
		}},
	}
	if _, err := svc.PollNetwork(ctx, netID); err != nil {
		t.Fatalf("PollNetwork 1: %v", err)
	}
	evs := pub.Take()
	if len(evs) != 2 || evs[0].Type != fleet.EventServerStatusChanged || evs[0].Payload["freshness"] != fleet.FreshnessFresh || evs[1].Type != fleet.EventAuthorityDigestChanged || evs[1].Payload["status"] != fleet.DigestInSync {
		t.Fatalf("expected status_changed->fresh and digest_changed->in_sync events, got %+v", evs)
	}

	// 3. Advance clock by StaleAfter (60s) without polling -> timer sweep marks stale
	// and preserves last known authority values, emitting fleet.server.stale once.
	clk.Advance(60 * time.Second)
	swept, err = svc.SweepStale(ctx)
	if err != nil || len(swept) != 1 {
		t.Fatalf("expected 1 stale transition on timer sweep, got swept=%+v err=%v", swept, err)
	}
	evs = pub.Take()
	if len(evs) != 1 || evs[0].Type != fleet.EventServerStale || evs[0].Payload["reason"] != "timer" {
		t.Fatalf("expected fleet.server.stale(timer), got %+v", evs)
	}
	// Second sweep at same/later time must NOT duplicate the stale event.
	clk.Advance(10 * time.Second)
	swept, err = svc.SweepStale(ctx)
	if err != nil || len(swept) != 0 || len(pub.Take()) != 0 {
		t.Fatalf("expected idempotent second sweep, got %+v", swept)
	}

	srv1, err := svc.GetServer(ctx, sub, netID, "auth-1")
	if err != nil {
		t.Fatal(err)
	}
	wantLastContact := tPoll1.UnixMilli()
	wantStaleSince := tPoll1.Add(60 * time.Second).UnixMilli()
	if srv1.Freshness != fleet.FreshnessStale || !srv1.Stale || srv1.LastContactAt == nil || *srv1.LastContactAt != wantLastContact || srv1.StaleSince == nil || *srv1.StaleSince != wantStaleSince {
		t.Fatalf("unexpected stale server state: %+v", srv1)
	}
	if srv1.Authority == nil || srv1.Authority.ChainHead != "head-aaa" || srv1.Authority.OpsDigest != "ops-111" || srv1.Status != fleet.StatusHealthy {
		t.Fatalf("last known values must be preserved on stale: %+v", srv1)
	}

	// 4. Recovery poll brings auth-1 back to fresh.
	tPoll2 := clk.Advance(10 * time.Second)
	src.results[netID].Reports[0].ObservedAt = tPoll2
	if _, err := svc.PollNetwork(ctx, netID); err != nil {
		t.Fatalf("PollNetwork recover: %v", err)
	}
	evs = pub.Take()
	if len(evs) != 1 || evs[0].Type != fleet.EventServerStatusChanged || evs[0].Payload["freshness"] != fleet.FreshnessFresh {
		t.Fatalf("expected recovery event, got %+v", evs)
	}

	// 5. Connection loss BEFORE StaleAfter marks stale immediately while preserving
	// lastContactAt and last known values; sustained failures reach confirmed_down.
	tLoss1 := clk.Advance(15 * time.Second) // < 60s StaleAfter
	src.results[netID] = fleet.NetworkPollResult{
		NetworkID: netID,
		Reports: []fleet.NodeReport{{
			ServerID:   "auth-1",
			Role:       "authority",
			Reachable:  false,
			ObservedAt: tLoss1,
			Err:        errors.New("dial timeout"),
		}},
	}
	if _, err := svc.PollNetwork(ctx, netID); err != nil {
		t.Fatalf("PollNetwork loss 1: %v", err)
	}
	evs = pub.Take()
	if len(evs) != 1 || evs[0].Type != fleet.EventServerStale || evs[0].Payload["reason"] != "connection_lost" {
		t.Fatalf("expected connection_lost stale event, got %+v", evs)
	}
	srvAfterLoss1, _ := svc.GetServer(ctx, sub, netID, "auth-1")
	if !srvAfterLoss1.Stale || srvAfterLoss1.Freshness != fleet.FreshnessStale || *srvAfterLoss1.LastContactAt != tPoll2.UnixMilli() || *srvAfterLoss1.StaleSince != tLoss1.UnixMilli() {
		t.Fatalf("unexpected state after connection loss: %+v", srvAfterLoss1)
	}
	if srvAfterLoss1.Authority == nil || srvAfterLoss1.Authority.ChainHead != "head-aaa" {
		t.Fatalf("last known authority metadata lost on failure: %+v", srvAfterLoss1)
	}

	// 2nd failure (at +30s) -> still stale.
	src.results[netID].Reports[0].ObservedAt = clk.Advance(30 * time.Second)
	if _, err := svc.PollNetwork(ctx, netID); err != nil {
		t.Fatal(err)
	}
	if len(pub.Take()) != 0 {
		t.Fatal("expected no duplicate event on 2nd failure while stale")
	}

	// 3rd failure at +180s from firstFailureAt -> transitions to confirmed_down!
	src.results[netID].Reports[0].ObservedAt = clk.Advance(155 * time.Second)
	if _, err := svc.PollNetwork(ctx, netID); err != nil {
		t.Fatal(err)
	}
	evs = pub.Take()
	if len(evs) != 1 || evs[0].Type != fleet.EventServerStatusChanged || evs[0].Payload["freshness"] != fleet.FreshnessConfirmedDown || evs[0].Payload["status"] != fleet.StatusDown {
		t.Fatalf("expected confirmed_down event, got %+v", evs)
	}
	srvDown, _ := svc.GetServer(ctx, sub, netID, "auth-1")
	if srvDown.Freshness != fleet.FreshnessConfirmedDown || srvDown.Status != fleet.StatusDown || !srvDown.Stale || srvDown.Authority == nil || srvDown.Authority.ChainHead != "head-aaa" {
		t.Fatalf("unexpected confirmed_down server: %+v", srvDown)
	}

	// Explicit OK=false response immediately sets confirmed_down with fresh contact.
	tExplicitDown := clk.Advance(10 * time.Second)
	src.results[netID] = fleet.NetworkPollResult{
		NetworkID: netID,
		Reports: []fleet.NodeReport{{
			ServerID:   "auth-1",
			Role:       "authority",
			Reachable:  true,
			Healthy:    false,
			ObservedAt: tExplicitDown,
			Authority: &fleet.AuthorityHealth{
				OK:          false,
				NetworkID:   netID,
				AuthorityID: "auth-1",
				ChainHead:   "head-aaa",
				OpsDigest:   "ops-111",
			},
		}},
	}
	if _, err := svc.PollNetwork(ctx, netID); err != nil {
		t.Fatal(err)
	}
	srvExplicitDown, _ := svc.GetServer(ctx, sub, netID, "auth-1")
	if srvExplicitDown.Freshness != fleet.FreshnessConfirmedDown || srvExplicitDown.Stale || *srvExplicitDown.LastContactAt != tExplicitDown.UnixMilli() {
		t.Fatalf("unexpected explicit OK=false state: %+v", srvExplicitDown)
	}
}

func TestSummaryDigestDivergenceCoverageTrafficAndAuthz(t *testing.T) {
	ctx := context.Background()
	netID := "net-summary-01"
	otherNet := "net-other-02"
	now := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)
	clk := &fakeClock{t: now}
	pub := &fakePublisher{}
	store := newMemFleetStore(netID, otherNet)
	src := &fakeReportSource{results: map[string]fleet.NetworkPollResult{}}

	// Two never-reported non-authority nodes + two authority nodes.
	store.SeedServer(netID, fleet.ServerNode{ID: "entry-1", Name: "entry-1", Role: "entry", Status: fleet.StatusUnknown})
	store.SeedServer(netID, fleet.ServerNode{ID: "exit-1", Name: "exit-1", Role: "exit", Status: fleet.StatusUnknown})

	svc := fleet.NewService(store, authz.NewDefaultPolicy())
	svc.Configure(fleet.Options{Clock: clk, ReportSource: src, Realtime: pub})

	src.results[netID] = fleet.NetworkPollResult{
		NetworkID: netID,
		Reports: []fleet.NodeReport{
			{
				ServerID: "auth-1", Name: "auth-1", Address: "192.0.2.1", Role: "authority",
				Reachable: true, Healthy: true, ObservedAt: now,
				Authority: &fleet.AuthorityHealth{OK: true, NetworkID: netID, AuthorityID: "auth-1", ChainHead: "h1", OpsDigest: "d1", ProtoMin: 1, ProtoMax: 1},
			},
			{
				ServerID: "auth-2", Name: "auth-2", Address: "192.0.2.2", Role: "authority",
				Reachable: true, Healthy: true, ObservedAt: now,
				Authority: &fleet.AuthorityHealth{OK: true, NetworkID: netID, AuthorityID: "auth-2", ChainHead: "h1", OpsDigest: "d2", ProtoMin: 1, ProtoMax: 1},
			},
		},
	}
	if _, err := svc.PollNetwork(ctx, netID); err != nil {
		t.Fatal(err)
	}
	evs := pub.Take()
	hasDigestEvent := false
	for _, ev := range evs {
		if ev.Type == fleet.EventAuthorityDigestChanged {
			hasDigestEvent = true
		}
	}
	if !hasDigestEvent {
		t.Fatalf("expected fleet.authority.digest_changed event, got %+v", evs)
	}

	sub := ownerSubject(netID)
	sum, err := svc.GetSummary(ctx, sub, netID)
	if err != nil {
		t.Fatal(err)
	}
	if sum.StatusCounts.Total != 4 || sum.StatusCounts.Fresh != 2 || sum.StatusCounts.NeverReported != 2 {
		t.Fatalf("unexpected status counts: %+v", sum.StatusCounts)
	}
	if sum.Coverage.TotalNodes != 4 || sum.Coverage.ReportedNodes != 2 || sum.Coverage.FreshNodes != 2 || math.Abs(sum.Coverage.CoverageRatio-0.5) > 1e-9 {
		t.Fatalf("unexpected coverage: %+v", sum.Coverage)
	}
	if sum.AuthorityDigest.Status != fleet.DigestDivergent || !sum.AuthorityDigest.Divergent || !sum.AuthorityDigest.ChainHeadMatch || sum.AuthorityDigest.OpsDigestMatch {
		t.Fatalf("expected divergent OpsDigest with matching ChainHead, got %+v", sum.AuthorityDigest)
	}
	if len(sum.AuthorityDigest.DistinctDigests) != 2 || len(sum.AuthorityDigest.Authorities) != 2 {
		t.Fatalf("unexpected digest details: %+v", sum.AuthorityDigest)
	}
	if sum.Traffic.Status != fleet.TrafficUnavailable || sum.Traffic.RxMbps != nil || sum.Traffic.TxMbps != nil {
		t.Fatalf("expected unavailable traffic, got %+v", sum.Traffic)
	}

	// Ungranted network must fail with ErrNotFound; missing permission with ErrForbidden.
	if _, err := svc.GetSummary(ctx, sub, otherNet); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("foreign network: got %v, want ErrNotFound", err)
	}
	restricted := fleet.NewService(store, authz.NewPolicy(map[authz.Role][]authz.Permission{
		authz.RoleOwner: {authz.PermNetworksList},
	}))
	if _, err := restricted.GetSummary(ctx, sub, netID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("missing servers:read: got %v, want ErrForbidden", err)
	}
}

type failingFirstPublisher struct {
	mu       gosync.Mutex
	failOnce bool
	events   []realtime.Event
}

func (p *failingFirstPublisher) Publish(_ context.Context, ev realtime.Event) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failOnce {
		p.failOnce = false
		return errors.New("reverb transient error")
	}
	p.events = append(p.events, ev)
	return nil
}

type delayedReportSource struct {
	mu       gosync.Mutex
	delayFor map[string]time.Duration
	results  map[string]fleet.NetworkPollResult
}

func (s *delayedReportSource) PollNetwork(ctx context.Context, networkID string) (fleet.NetworkPollResult, error) {
	s.mu.Lock()
	d := s.delayFor[networkID]
	res := s.results[networkID]
	s.mu.Unlock()
	if d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
			return fleet.NetworkPollResult{}, ctx.Err()
		}
	}
	return res, nil
}

func TestMonotonicityPublishResilienceDivergentUpdatesAndTimeouts(t *testing.T) {
	ctx := context.Background()
	netID := "net-monotonic-01"
	hungNet := "net-hung-02"
	t0 := time.Date(2026, 12, 25, 15, 0, 0, 0, time.UTC)
	clk := &fakeClock{t: t0}
	pub := &failingFirstPublisher{failOnce: true}
	store := newMemFleetStore(netID, hungNet)

	// Seed an operator-owned server that must never be deleted by poll pruning.
	store.SeedServer(netID, fleet.ServerNode{ID: "op-exit-1", Name: "op-exit-1", Role: "exit", Status: fleet.StatusUnknown})
	// Seed a fresh server in hungNet that should still be swept to stale when hungNet times out.
	lastOld := t0.Add(-120 * time.Second).UnixMilli()
	store.SeedServer(hungNet, fleet.ServerNode{
		ID:            "hung-auth",
		Name:          "hung-auth",
		Role:          "authority",
		Status:        fleet.StatusHealthy,
		Freshness:     fleet.FreshnessFresh,
		LastContactAt: &lastOld,
	})

	src := &delayedReportSource{
		delayFor: map[string]time.Duration{hungNet: 500 * time.Millisecond},
		results:  map[string]fleet.NetworkPollResult{},
	}

	svc := fleet.NewService(store, authz.NewDefaultPolicy())
	svc.Configure(fleet.Options{
		Clock:           clk,
		ReportSource:    src,
		Realtime:        pub,
		PollTimeout:     40 * time.Millisecond,
		PollAllBudget:   150 * time.Millisecond,
		PollConcurrency: 2,
		NetworkLister:   func(context.Context) ([]string, error) { return []string{hungNet, netID}, nil },
		Policy: fleet.FreshnessPolicy{
			StaleAfter:   60 * time.Second,
			DownAfter:    120 * time.Second,
			DownFailures: 2,
		},
	})

	// 1. Poll with 2 divergent authorities; first Publish fails, yet remaining transition
	// AND authority digest event must STILL be published!
	tFresh := t0.Add(30 * time.Second)
	clk.Advance(30 * time.Second)
	src.results[netID] = fleet.NetworkPollResult{
		NetworkID:              netID,
		HasConfiguredPeers:     true,
		ConfiguredAuthorityIDs: []string{"auth-1", "auth-2"},
		Reports: []fleet.NodeReport{
			{
				ServerID: "auth-1", Name: "auth-1", Address: "192.0.2.1", Role: "authority",
				Reachable: true, Healthy: true, ObservedAt: tFresh,
				Authority: &fleet.AuthorityHealth{OK: true, NetworkID: netID, AuthorityID: "auth-1", ChainHead: "h1", OpsDigest: "d1"},
			},
			{
				ServerID: "auth-2", Name: "auth-2", Address: "192.0.2.2", Role: "authority",
				Reachable: true, Healthy: true, ObservedAt: tFresh,
				Authority: &fleet.AuthorityHealth{OK: true, NetworkID: netID, AuthorityID: "auth-2", ChainHead: "h1", OpsDigest: "d2"},
			},
		},
	}

	// PollAllNetworks runs hungNet + netID concurrently; hungNet times out at 40ms,
	// netID publishes transitions (first publish fails, yet remaining transition +
	// digest_changed still publish), and SweepStale still marks hung-auth stale!
	report := svc.PollAllNetworks(ctx)
	if report.Networks != 2 || report.Failed != 2 {
		t.Fatalf("unexpected PollAllNetworks report (expected timeout + publish error): %+v", report)
	}
	hungSrv, _ := store.GetServer(ctx, hungNet, "hung-auth")
	if hungSrv.Freshness != fleet.FreshnessStale || !hungSrv.Stale {
		t.Fatalf("expected SweepStale to still mark hung-auth stale despite hung poll, got %+v", hungSrv)
	}
	if len(pub.events) != 3 {
		// 1st server transition failed publish; 2nd server transition + digest_changed + hung-auth stale = 3 published!
		t.Fatalf("expected 3 published events despite first publish error, got %d: %+v", len(pub.events), pub.events)
	}
	pub.events = nil

	// Second PollAllNetworks without publish error confirms hungNet timeout does not block netID.
	tFresh2 := clk.Advance(5 * time.Second)
	src.results[netID].Reports[0].ObservedAt = tFresh2
	src.results[netID].Reports[1].ObservedAt = tFresh2
	report2 := svc.PollAllNetworks(ctx)
	if report2.Networks != 2 || report2.Polled != 1 || report2.Failed != 1 {
		t.Fatalf("expected hungNet failed and netID polled, got %+v", report2)
	}
	tFresh = tFresh2

	// 2. Monotonicity: older observation (t0 < tFresh) must NOT overwrite auth-1.
	src.results[netID] = fleet.NetworkPollResult{
		NetworkID:              netID,
		HasConfiguredPeers:     true,
		ConfiguredAuthorityIDs: []string{"auth-1", "auth-2"},
		Reports: []fleet.NodeReport{
			{
				ServerID: "auth-1", Name: "auth-1", Address: "192.0.2.1", Role: "authority",
				Reachable: false, ObservedAt: t0, Err: errors.New("stale failure"),
			},
		},
	}
	if _, err := svc.PollNetwork(ctx, netID); err != nil {
		t.Fatalf("PollNetwork old observation: %v", err)
	}
	a1, _ := store.GetServer(ctx, netID, "auth-1")
	if a1.Freshness != fleet.FreshnessFresh || a1.LastContactAt == nil || *a1.LastContactAt != tFresh.UnixMilli() {
		t.Fatalf("older observation overwrote fresher state: %+v", a1)
	}
	if len(pub.events) != 0 {
		t.Fatalf("expected no events for ignored stale observation, got %+v", pub.events)
	}

	// 3. Digest change while ALREADY divergent still publishes fleet.authority.digest_changed.
	tNext := clk.Advance(10 * time.Second)
	src.results[netID] = fleet.NetworkPollResult{
		NetworkID:              netID,
		HasConfiguredPeers:     true,
		ConfiguredAuthorityIDs: []string{"auth-1", "auth-2"},
		Reports: []fleet.NodeReport{
			{
				ServerID: "auth-2", Name: "auth-2", Address: "192.0.2.2", Role: "authority",
				Reachable: true, Healthy: true, ObservedAt: tNext,
				Authority: &fleet.AuthorityHealth{OK: true, NetworkID: netID, AuthorityID: "auth-2", ChainHead: "h2", OpsDigest: "d3"},
			},
		},
	}
	if _, err := svc.PollNetwork(ctx, netID); err != nil {
		t.Fatalf("PollNetwork divergent update: %v", err)
	}
	if len(pub.events) != 1 || pub.events[0].Type != fleet.EventAuthorityDigestChanged {
		t.Fatalf("expected digest_changed event when digest updates while already divergent, got %+v", pub.events)
	}
	pub.events = nil

	// 4. Removing auth-2 from ConfiguredAuthorityIDs prunes auth-2 (poll-managed) from summary
	// while keeping operator-owned op-exit-1!
	tPrune := clk.Advance(10 * time.Second)
	src.results[netID] = fleet.NetworkPollResult{
		NetworkID:              netID,
		HasConfiguredPeers:     true,
		ConfiguredAuthorityIDs: []string{"auth-1"},
		Reports: []fleet.NodeReport{
			{
				ServerID: "auth-1", Name: "auth-1", Address: "192.0.2.1", Role: "authority",
				Reachable: true, Healthy: true, ObservedAt: tPrune,
				Authority: &fleet.AuthorityHealth{OK: true, NetworkID: netID, AuthorityID: "auth-1", ChainHead: "h1", OpsDigest: "d1"},
			},
		},
	}
	if _, err := svc.PollNetwork(ctx, netID); err != nil {
		t.Fatalf("PollNetwork prune auth-2: %v", err)
	}
	sum, err := svc.GetSummary(ctx, ownerSubject(netID), netID)
	if err != nil {
		t.Fatal(err)
	}
	if sum.StatusCounts.Total != 2 || sum.AuthorityDigest.AuthorityCount != 1 || sum.AuthorityDigest.Status != fleet.DigestInSync {
		t.Fatalf("expected auth-2 pruned and op-exit-1 preserved, got summary %+v", sum)
	}
}
