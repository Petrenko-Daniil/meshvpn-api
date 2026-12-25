package fleet

import (
	"slices"
	"time"
)

// NormalizeServerDefaults fills canonical default values on n when reading
// legacy or partially populated rows.
func NormalizeServerDefaults(n ServerNode) ServerNode {
	if n.Protocols == nil {
		n.Protocols = []string{}
	}
	if n.Freshness == "" {
		if n.LastContactAt != nil {
			if n.Stale {
				n.Freshness = FreshnessStale
			} else {
				n.Freshness = FreshnessFresh
			}
		} else {
			n.Freshness = FreshnessNeverReported
		}
	}
	if n.TrafficStatus == "" {
		n.TrafficStatus = TrafficUnavailable
	}
	if n.TrafficStatus == TrafficUnavailable {
		n.RxMbps = nil
		n.TxMbps = nil
	}
	if n.Authority != nil {
		cp := *n.Authority
		n.Authority = &cp
	}
	return n
}

// EvaluateNodeFreshness applies time-based staleness rules to n at now without
// discarding last known telemetry. It returns a non-nil ServerTransition if n
// transitioned into the stale state.
func EvaluateNodeFreshness(n ServerNode, now time.Time, policy FreshnessPolicy) (ServerNode, *ServerTransition) {
	policy = policy.Normalized()
	n = NormalizeServerDefaults(n)
	if n.LastContactAt == nil || n.Stale {
		return n, nil
	}
	if n.Freshness != FreshnessFresh && n.Freshness != FreshnessConfirmedDown {
		return n, nil
	}

	staleAt := time.UnixMilli(*n.LastContactAt).UTC().Add(policy.StaleAfter)
	if now.UTC().Before(staleAt) {
		return n, nil
	}

	prevFreshness := n.Freshness
	prevStatus := n.Status
	staleMs := staleAt.UnixMilli()
	n.Stale = true
	n.StaleSince = &staleMs
	if n.Freshness == FreshnessFresh {
		n.Freshness = FreshnessStale
	}

	return n, &ServerTransition{
		ServerID:          n.ID,
		PreviousFreshness: prevFreshness,
		NewFreshness:      n.Freshness,
		PreviousStatus:    prevStatus,
		NewStatus:         n.Status,
		Stale:             n.Stale,
		StaleSince:        cloneInt64Ptr(n.StaleSince),
		LastContactAt:     cloneInt64Ptr(n.LastContactAt),
		Reason:            "timer",
	}
}

func reportObservedTime(rep NodeReport, now time.Time) time.Time {
	obs := rep.ObservedAt.UTC()
	if obs.IsZero() {
		return now.UTC()
	}
	return obs
}

// IsStaleObservation reports whether rep is strictly older than already
// persisted observations on existing and must be ignored to preserve monotonicity.
func IsStaleObservation(existing ServerNode, rep NodeReport, now time.Time) bool {
	obsMs := reportObservedTime(rep, now).UnixMilli()
	if existing.LastContactAt != nil && obsMs < *existing.LastContactAt {
		return true
	}
	if (existing.LastContactAt != nil || existing.FirstFailureAt != nil) && obsMs < existing.UpdatedAt {
		return true
	}
	return false
}

// ApplyReportToNode merges a single ReportSource observation onto existing (or a
// new ServerNode when existing is nil). On connection loss, last known values
// are preserved and marked stale until confirmed_down thresholds are met.
// Older observations (with ObservedAt earlier than persisted contact/update
// timestamps) are ignored so state transitions remain monotonic.
func ApplyReportToNode(existing *ServerNode, rep NodeReport, now time.Time, policy FreshnessPolicy) (ServerNode, *ServerTransition) {
	policy = policy.Normalized()
	nowUTC := now.UTC()
	obsTime := reportObservedTime(rep, nowUTC)
	obsMs := obsTime.UnixMilli()

	var node ServerNode
	if existing == nil {
		name := rep.Name
		if name == "" {
			name = rep.ServerID
		}
		role := rep.Role
		if role == "" {
			role = "authority"
		}
		node = ServerNode{
			ID:            rep.ServerID,
			Name:          name,
			IP:            rep.Address,
			Role:          role,
			Owner:         "operator",
			Status:        StatusUnknown,
			Freshness:     FreshnessNeverReported,
			TrafficStatus: TrafficUnavailable,
			UpdatedAt:     obsMs,
			Protocols:     []string{},
			PollManaged:   true,
		}
	} else {
		node = NormalizeServerDefaults(*existing)
		if IsStaleObservation(node, rep, nowUTC) {
			return node, nil
		}
		if node.IP == "" && rep.Address != "" {
			node.IP = rep.Address
		}
		if node.Name == "" && rep.Name != "" {
			node.Name = rep.Name
		}
		if node.Role == "" && rep.Role != "" {
			node.Role = rep.Role
		}
	}

	prevFreshness := node.Freshness
	prevStatus := node.Status
	prevStale := node.Stale
	var prevAuthOK *bool
	if node.Authority != nil {
		v := node.Authority.OK
		prevAuthOK = &v
	}

	if rep.Reachable {
		node.LastContactAt = &obsMs
		node.UpdatedAt = obsMs
		node.Stale = false
		node.StaleSince = nil
		if rep.Authority != nil {
			cp := *rep.Authority
			node.Authority = &cp
		}

		if rep.Healthy {
			node.Freshness = FreshnessFresh
			node.Status = StatusHealthy
			node.ConsecutiveFailures = 0
			node.FirstFailureAt = nil
			return buildTransition(node, prevFreshness, prevStatus, prevStale, prevAuthOK, "health_ok")
		}

		node.Freshness = FreshnessConfirmedDown
		node.Status = StatusDown
		node.ConsecutiveFailures++
		if node.FirstFailureAt == nil {
			node.FirstFailureAt = &obsMs
		}
		return buildTransition(node, prevFreshness, prevStatus, prevStale, prevAuthOK, "health_not_ok")
	}

	// Connection lost: preserve all last known telemetry and authority values.
	node.UpdatedAt = obsMs
	node.ConsecutiveFailures++
	if node.FirstFailureAt == nil {
		node.FirstFailureAt = &obsMs
	}

	failuresMet := node.ConsecutiveFailures >= policy.DownFailures
	durationMet := obsTime.Sub(time.UnixMilli(*node.FirstFailureAt).UTC()) >= policy.DownAfter

	if node.LastContactAt != nil {
		if !node.Stale {
			staleAt := time.UnixMilli(*node.LastContactAt).UTC().Add(policy.StaleAfter)
			staleMs := obsMs
			if !obsTime.Before(staleAt) {
				staleMs = staleAt.UnixMilli()
			}
			node.Stale = true
			node.StaleSince = &staleMs
		}
		if failuresMet && durationMet {
			node.Freshness = FreshnessConfirmedDown
			node.Status = StatusDown
			return buildTransition(node, prevFreshness, prevStatus, prevStale, prevAuthOK, "confirmed_down_threshold")
		}
		if node.Freshness != FreshnessConfirmedDown {
			node.Freshness = FreshnessStale
		}
		return buildTransition(node, prevFreshness, prevStatus, prevStale, prevAuthOK, "connection_lost")
	}

	// Node has never successfully reported yet.
	if failuresMet && durationMet {
		node.Freshness = FreshnessConfirmedDown
		node.Status = StatusDown
		return buildTransition(node, prevFreshness, prevStatus, prevStale, prevAuthOK, "confirmed_down_threshold")
	}
	return buildTransition(node, prevFreshness, prevStatus, prevStale, prevAuthOK, "")
}

func buildTransition(
	node ServerNode,
	prevFreshness Freshness,
	prevStatus string,
	prevStale bool,
	prevAuthOK *bool,
	reason string,
) (ServerNode, *ServerTransition) {
	authOKChanged := false
	if node.Authority != nil {
		if prevAuthOK == nil || *prevAuthOK != node.Authority.OK {
			authOKChanged = true
		}
	}
	if prevFreshness == node.Freshness && prevStatus == node.Status && prevStale == node.Stale && !authOKChanged {
		return node, nil
	}
	return node, &ServerTransition{
		ServerID:          node.ID,
		PreviousFreshness: prevFreshness,
		NewFreshness:      node.Freshness,
		PreviousStatus:    prevStatus,
		NewStatus:         node.Status,
		Stale:             node.Stale,
		StaleSince:        cloneInt64Ptr(node.StaleSince),
		LastContactAt:     cloneInt64Ptr(node.LastContactAt),
		Reason:            reason,
	}
}

// BuildAuthorityDigestSummary computes authority digest convergence/divergence
// across all authority nodes in nodes.
func BuildAuthorityDigestSummary(nodes []ServerNode) AuthorityDigestSummary {
	authorities := make([]AuthorityNodeDigest, 0)
	headSet := make(map[string]struct{})
	digestSet := make(map[string]struct{})
	reportingCount := 0

	for _, raw := range nodes {
		n := NormalizeServerDefaults(raw)
		if n.Role != "authority" && n.Authority == nil {
			continue
		}
		item := AuthorityNodeDigest{
			ServerID:      n.ID,
			Name:          n.Name,
			Address:       n.IP,
			Freshness:     n.Freshness,
			LastContactAt: cloneInt64Ptr(n.LastContactAt),
			Stale:         n.Stale,
			StaleSince:    cloneInt64Ptr(n.StaleSince),
		}
		if n.Authority != nil {
			okVal := n.Authority.OK
			item.OK = &okVal
			if n.Authority.ChainHead != "" {
				ch := n.Authority.ChainHead
				item.ChainHead = &ch
				headSet[ch] = struct{}{}
			}
			if n.Authority.OpsDigest != "" {
				od := n.Authority.OpsDigest
				item.OpsDigest = &od
				digestSet[od] = struct{}{}
			}
			if n.Authority.TimeHLC > 0 {
				hlc := n.Authority.TimeHLC
				item.TimeHLC = &hlc
			}
			if n.Authority.ProtoMin > 0 {
				pmin := n.Authority.ProtoMin
				item.ProtoMin = &pmin
			}
			if n.Authority.ProtoMax > 0 {
				pmax := n.Authority.ProtoMax
				item.ProtoMax = &pmax
			}
			if n.Authority.ChainHead != "" && n.Authority.OpsDigest != "" {
				reportingCount++
			}
		}
		authorities = append(authorities, item)
	}

	slices.SortFunc(authorities, func(a, b AuthorityNodeDigest) int {
		if a.ServerID < b.ServerID {
			return -1
		}
		if a.ServerID > b.ServerID {
			return 1
		}
		return 0
	})

	distinctHeads := sortedMapKeys(headSet)
	distinctDigests := sortedMapKeys(digestSet)

	out := AuthorityDigestSummary{
		Status:          DigestUnavailable,
		AuthorityCount:  len(authorities),
		ReportingCount:  reportingCount,
		DistinctHeads:   distinctHeads,
		DistinctDigests: distinctDigests,
		Authorities:     authorities,
	}
	if reportingCount == 0 {
		return out
	}

	out.ChainHeadMatch = len(distinctHeads) == 1
	out.OpsDigestMatch = len(distinctDigests) == 1
	out.Divergent = !out.ChainHeadMatch || !out.OpsDigestMatch
	if out.Divergent {
		out.Status = DigestDivergent
	} else {
		out.Status = DigestInSync
	}
	return out
}

// BuildSummary constructs the full FleetSummary for networkID from nodes at now.
func BuildSummary(networkID string, nodes []ServerNode, now time.Time, policy FreshnessPolicy) FleetSummary {
	policy = policy.Normalized()
	nowUTC := now.UTC()

	counts := FleetStatusCounts{Total: len(nodes)}
	var (
		reportedNodes int
		newestContact int64
		trafficNodes  int
		rxSum         float64
		txSum         float64
	)

	evaluated := make([]ServerNode, len(nodes))
	for i, raw := range nodes {
		n, _ := EvaluateNodeFreshness(raw, nowUTC, policy)
		evaluated[i] = n

		switch n.Freshness {
		case FreshnessFresh:
			counts.Fresh++
		case FreshnessStale:
			counts.Stale++
		case FreshnessConfirmedDown:
			counts.ConfirmedDown++
		default:
			counts.NeverReported++
		}

		if n.LastContactAt != nil {
			reportedNodes++
			if *n.LastContactAt > newestContact {
				newestContact = *n.LastContactAt
			}
		}

		if n.TrafficStatus == TrafficAvailable && n.RxMbps != nil && n.TxMbps != nil {
			trafficNodes++
			rxSum += *n.RxMbps
			txSum += *n.TxMbps
		}
	}

	var ratio float64
	if counts.Total > 0 {
		ratio = float64(reportedNodes) / float64(counts.Total)
	}
	dataSource := "none"
	if reportedNodes > 0 {
		dataSource = "authority_health"
	}

	traffic := FleetTrafficSummary{
		Status:        TrafficUnavailable,
		ReportedNodes: trafficNodes,
		TotalNodes:    counts.Total,
		Reason:        "node traffic telemetry unavailable without ADR-0038",
	}
	if trafficNodes > 0 {
		rx := rxSum
		tx := txSum
		traffic.RxMbps = &rx
		traffic.TxMbps = &tx
		traffic.Reason = ""
		if trafficNodes == counts.Total {
			traffic.Status = TrafficAvailable
		} else {
			traffic.Status = TrafficPartial
		}
	}

	return FleetSummary{
		NetworkID:    networkID,
		GeneratedAt:  nowUTC.UnixMilli(),
		UpdatedAt:    newestContact,
		StaleAfterMs: policy.StaleAfter.Milliseconds(),
		StatusCounts: counts,
		Coverage: FleetCoverage{
			TotalNodes:    counts.Total,
			ReportedNodes: reportedNodes,
			FreshNodes:    counts.Fresh,
			CoverageRatio: ratio,
			DataSource:    dataSource,
		},
		AuthorityDigest: BuildAuthorityDigestSummary(evaluated),
		Traffic:         traffic,
	}
}

func sortedMapKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func cloneInt64Ptr(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
