package signerresolver

import (
	"context"
	"encoding/hex"
	"fmt"

	"meshvpn.local/admin-api/internal/adapter/authorityclient"
	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/fleet"
)

// AuthorityReportSource implements fleet.ReportSource over authority GET /v1/health
// via pinned TLS 1.3 mTLS authorityclient.
type AuthorityReportSource struct {
	resolve func(ctx context.Context, networkID string) (*authorityclient.Client, error)
	clock   domain.Clock
}

var _ fleet.ReportSource = (*AuthorityReportSource)(nil)

// NewHealthSource constructs a fleet.ReportSource backed by r.
func NewHealthSource(r *Resolver, clk domain.Clock) *AuthorityReportSource {
	if clk == nil {
		clk = domain.SystemClock{}
	}
	return &AuthorityReportSource{
		resolve: r.ResolveHealthClient,
		clock:   clk,
	}
}

// PollNetwork queries GET /v1/health on every enabled pinned authority peer for networkID.
func (s *AuthorityReportSource) PollNetwork(ctx context.Context, networkID string) (fleet.NetworkPollResult, error) {
	if s == nil || s.resolve == nil {
		return fleet.NetworkPollResult{}, domain.ErrUnavailable
	}
	netID, err := ParseHash32Hex(networkID)
	if err != nil {
		return fleet.NetworkPollResult{}, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	client, err := s.resolve(ctx, networkID)
	if err != nil {
		return fleet.NetworkPollResult{}, err
	}
	results := client.HealthAll(ctx, netID[:])
	now := s.clock.NowUTC(ctx)
	reports := make([]fleet.NodeReport, 0, len(results))
	for _, r := range results {
		if r.AuthorityID == "" {
			continue
		}
		shortID := r.AuthorityID
		if len(shortID) > 8 {
			shortID = shortID[:8]
		}
		rep := fleet.NodeReport{
			ServerID:   r.AuthorityID,
			Name:       "authority-" + shortID,
			Address:    r.Host,
			Role:       "authority",
			ObservedAt: now,
			Err:        r.Err,
		}
		if r.Err == nil && r.Response != nil {
			rep.Reachable = true
			rep.Healthy = r.Response.OK
			rep.Authority = &fleet.AuthorityHealth{
				OK:          r.Response.OK,
				NetworkID:   hex.EncodeToString(r.Response.NetworkID),
				AuthorityID: hex.EncodeToString(r.Response.AuthorityID),
				TimeHLC:     r.Response.TimeHLC,
				ChainHead:   hex.EncodeToString(r.Response.ChainHead),
				OpsDigest:   hex.EncodeToString(r.Response.OpsDigest),
				ProtoMin:    r.Response.ProtoMin,
				ProtoMax:    r.Response.ProtoMax,
			}
		}
		reports = append(reports, rep)
	}
	return fleet.NetworkPollResult{
		NetworkID: networkID,
		Reports:   reports,
	}, nil
}
