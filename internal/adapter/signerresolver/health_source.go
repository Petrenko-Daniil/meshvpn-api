package signerresolver

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"meshvpn.local/admin-api/internal/adapter/authorityclient"
	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/fleet"
)

const maxServerHostLen = 64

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
// Responses failing network, pin, or authentication checks are ignored so they never
// create or mutate server rows. Multiple URLs sharing one pinned authority_id are
// merged into a single report (reachable if any URL responds).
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
		if errors.Is(err, authorityclient.ErrNoPeers) {
			return fleet.NetworkPollResult{
				NetworkID:              networkID,
				HasConfiguredPeers:     true,
				ConfiguredAuthorityIDs: []string{},
			}, nil
		}
		return fleet.NetworkPollResult{}, err
	}

	pollStart := s.clock.NowUTC(ctx)
	results := client.HealthAll(ctx, netID[:])

	configuredSet := make(map[string]struct{}, len(results))
	configuredIDs := make([]string, 0, len(results))
	for _, r := range results {
		if r.AuthorityID == "" {
			continue
		}
		if _, seen := configuredSet[r.AuthorityID]; !seen {
			configuredSet[r.AuthorityID] = struct{}{}
			configuredIDs = append(configuredIDs, r.AuthorityID)
		}
	}

	order := make([]string, 0, len(configuredIDs))
	grouped := make(map[string]fleet.NodeReport, len(configuredIDs))

	for _, r := range results {
		if r.AuthorityID == "" || isIgnoredHealthError(r.Err) {
			continue
		}
		host := clampUTF8(r.Host, maxServerHostLen)
		if host == "" {
			continue
		}

		obsAt := r.ObservedAt
		if obsAt.IsZero() {
			obsAt = pollStart
		}

		candidate, valid := buildNodeReport(netID[:], r, host, obsAt)
		if !valid {
			continue
		}

		prev, exists := grouped[r.AuthorityID]
		if !exists {
			order = append(order, r.AuthorityID)
			grouped[r.AuthorityID] = candidate
			continue
		}
		if !prev.Reachable && candidate.Reachable {
			grouped[r.AuthorityID] = candidate
			continue
		}
		if !prev.Reachable && !candidate.Reachable && candidate.ObservedAt.After(prev.ObservedAt) {
			prev.ObservedAt = candidate.ObservedAt
			grouped[r.AuthorityID] = prev
		}
	}

	reports := make([]fleet.NodeReport, 0, len(order))
	for _, id := range order {
		reports = append(reports, grouped[id])
	}

	return fleet.NetworkPollResult{
		NetworkID:              networkID,
		Reports:                reports,
		ConfiguredAuthorityIDs: configuredIDs,
		HasConfiguredPeers:     true,
	}, nil
}

func buildNodeReport(netID []byte, r authorityclient.PeerHealth, host string, obsAt time.Time) (fleet.NodeReport, bool) {
	shortID := r.AuthorityID
	if len(shortID) > 8 {
		shortID = shortID[:8]
	}
	rep := fleet.NodeReport{
		ServerID:   r.AuthorityID,
		Name:       "authority-" + shortID,
		Address:    host,
		Role:       "authority",
		ObservedAt: obsAt,
		Err:        r.Err,
	}
	if r.Err != nil || r.Response == nil {
		return rep, true
	}
	resp := r.Response
	if len(resp.NetworkID) != 32 || !bytes.Equal(resp.NetworkID, netID) ||
		len(resp.AuthorityID) != 32 ||
		len(resp.ChainHead) != 32 || len(resp.OpsDigest) != 32 {
		return fleet.NodeReport{}, false
	}
	rep.Reachable = true
	rep.Healthy = resp.OK
	rep.Authority = &fleet.AuthorityHealth{
		OK:          resp.OK,
		NetworkID:   hex.EncodeToString(resp.NetworkID),
		AuthorityID: hex.EncodeToString(resp.AuthorityID),
		TimeHLC:     resp.TimeHLC,
		ChainHead:   hex.EncodeToString(resp.ChainHead),
		OpsDigest:   hex.EncodeToString(resp.OpsDigest),
		ProtoMin:    resp.ProtoMin,
		ProtoMax:    resp.ProtoMax,
	}
	return rep, true
}

func isIgnoredHealthError(err error) bool {
	return errors.Is(err, authorityclient.ErrWrongNetwork) ||
		errors.Is(err, authorityclient.ErrPinMismatch) ||
		errors.Is(err, authorityclient.ErrUnauthenticatedHealth)
}

func clampUTF8(s string, maxBytes int) string {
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
