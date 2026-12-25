package dbstore_test

import (
	"errors"
	"fmt"
	"strings"
	gosync "sync"
	"testing"
	"time"

	"go.laravel.com/db"

	"meshvpn.local/admin-api/internal/adapter/dbstore"
	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/fleet"
	"meshvpn.local/admin-api/internal/testenv"
)

func TestFleetStorePollPreserveStaleSweepAndTraffic(t *testing.T) {
	dbURL, _ := testenv.NewIsolatedDB(t, "fleet_store")
	ctx, _ := openSharedDBInstance(t, dbURL, true)
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	netID := strings.Repeat("a1", 32)
	if err := db.Table("networks").Insert(ctx, db.Values{
		"id":             netID,
		"name":           "fleet-db-net",
		"authority_node": "192.0.2.10:8443",
		"peers_count":    2,
		"region":         "eu-central",
		"created_at":     now,
		"updated_at":     now,
	}); err != nil {
		t.Fatal(err)
	}

	// Seed one legacy/never-reported exit node (rx_mbps=0 in DB, traffic_status='unavailable')
	// and one node with real traffic telemetry.
	exitID := strings.Repeat("e1", 32)
	relayID := strings.Repeat("e2", 32)
	if _, err := db.Table("servers").InsertGetID(ctx, db.Values{
		"network_id":           netID,
		"server_id":            exitID,
		"name":                 "exit-eu-1",
		"ip":                   "198.51.100.10",
		"role":                 "exit",
		"owner":                "operator",
		"region":               "eu-central",
		"country_code":         "DE",
		"status":               "unknown",
		"protocols_json":       `["reality"]`,
		"telemetry_updated_at": now,
		"created_at":           now,
		"updated_at":           now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("servers").InsertGetID(ctx, db.Values{
		"network_id":           netID,
		"server_id":            relayID,
		"name":                 "relay-eu-1",
		"ip":                   "198.51.100.11",
		"role":                 "relay",
		"owner":                "operator",
		"region":               "eu-central",
		"country_code":         "NL",
		"status":               "healthy",
		"traffic_status":       "available",
		"rx_mbps":              15.5,
		"tx_mbps":              7.25,
		"protocols_json":       `["awg"]`,
		"telemetry_updated_at": now,
		"created_at":           now,
		"updated_at":           now,
	}); err != nil {
		t.Fatal(err)
	}

	store := dbstore.FleetStore{}
	policy := fleet.FreshnessPolicy{
		StaleAfter:   60 * time.Second,
		DownAfter:    120 * time.Second,
		DownFailures: 2,
	}

	// Polling unknown network fails with ErrNotFound.
	if _, err := store.ApplyNetworkPoll(ctx, fleet.NetworkPollResult{NetworkID: strings.Repeat("ff", 32)}, now, policy); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing network, got %v", err)
	}

	// Legacy exit node defaults to never_reported and unavailable traffic (nil, not 0).
	exitSrv, err := store.GetServer(ctx, netID, exitID)
	if err != nil {
		t.Fatal(err)
	}
	if exitSrv.Freshness != fleet.FreshnessNeverReported || exitSrv.LastContactAt != nil || exitSrv.Stale || exitSrv.StaleSince != nil {
		t.Fatalf("unexpected legacy server freshness: %+v", exitSrv)
	}
	if exitSrv.TrafficStatus != fleet.TrafficUnavailable || exitSrv.RxMbps != nil || exitSrv.TxMbps != nil {
		t.Fatalf("expected unavailable traffic with nil rates on exit node, got %+v", exitSrv)
	}

	// Relay node with traffic_status='available' surfaces real rates.
	relaySrv, err := store.GetServer(ctx, netID, relayID)
	if err != nil {
		t.Fatal(err)
	}
	if relaySrv.TrafficStatus != fleet.TrafficAvailable || relaySrv.RxMbps == nil || *relaySrv.RxMbps != 15.5 || relaySrv.TxMbps == nil || *relaySrv.TxMbps != 7.25 {
		t.Fatalf("unexpected relay traffic: %+v", relaySrv)
	}

	// Apply poll for 2 authorities: auth1 healthy, auth2 healthy with matching digest.
	auth1 := strings.Repeat("1a", 32)
	auth2 := strings.Repeat("2b", 32)
	head1 := strings.Repeat("aa", 32)
	dig1 := strings.Repeat("bb", 32)

	res, err := store.ApplyNetworkPoll(ctx, fleet.NetworkPollResult{
		NetworkID:              netID,
		HasConfiguredPeers:     true,
		ConfiguredAuthorityIDs: []string{auth1, auth2},
		Reports: []fleet.NodeReport{
			{
				ServerID:   auth1,
				Name:       "authority-1a",
				Address:    "192.0.2.10",
				Role:       "authority",
				Reachable:  true,
				Healthy:    true,
				ObservedAt: now,
				Authority: &fleet.AuthorityHealth{
					OK:          true,
					NetworkID:   netID,
					AuthorityID: auth1,
					TimeHLC:     1000,
					ChainHead:   head1,
					OpsDigest:   dig1,
					ProtoMin:    1,
					ProtoMax:    1,
				},
			},
			{
				ServerID:   auth2,
				Name:       "authority-2b",
				Address:    "192.0.2.11",
				Role:       "authority",
				Reachable:  true,
				Healthy:    true,
				ObservedAt: now,
				Authority: &fleet.AuthorityHealth{
					OK:          true,
					NetworkID:   netID,
					AuthorityID: auth2,
					TimeHLC:     1001,
					ChainHead:   head1,
					OpsDigest:   dig1,
					ProtoMin:    1,
					ProtoMax:    1,
				},
			},
		},
	}, now, policy)
	if err != nil {
		t.Fatalf("ApplyNetworkPoll 1: %v", err)
	}
	if len(res.Transitions) != 2 || res.NextDigest.Status != fleet.DigestInSync {
		t.Fatalf("unexpected poll 1 result: %+v", res)
	}

	// Lose connection to auth2 before StaleAfter: preserves last known values and marks stale.
	tLoss := now.Add(20 * time.Second)
	res2, err := store.ApplyNetworkPoll(ctx, fleet.NetworkPollResult{
		NetworkID:              netID,
		HasConfiguredPeers:     true,
		ConfiguredAuthorityIDs: []string{auth1, auth2},
		Reports: []fleet.NodeReport{
			{
				ServerID:   auth2,
				Role:       "authority",
				Reachable:  false,
				ObservedAt: tLoss,
				Err:        errors.New("connection refused"),
			},
		},
	}, tLoss, policy)
	if err != nil {
		t.Fatalf("ApplyNetworkPoll loss: %v", err)
	}
	if len(res2.Transitions) != 1 || res2.Transitions[0].NewFreshness != fleet.FreshnessStale {
		t.Fatalf("expected auth2 transition to stale, got %+v", res2.Transitions)
	}
	gotAuth2, err := store.GetServer(ctx, netID, auth2)
	if err != nil {
		t.Fatal(err)
	}
	if !gotAuth2.Stale || gotAuth2.Freshness != fleet.FreshnessStale || gotAuth2.LastContactAt == nil || *gotAuth2.LastContactAt != now.UnixMilli() {
		t.Fatalf("unexpected auth2 state after loss: %+v", gotAuth2)
	}
	if gotAuth2.Authority == nil || gotAuth2.Authority.ChainHead != head1 || gotAuth2.Authority.OpsDigest != dig1 {
		t.Fatalf("last known authority health lost on connection error: %+v", gotAuth2.Authority)
	}

	// SweepStaleServers after StaleAfter sweeps auth1 to stale (and does NOT touch auth2 or exit/relay).
	tSweep := now.Add(65 * time.Second)
	swept, err := store.SweepStaleServers(ctx, tSweep, policy)
	if err != nil {
		t.Fatalf("SweepStaleServers: %v", err)
	}
	if len(swept) != 1 || swept[0].ServerID != auth1 || swept[0].NewFreshness != fleet.FreshnessStale {
		t.Fatalf("unexpected swept transitions: %+v", swept)
	}
	// Second sweep is idempotent.
	swept2, err := store.SweepStaleServers(ctx, tSweep.Add(10*time.Second), policy)
	if err != nil || len(swept2) != 0 {
		t.Fatalf("expected empty second sweep, got %+v err=%v", swept2, err)
	}

	// Second failure on auth2 after DownAfter -> confirmed_down.
	tDown := tLoss.Add(125 * time.Second)
	res3, err := store.ApplyNetworkPoll(ctx, fleet.NetworkPollResult{
		NetworkID:              netID,
		HasConfiguredPeers:     true,
		ConfiguredAuthorityIDs: []string{auth1, auth2},
		Reports: []fleet.NodeReport{
			{
				ServerID:   auth2,
				Role:       "authority",
				Reachable:  false,
				ObservedAt: tDown,
				Err:        errors.New("connection refused"),
			},
		},
	}, tDown, policy)
	if err != nil {
		t.Fatalf("ApplyNetworkPoll down: %v", err)
	}
	if len(res3.Transitions) != 1 || res3.Transitions[0].NewFreshness != fleet.FreshnessConfirmedDown || res3.Transitions[0].NewStatus != fleet.StatusDown {
		t.Fatalf("expected confirmed_down transition, got %+v", res3.Transitions)
	}
	gotAuth2Down, err := store.GetServer(ctx, netID, auth2)
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth2Down.Authority == nil || gotAuth2Down.Authority.OpsDigest != dig1 {
		t.Fatalf("last known authority health lost on confirmed_down: %+v", gotAuth2Down.Authority)
	}
}

func TestFleetStoreMonotonicityLongHostAndRemovedAuthorityPruning(t *testing.T) {
	dbURL, _ := testenv.NewIsolatedDB(t, "fleet_prune")
	ctx, _ := openSharedDBInstance(t, dbURL, true)
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	netID := strings.Repeat("b2", 32)
	if err := db.Table("networks").Insert(ctx, db.Values{
		"id":             netID,
		"name":           "fleet-prune-net",
		"authority_node": "192.0.2.10:8443",
		"peers_count":    2,
		"region":         "eu-central",
		"created_at":     now,
		"updated_at":     now,
	}); err != nil {
		t.Fatal(err)
	}

	// Operator-seeded authority row (poll_managed defaults to false) and exit row.
	opAuthID := strings.Repeat("0c", 32)
	opExitID := strings.Repeat("0d", 32)
	for _, row := range []struct{ id, role, ip string }{
		{opAuthID, "authority", "192.0.2.50"},
		{opExitID, "exit", "198.51.100.50"},
	} {
		if _, err := db.Table("servers").InsertGetID(ctx, db.Values{
			"network_id":           netID,
			"server_id":            row.id,
			"name":                 "op-" + row.role,
			"ip":                   row.ip,
			"role":                 row.role,
			"owner":                "operator",
			"region":               "eu-central",
			"country_code":         "DE",
			"status":               "unknown",
			"protocols_json":       "[]",
			"telemetry_updated_at": now,
			"created_at":           now,
			"updated_at":           now,
		}); err != nil {
			t.Fatal(err)
		}
	}

	store := dbstore.FleetStore{}
	policy := fleet.FreshnessPolicy{StaleAfter: 60 * time.Second, DownAfter: 120 * time.Second, DownFailures: 2}

	pollAuth1 := strings.Repeat("1c", 32)
	pollAuth2 := strings.Repeat("2d", 32)
	longHost := strings.Repeat("a", 80) + ".example.invalid"

	t1 := now.Add(30 * time.Second)
	if _, err := store.ApplyNetworkPoll(ctx, fleet.NetworkPollResult{
		NetworkID:              netID,
		HasConfiguredPeers:     true,
		ConfiguredAuthorityIDs: []string{pollAuth1, pollAuth2},
		Reports: []fleet.NodeReport{
			{
				ServerID:   pollAuth1,
				Name:       "authority-1c",
				Address:    longHost,
				Role:       "authority",
				Reachable:  true,
				Healthy:    true,
				ObservedAt: t1,
				Authority:  &fleet.AuthorityHealth{OK: true, NetworkID: netID, AuthorityID: pollAuth1, ChainHead: strings.Repeat("aa", 32), OpsDigest: strings.Repeat("bb", 32)},
			},
			{
				ServerID:   pollAuth2,
				Name:       "authority-2d",
				Address:    "192.0.2.20",
				Role:       "authority",
				Reachable:  true,
				Healthy:    true,
				ObservedAt: t1,
				Authority:  &fleet.AuthorityHealth{OK: true, NetworkID: netID, AuthorityID: pollAuth2, ChainHead: strings.Repeat("aa", 32), OpsDigest: strings.Repeat("cc", 32)},
			},
		},
	}, t1, policy); err != nil {
		t.Fatalf("ApplyNetworkPoll initial: %v", err)
	}

	got1, err := store.GetServer(ctx, netID, pollAuth1)
	if err != nil {
		t.Fatal(err)
	}
	if len(got1.IP) != 64 || !got1.PollManaged {
		t.Fatalf("expected IP clamped to 64 bytes and PollManaged=true, got len=%d PollManaged=%v", len(got1.IP), got1.PollManaged)
	}

	// Older observation (now < t1) must not overwrite t1 state.
	resOld, err := store.ApplyNetworkPoll(ctx, fleet.NetworkPollResult{
		NetworkID:              netID,
		HasConfiguredPeers:     true,
		ConfiguredAuthorityIDs: []string{pollAuth1, pollAuth2},
		Reports: []fleet.NodeReport{
			{
				ServerID:   pollAuth1,
				Role:       "authority",
				Reachable:  false,
				ObservedAt: now,
				Err:        errors.New("late failure"),
			},
		},
	}, t1.Add(time.Second), policy)
	if err != nil {
		t.Fatalf("ApplyNetworkPoll stale observation: %v", err)
	}
	if len(resOld.Transitions) != 0 {
		t.Fatalf("expected 0 transitions for older observation, got %+v", resOld.Transitions)
	}
	got1After, err := store.GetServer(ctx, netID, pollAuth1)
	if err != nil {
		t.Fatal(err)
	}
	if got1After.Freshness != fleet.FreshnessFresh || got1After.LastContactAt == nil || *got1After.LastContactAt != t1.UnixMilli() {
		t.Fatalf("older observation mutated server state: %+v", got1After)
	}

	// Remove pollAuth2 from ConfiguredAuthorityIDs: pollAuth2 (poll_managed=true) is deleted,
	// while operator-seeded opAuthID and opExitID (poll_managed=false) are preserved!
	t2 := t1.Add(10 * time.Second)
	resPrune, err := store.ApplyNetworkPoll(ctx, fleet.NetworkPollResult{
		NetworkID:              netID,
		HasConfiguredPeers:     true,
		ConfiguredAuthorityIDs: []string{pollAuth1},
		Reports: []fleet.NodeReport{
			{
				ServerID:   pollAuth1,
				Address:    longHost,
				Role:       "authority",
				Reachable:  true,
				Healthy:    true,
				ObservedAt: t2,
				Authority:  &fleet.AuthorityHealth{OK: true, NetworkID: netID, AuthorityID: pollAuth1, ChainHead: strings.Repeat("aa", 32), OpsDigest: strings.Repeat("bb", 32)},
			},
		},
	}, t2, policy)
	if err != nil {
		t.Fatalf("ApplyNetworkPoll prune: %v", err)
	}
	if resPrune.NextDigest.Status != fleet.DigestInSync || resPrune.NextDigest.Divergent {
		t.Fatalf("expected digest in_sync after pruning divergent pollAuth2, got %+v", resPrune.NextDigest)
	}
	if _, err := store.GetServer(ctx, netID, pollAuth2); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected poll-managed pollAuth2 to be deleted, got err=%v", err)
	}
	if opAuth, err := store.GetServer(ctx, netID, opAuthID); err != nil || opAuth.PollManaged {
		t.Fatalf("expected operator-seeded authority preserved with PollManaged=false, got %+v err=%v", opAuth, err)
	}
	if opExit, err := store.GetServer(ctx, netID, opExitID); err != nil || opExit.PollManaged {
		t.Fatalf("expected operator-seeded exit preserved with PollManaged=false, got %+v err=%v", opExit, err)
	}
}

func TestFleetStoreConcurrentPollVsSweepAcrossInstances(t *testing.T) {
	dbURL, _ := testenv.NewIsolatedDB(t, "fleet_poll_sweep")
	ctxA, _ := openSharedDBInstance(t, dbURL, true)
	ctxB, _ := openSharedDBInstance(t, dbURL, false)

	store := dbstore.FleetStore{}
	policy := fleet.FreshnessPolicy{
		StaleAfter:   60 * time.Second,
		DownAfter:    120 * time.Second,
		DownFailures: 2,
	}
	baseNow := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)

	// Subtest 1: Fresh poll vs sweep race across separate DB pools.
	// Regardless of which transaction commits first, the server must end fresh
	// (stale=false) with zero deadlocks or errors.
	t.Run("fresh poll vs sweep", func(t *testing.T) {
		for round := range 5 {
			netID := fmt.Sprintf("a%063x", round+1)
			authID := fmt.Sprintf("b%063x", round+1)
			tContact := baseNow.Add(time.Duration(round) * time.Minute)
			tRace := tContact.Add(75 * time.Second)

			if err := db.Table("networks").Insert(ctxA, db.Values{
				"id": netID, "name": "race-net", "authority_node": "192.0.2.10:8443",
				"peers_count": 1, "region": "eu-central", "created_at": tContact, "updated_at": tContact,
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := store.ApplyNetworkPoll(ctxA, fleet.NetworkPollResult{
				NetworkID:              netID,
				HasConfiguredPeers:     true,
				ConfiguredAuthorityIDs: []string{authID},
				Reports: []fleet.NodeReport{{
					ServerID: authID, Name: "auth-1", Address: "192.0.2.10", Role: "authority",
					Reachable: true, Healthy: true, ObservedAt: tContact,
					Authority: &fleet.AuthorityHealth{OK: true, NetworkID: netID, AuthorityID: authID, ChainHead: strings.Repeat("aa", 32), OpsDigest: strings.Repeat("bb", 32)},
				}},
			}, tContact, policy); err != nil {
				t.Fatal(err)
			}

			start := make(chan struct{})
			var wg gosync.WaitGroup
			errCh := make(chan error, 2)

			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				_, err := store.ApplyNetworkPoll(ctxA, fleet.NetworkPollResult{
					NetworkID:              netID,
					HasConfiguredPeers:     true,
					ConfiguredAuthorityIDs: []string{authID},
					Reports: []fleet.NodeReport{{
						ServerID: authID, Name: "auth-1", Address: "192.0.2.10", Role: "authority",
						Reachable: true, Healthy: true, ObservedAt: tRace,
						Authority: &fleet.AuthorityHealth{OK: true, NetworkID: netID, AuthorityID: authID, ChainHead: strings.Repeat("aa", 32), OpsDigest: strings.Repeat("bb", 32)},
					}},
				}, tRace, policy)
				errCh <- err
			}()
			go func() {
				defer wg.Done()
				<-start
				_, err := store.SweepStaleServers(ctxB, tRace, policy)
				errCh <- err
			}()
			close(start)
			wg.Wait()
			close(errCh)
			for err := range errCh {
				if err != nil {
					t.Fatalf("round %d error: %v", round, err)
				}
			}

			got, err := store.GetServer(ctxA, netID, authID)
			if err != nil {
				t.Fatal(err)
			}
			if got.Freshness != fleet.FreshnessFresh || got.Stale {
				t.Fatalf("round %d: expected fresh/non-stale after fresh poll vs sweep, got %+v", round, got)
			}
		}
	})

	// Subtest 2: Failing poll vs sweep race across separate DB pools.
	// Across both operations combined, exactly one fresh -> stale transition is
	// emitted (never duplicated, never missed).
	t.Run("failing poll vs sweep", func(t *testing.T) {
		for round := range 5 {
			netID := fmt.Sprintf("c%063x", round+1)
			authID := fmt.Sprintf("d%063x", round+1)
			tContact := baseNow.Add(time.Duration(round+10) * time.Minute)
			tRace := tContact.Add(75 * time.Second)

			if err := db.Table("networks").Insert(ctxA, db.Values{
				"id": netID, "name": "race-fail-net", "authority_node": "192.0.2.10:8443",
				"peers_count": 1, "region": "eu-central", "created_at": tContact, "updated_at": tContact,
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := store.ApplyNetworkPoll(ctxA, fleet.NetworkPollResult{
				NetworkID:              netID,
				HasConfiguredPeers:     true,
				ConfiguredAuthorityIDs: []string{authID},
				Reports: []fleet.NodeReport{{
					ServerID: authID, Name: "auth-1", Address: "192.0.2.10", Role: "authority",
					Reachable: true, Healthy: true, ObservedAt: tContact,
					Authority: &fleet.AuthorityHealth{OK: true, NetworkID: netID, AuthorityID: authID, ChainHead: strings.Repeat("aa", 32), OpsDigest: strings.Repeat("bb", 32)},
				}},
			}, tContact, policy); err != nil {
				t.Fatal(err)
			}

			start := make(chan struct{})
			var wg gosync.WaitGroup
			errCh := make(chan error, 2)
			staleCount := make(chan int, 2)

			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				res, err := store.ApplyNetworkPoll(ctxA, fleet.NetworkPollResult{
					NetworkID:              netID,
					HasConfiguredPeers:     true,
					ConfiguredAuthorityIDs: []string{authID},
					Reports: []fleet.NodeReport{{
						ServerID: authID, Role: "authority", Reachable: false,
						ObservedAt: tRace, Err: errors.New("timeout"),
					}},
				}, tRace, policy)
				n := 0
				for _, tr := range res.Transitions {
					if tr.ServerID == authID && tr.NewFreshness == fleet.FreshnessStale {
						n++
					}
				}
				staleCount <- n
				errCh <- err
			}()
			go func() {
				defer wg.Done()
				<-start
				trs, err := store.SweepStaleServers(ctxB, tRace, policy)
				n := 0
				for _, tr := range trs {
					if tr.ServerID == authID && tr.NewFreshness == fleet.FreshnessStale {
						n++
					}
				}
				staleCount <- n
				errCh <- err
			}()
			close(start)
			wg.Wait()
			close(errCh)
			close(staleCount)
			for err := range errCh {
				if err != nil {
					t.Fatalf("round %d error: %v", round, err)
				}
			}
			totalStale := 0
			for n := range staleCount {
				totalStale += n
			}
			if totalStale != 1 {
				t.Fatalf("round %d: expected strictly 1 fresh->stale transition across poll+sweep, got %d", round, totalStale)
			}
			got, err := store.GetServer(ctxA, netID, authID)
			if err != nil {
				t.Fatal(err)
			}
			if got.Freshness != fleet.FreshnessStale || !got.Stale {
				t.Fatalf("round %d: expected stale after failing poll vs sweep, got %+v", round, got)
			}
		}
	})
}
