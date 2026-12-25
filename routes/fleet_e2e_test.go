package routes_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/broadcasttest"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"

	"meshvpn.local/admin-api/bootstrap"
	"meshvpn.local/admin-api/database/migrations"
	"meshvpn.local/admin-api/internal/adapter/httpx"
	"meshvpn.local/admin-api/internal/adapter/signerresolver"
	domainauth "meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/fleet"
	"meshvpn.local/admin-api/services"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	meshcrypto "meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

type fleetAuthorityPeer struct {
	server    *httptest.Server
	store     *sync.MemStore
	auth      *sync.Authority
	signKey   meshcrypto.PrivateKey
	nodeIDHex string
	down      atomic.Bool
}

func startFleetAuthorityPeer(
	t *testing.T,
	netID chain.Hash,
	aums [][]byte,
	authKey meshcrypto.PrivateKey,
	clientPub meshcrypto.PublicKey,
	secretPath string,
	nowMs int64,
) *fleetAuthorityPeer {
	t.Helper()
	st := sync.NewMemStore()
	if _, err := st.AddAUMsAtomic(aums); err != nil {
		t.Fatal(err)
	}
	pub := authKey.Public()
	nid, err := creds.NodeID(pub[:])
	if err != nil {
		t.Fatal(err)
	}
	var aid [32]byte
	copy(aid[:], nid)
	authority := sync.NewAuthority(sync.AuthorityConfig{
		NetworkID:   netID,
		AuthorityID: aid,
		Store:       st,
		Clock:       fixedSyncClock(nowMs),
	})

	p := &fleetAuthorityPeer{
		store:     st,
		auth:      authority,
		signKey:   authKey,
		nodeIDHex: hex.EncodeToString(nid),
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p.down.Load() {
			w.Header().Set("Content-Type", "application/cbor")
			w.WriteHeader(http.StatusServiceUnavailable)
			b, _ := (&sync.ErrorResponse{Version: sync.ProtocolVersion, Code: sync.CodeUnavailable}).Encode()
			_, _ = w.Write(b)
			return
		}
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		edPub, ok := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
		if !ok || !bytes.Equal(edPub, clientPub[:]) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		kid := chain.KeyIDOf(chain.KeyTypeEd25519, edPub)
		caller := sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}
		path := r.URL.Path
		if secretPath != "" {
			var cut bool
			path, cut = strings.CutPrefix(path, secretPath)
			if !cut {
				w.WriteHeader(http.StatusNotFound)
				return
			}
		}

		var res sync.RawResult
		switch path {
		case sync.PathHealth:
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			res = authority.HandleHealthRawResult(caller)
		case sync.PathSyncDigest:
			body, _ := io.ReadAll(r.Body)
			res = authority.HandleSyncDigestRawResult(caller, body)
		case sync.PathSyncOps:
			body, _ := io.ReadAll(r.Body)
			res = authority.HandleSyncOpsRawResult(caller, body)
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/cbor")
		w.WriteHeader(res.Status)
		_, _ = w.Write(res.Body)
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAnyClientCert,
		Certificates: []tls.Certificate{selfSignedServerCert(t, authKey)},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	p.server = srv
	return p
}

func TestFleetMonitoringHealthPollingSummaryStaleTimerAndReverbEndToEnd(t *testing.T) {
	rootKey := testKey(t, 101)
	auth1Key := testKey(t, 102)
	auth2Key := testKey(t, 103)
	svcKey := testKey(t, 104)
	kekHex := strings.Repeat("5e", 32)
	nowMs := time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC).UnixMilli()
	nowHLC := hlc.New(nowMs, 0)

	c := chain.New()
	keyDef := func(k meshcrypto.PrivateKey, r uint8, w uint16, sc ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: r, Weight: w, Scopes: sc}
	}
	genesis := &chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     keyDef(rootKey, chain.RoleRoot, 100, chain.ScopeChain, "users:write"),
		Params:  &chain.Params{NetworkName: "fleet-e2e-net", ChainThreshold: 100},
		Created: nowHLC.Uint64(),
	}
	if err := genesis.Sign(rootKey); err != nil {
		t.Fatal(err)
	}
	gRaw, err := genesis.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Add(gRaw); err != nil {
		t.Fatal(err)
	}
	netID, err := genesis.Hash()
	if err != nil {
		t.Fatal(err)
	}
	netIDHex := hex.EncodeToString(netID[:])

	addKey := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    netID[:],
		Key:     keyDef(svcKey, chain.RoleService, 0, "res:lease", "users:create"),
		Created: nowHLC.Uint64() + 1,
	}
	if err := addKey.Sign(rootKey); err != nil {
		t.Fatal(err)
	}
	aRaw, err := addKey.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Add(aRaw); err != nil {
		t.Fatal(err)
	}
	head, _ := addKey.Hash()
	aums := [][]byte{gRaw, aRaw}

	secretBasePath := "/SecretApiPath-0123456789ab"
	peer1 := startFleetAuthorityPeer(t, netID, aums, auth1Key, svcKey.Public(), "", nowMs)
	peer2 := startFleetAuthorityPeer(t, netID, aums, auth2Key, svcKey.Public(), secretBasePath, nowMs)

	peersRaw, err := json.Marshal([]controlplane.AuthorityPeer{
		{URL: peer1.server.URL, SignKey: auth1Key.Public().String(), NodeID: peer1.nodeIDHex, Enabled: true, Priority: 1},
		{URL: peer2.server.URL + secretBasePath, SignKey: auth2Key.Public().String(), NodeID: peer2.nodeIDHex, Enabled: true, Priority: 2},
	})
	if err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(t.TempDir(), "fleet-e2e.sqlite")
	initConn, err := db.Open(db.Config{URL: "sqlite:" + dbPath}, sqlite.Driver)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (db.Migrator{DB: initConn, Migrations: migrations.All}).Migrate(t.Context()); err != nil {
		_ = initConn.Close()
		t.Fatal(err)
	}
	_ = initConn.Close()

	opts, declaredRoutes := bootstrap.BuildOptions()
	var appRef *laravel.App
	opts.Services = laravel.BuildServices(func(e *config.Env, app *laravel.App) services.Services {
		appRef = app
		return services.New(e, app)
	})

	client := laraveltest.New(t, opts, laraveltest.Env(map[string]string{
		"APP_ENV":                   "testing",
		"DATABASE_URL":              "sqlite:" + dbPath,
		"CACHE_STORE":               "memory",
		"QUEUE_CONNECTION":          "sync",
		"BROADCAST_CONNECTION":      "discard",
		"OTEL_SDK_DISABLED":         "true",
		signerresolver.EnvMasterKey: kekHex,
		"FLEET_STALE_AFTER":         "60s",
		"FLEET_DOWN_AFTER":          "120s",
		"FLEET_DOWN_FAILURES":       "2",
	}))
	t.Cleanup(func() { services.From(client.Context()).Signers.Close() })
	if err := httpx.AuditRegisteredRoutes(appRef.Routes(), declaredRoutes(), authz.NewDefaultPolicy()); err != nil {
		t.Fatalf("route authorization audit failed: %v", err)
	}
	broadcasts := broadcasttest.New(client)

	client.TravelTo(time.UnixMilli(nowMs).UTC())
	ctx := client.Context()

	foreignNetID := strings.Repeat("f9", 32)
	for _, n := range []struct{ id, name string }{
		{netIDHex, "fleet-net"},
		{foreignNetID, "foreign-net"},
	} {
		if _, err := db.Table("networks").InsertGetID(ctx, db.Values{
			"id":             n.id,
			"name":           n.name,
			"authority_node": "192.0.2.10:8443",
			"peers_count":    3,
			"region":         "eu-central",
			"created_at":     time.UnixMilli(nowMs).UTC(),
			"updated_at":     time.UnixMilli(nowMs).UTC(),
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Seed one non-authority node that has never reported (awaiting ADR-0038).
	exitID := strings.Repeat("e0", 32)
	if _, err := db.Table("servers").InsertGetID(ctx, db.Values{
		"network_id":           netIDHex,
		"server_id":            exitID,
		"name":                 "exit-fra-01",
		"ip":                   "198.51.100.20",
		"role":                 "exit",
		"owner":                "operator",
		"region":               "eu-central",
		"country_code":         "DE",
		"status":               fleet.StatusUnknown,
		"protocols_json":       `["reality"]`,
		"telemetry_updated_at": time.UnixMilli(nowMs).UTC(),
		"created_at":           time.UnixMilli(nowMs).UTC(),
		"updated_at":           time.UnixMilli(nowMs).UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	if err := runImportSigner(t, client, hex.EncodeToString(svcKey.Seed()),
		"--network", netIDHex, "--role", "service", "--peers", string(peersRaw), "--key-stdin"); err != nil {
		t.Fatalf("import service key: %v", err)
	}

	opA, err := services.From(ctx).Auth.CreateOperator(ctx, domainauth.CreateOperatorInput{
		Handle: "fleet-owner-a", Password: "fake-test-password-789", Role: authz.RoleOwner, GrantNetworkID: netIDHex,
	})
	if err != nil {
		t.Fatal(err)
	}
	loginA, err := services.From(ctx).Auth.Login(ctx, domainauth.LoginInput{
		NetworkID: netIDHex, Handle: opA.Handle, Credential: "fake-test-password-789", RemoteIP: "192.0.2.9",
	})
	if err != nil {
		t.Fatal(err)
	}
	authA := "Bearer " + loginA.Token

	opForeign, err := services.From(ctx).Auth.CreateOperator(ctx, domainauth.CreateOperatorInput{
		Handle: "fleet-owner-b", Password: "fake-test-password-789", Role: authz.RoleOwner, GrantNetworkID: foreignNetID,
	})
	if err != nil {
		t.Fatal(err)
	}
	loginForeign, err := services.From(ctx).Auth.Login(ctx, domainauth.LoginInput{
		NetworkID: foreignNetID, Handle: opForeign.Handle, Credential: "fake-test-password-789", RemoteIP: "192.0.2.10",
	})
	if err != nil {
		t.Fatal(err)
	}
	authForeign := "Bearer " + loginForeign.Token

	// Foreign operator and unauthenticated caller cannot read fleet summary.
	client.Get("/api/v1/networks/" + netIDHex + "/fleet/summary").AssertStatus(http.StatusUnauthorized)
	client.WithHeader("Authorization", authForeign).
		Get("/api/v1/networks/" + netIDHex + "/fleet/summary").
		AssertStatus(http.StatusNotFound)

	// 1. Poll authorities via FleetPollTickName -> 2 fresh authorities + 1 never_reported exit.
	if err := client.Tick(bootstrap.FleetPollTickName); err != nil {
		t.Fatalf("initial fleet poll tick: %v", err)
	}

	sumBody := client.WithHeader("Authorization", authA).
		Get("/api/v1/networks/" + netIDHex + "/fleet/summary").
		AssertStatus(http.StatusOK).Body
	var sum fleet.FleetSummary
	if err := json.Unmarshal([]byte(sumBody), &sum); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if sum.StatusCounts.Total != 3 || sum.StatusCounts.Fresh != 2 || sum.StatusCounts.NeverReported != 1 {
		t.Fatalf("unexpected status counts: %+v", sum.StatusCounts)
	}
	if sum.Coverage.TotalNodes != 3 || sum.Coverage.ReportedNodes != 2 || sum.Coverage.FreshNodes != 2 {
		t.Fatalf("unexpected coverage: %+v", sum.Coverage)
	}
	if sum.AuthorityDigest.Status != fleet.DigestInSync || sum.AuthorityDigest.Divergent {
		t.Fatalf("expected authorities in sync: %+v", sum.AuthorityDigest)
	}
	if sum.Traffic.Status != fleet.TrafficUnavailable || sum.Traffic.RxMbps != nil || sum.Traffic.TxMbps != nil {
		t.Fatalf("expected unavailable traffic without fabricated zeros: %+v", sum.Traffic)
	}
	if strings.Contains(sumBody, "SecretApiPath") {
		t.Fatalf("secret API path leaked in fleet summary: %s", sumBody)
	}

	// Verify realtime events emitted onto private channel.
	if got := len(broadcasts.Named(fleet.EventServerStatusChanged)); got != 2 {
		t.Fatalf("expected 2 status_changed events on initial poll, got %d", got)
	}
	for _, b := range broadcasts.Named(fleet.EventServerStatusChanged) {
		if len(b.Channels) != 1 || b.Channels[0].String() != "private-networks."+netIDHex {
			t.Fatalf("unexpected broadcast channel: %+v", b.Channels)
		}
	}

	// 2. Introduce digest divergence on peer2 (submit an op only to peer2).
	svcPub := svcKey.Public()
	svcKID := chain.KeyIDOf(chain.KeyTypeEd25519, svcPub[:])
	uName := "divergent-user"
	divNonce := bytes.Repeat([]byte{0x88}, 16)
	divUID := oplog.CreatorID(oplog.LabelUserID, svcKID[:], divNonce)
	divOp, err := controlplane.BuildUserPutOp(controlplane.UserPut{
		UserID:      divUID,
		DisplayName: &uName,
		Status:      controlplane.UserStatusActive,
		CreatorKey:  svcKID[:],
		IDNonce:     divNonce,
		Time:        nowHLC.Uint64() + 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	divOp.Network = bytes.Clone(netID[:])
	divOp.Author = oplog.SignerID{Key: bytes.Clone(svcKID[:]), Incarnation: 1}
	divOp.Seq = 1
	divOp.TrustHead = bytes.Clone(head[:])
	if err := divOp.Sign(svcKey); err != nil {
		t.Fatal(err)
	}
	divRaw, err := divOp.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := peer2.store.PutOp(divRaw); err != nil {
		t.Fatal(err)
	}

	client.Travel(10 * time.Second)
	if err := client.Tick(bootstrap.FleetPollTickName); err != nil {
		t.Fatalf("poll after divergence: %v", err)
	}
	divBody := client.WithHeader("Authorization", authA).
		Get("/api/v1/networks/" + netIDHex + "/fleet/summary").
		AssertStatus(http.StatusOK).Body
	var divSum fleet.FleetSummary
	if err := json.Unmarshal([]byte(divBody), &divSum); err != nil {
		t.Fatal(err)
	}
	if divSum.AuthorityDigest.Status != fleet.DigestDivergent || !divSum.AuthorityDigest.Divergent || !divSum.AuthorityDigest.ChainHeadMatch || divSum.AuthorityDigest.OpsDigestMatch {
		t.Fatalf("expected divergent opsDigest: %+v", divSum.AuthorityDigest)
	}
	digestEvents := broadcasts.Named(fleet.EventAuthorityDigestChanged)
	if len(digestEvents) != 2 {
		t.Fatalf("expected 2 authority digest events, got %+v", digestEvents)
	}
	digestPayload, _ := digestEvents[1].Payload()["payload"].(map[string]any)
	if digestPayload["status"] != fleet.DigestDivergent {
		t.Fatalf("expected divergent authority digest payload, got %+v", digestEvents[1].Payload())
	}

	// 3. Lose connection to peer2 -> preserves last known values and marks stale.
	peer2.down.Store(true)
	client.Travel(15 * time.Second)
	if err := client.Tick(bootstrap.FleetPollTickName); err != nil {
		t.Fatalf("poll after peer2 down: %v", err)
	}
	peer2Body := client.WithHeader("Authorization", authA).
		Get("/api/v1/networks/" + netIDHex + "/servers/" + peer2.nodeIDHex).
		AssertStatus(http.StatusOK).Body
	var gotPeer2 fleet.ServerNode
	if err := json.Unmarshal([]byte(peer2Body), &gotPeer2); err != nil {
		t.Fatal(err)
	}
	if gotPeer2.Freshness != fleet.FreshnessStale || !gotPeer2.Stale || gotPeer2.StaleSince == nil || gotPeer2.LastContactAt == nil || gotPeer2.Authority == nil || gotPeer2.Authority.OpsDigest == "" {
		t.Fatalf("expected peer2 stale with preserved authority metadata, got %+v", gotPeer2)
	}
	if got := len(broadcasts.Named(fleet.EventServerStale)); got != 1 {
		t.Fatalf("expected 1 fleet.server.stale event after connection loss, got %d", got)
	}

	// 4. Advance clock past FLEET_STALE_AFTER (60s) without polling -> FleetStaleTickName
	// transitions peer1 to stale by timer and publishes fleet.server.stale.
	client.Travel(65 * time.Second)
	if err := client.Tick(bootstrap.FleetStaleTickName); err != nil {
		t.Fatalf("stale sweep tick: %v", err)
	}
	peer1Body := client.WithHeader("Authorization", authA).
		Get("/api/v1/networks/" + netIDHex + "/servers/" + peer1.nodeIDHex).
		AssertStatus(http.StatusOK).Body
	var gotPeer1 fleet.ServerNode
	if err := json.Unmarshal([]byte(peer1Body), &gotPeer1); err != nil {
		t.Fatal(err)
	}
	if gotPeer1.Freshness != fleet.FreshnessStale || !gotPeer1.Stale || gotPeer1.StaleSince == nil || gotPeer1.Authority == nil {
		t.Fatalf("expected peer1 stale after timer sweep, got %+v", gotPeer1)
	}
	if got := len(broadcasts.Named(fleet.EventServerStale)); got != 2 {
		t.Fatalf("expected 2 fleet.server.stale events total, got %d", got)
	}

	// 5. Advance beyond FLEET_DOWN_AFTER (120s) and poll peer2 down again -> confirmed_down!
	client.Travel(70 * time.Second)
	if err := client.Tick(bootstrap.FleetPollTickName); err != nil {
		t.Fatalf("poll after down threshold: %v", err)
	}
	downSumBody := client.WithHeader("Authorization", authA).
		Get("/api/v1/networks/" + netIDHex + "/fleet/summary").
		AssertStatus(http.StatusOK).Body
	var downSum fleet.FleetSummary
	if err := json.Unmarshal([]byte(downSumBody), &downSum); err != nil {
		t.Fatal(err)
	}
	if downSum.StatusCounts.Fresh != 1 || downSum.StatusCounts.ConfirmedDown != 1 || downSum.StatusCounts.NeverReported != 1 {
		t.Fatalf("unexpected counts after peer2 confirmed_down: %+v", downSum.StatusCounts)
	}

	// 6. Bring peer2 back online -> recovers to fresh with cleared stale flags.
	peer2.down.Store(false)
	client.Travel(10 * time.Second)
	if err := client.Tick(bootstrap.FleetPollTickName); err != nil {
		t.Fatalf("poll after peer2 recovery: %v", err)
	}
	recBody := client.WithHeader("Authorization", authA).
		Get("/api/v1/networks/" + netIDHex + "/servers/" + peer2.nodeIDHex).
		AssertStatus(http.StatusOK).Body
	var recPeer2 fleet.ServerNode
	if err := json.Unmarshal([]byte(recBody), &recPeer2); err != nil {
		t.Fatal(err)
	}
	if recPeer2.Freshness != fleet.FreshnessFresh || recPeer2.Stale || recPeer2.StaleSince != nil || recPeer2.Status != fleet.StatusHealthy {
		t.Fatalf("expected peer2 recovered to fresh, got %+v", recPeer2)
	}
}

func TestFleetSweepStalePublishesToLiveReverbServer(t *testing.T) {
	app, _ := startReverb(t, map[string]string{
		"QUEUE_CONNECTION":  "sync",
		"FLEET_STALE_AFTER": "60s",
	})
	ctx := app.Context(context.Background())
	if _, err := (db.Migrator{DB: db.From(ctx), Migrations: migrations.All}).Migrate(ctx); err != nil {
		t.Fatalf("migrate reverb test db: %v", err)
	}

	netID := strings.Repeat("c3", 32)
	srvID := strings.Repeat("d4", 32)
	now := time.Now().UTC()
	staleContact := now.Add(-120 * time.Second).UnixMilli()
	if _, err := db.Table("networks").InsertGetID(ctx, db.Values{
		"id":             netID,
		"name":           "reverb-fleet-net",
		"authority_node": "192.0.2.10:8443",
		"peers_count":    1,
		"region":         "eu-central",
		"created_at":     now,
		"updated_at":     now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("servers").InsertGetID(ctx, db.Values{
		"network_id":           netID,
		"server_id":            srvID,
		"name":                 "authority-reverb",
		"ip":                   "192.0.2.10",
		"role":                 "authority",
		"owner":                "operator",
		"region":               "eu-central",
		"country_code":         "DE",
		"status":               fleet.StatusHealthy,
		"freshness":            string(fleet.FreshnessFresh),
		"last_contact_at":      staleContact,
		"stale":                false,
		"traffic_status":       fleet.TrafficUnavailable,
		"protocols_json":       "[]",
		"telemetry_updated_at": now.Add(-120 * time.Second),
		"created_at":           now,
		"updated_at":           now,
	}); err != nil {
		t.Fatal(err)
	}

	transitions, err := services.From(ctx).Fleet.SweepStale(ctx)
	if err != nil {
		t.Fatalf("SweepStale publish to live Reverb failed: %v", err)
	}
	if len(transitions) != 1 || transitions[0].ServerID != srvID || transitions[0].NewFreshness != fleet.FreshnessStale {
		t.Fatalf("unexpected stale transitions: %+v", transitions)
	}
}
