package routes_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	gosync "sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	"meshvpn.local/admin-api/bootstrap"
	"meshvpn.local/admin-api/internal/adapter/authorityclient"
	"meshvpn.local/admin-api/internal/adapter/dbstore"
	"meshvpn.local/admin-api/internal/adapter/httpx"
	domainauth "meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/seats"
	"meshvpn.local/admin-api/internal/domain/signing"
	"meshvpn.local/admin-api/services"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	meshcrypto "meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

type fixedSyncClock int64

func (c fixedSyncClock) Now() int64                        { return int64(c) }
func (c fixedSyncClock) AfterFunc(int64, func()) env.Timer { return noopTimer{} }

type noopTimer struct{}

func (noopTimer) Stop() bool { return false }

type memSignerStore struct {
	mu     gosync.Mutex
	states map[string]controlplane.SignerState
}

func (m *memSignerStore) GetSigner(_ context.Context, networkID string) (controlplane.SignerState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[networkID]
	if !ok {
		return controlplane.SignerState{}, controlplane.ErrChainConflict
	}
	if st.PendingOp != nil {
		p := *st.PendingOp
		p.Op = bytes.Clone(st.PendingOp.Op)
		st.PendingOp = &p
	}
	return st, nil
}

func (m *memSignerStore) SaveSigner(_ context.Context, st controlplane.SignerState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.states[st.NetworkID] = st
	return nil
}

func (m *memSignerStore) ReservePendingOp(_ context.Context, networkID string, incarnation, expectedLastSeq uint64, pending controlplane.PendingOp) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[networkID]
	if !ok {
		return controlplane.ErrChainConflict
	}
	if st.PendingOp != nil {
		return controlplane.ErrPendingOpExists
	}
	if st.Incarnation != incarnation || st.LastSeq != expectedLastSeq {
		return controlplane.ErrChainConflict
	}
	p := pending
	p.Op = bytes.Clone(pending.Op)
	st.PendingOp = &p
	m.states[networkID] = st
	return nil
}

func (m *memSignerStore) CommitPendingOp(_ context.Context, networkID string, incarnation, seq uint64, opHash string, updatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[networkID]
	if !ok || st.PendingOp == nil || st.PendingOp.Incarnation != incarnation || st.PendingOp.Seq != seq || st.PendingOp.OpHash != opHash {
		return controlplane.ErrChainConflict
	}
	st.LastSeq = seq
	st.PrevOpHash = opHash
	st.PendingOp = nil
	st.UpdatedAt = updatedAt
	m.states[networkID] = st
	return nil
}

func (m *memSignerStore) ClearPendingOp(_ context.Context, networkID string, incarnation, seq uint64, opHash string, updatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[networkID]
	if !ok || st.PendingOp == nil || st.PendingOp.Incarnation != incarnation || st.PendingOp.Seq != seq || st.PendingOp.OpHash != opHash {
		return controlplane.ErrChainConflict
	}
	st.PendingOp = nil
	st.UpdatedAt = updatedAt
	m.states[networkID] = st
	return nil
}

func (m *memSignerStore) UpdateChainHead(_ context.Context, networkID string, incarnation, expectedLastSeq, newSeq uint64, prevOpHash string, updatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.states[networkID]
	st.LastSeq = newSeq
	st.PrevOpHash = prevOpHash
	st.UpdatedAt = updatedAt
	m.states[networkID] = st
	return nil
}

func (m *memSignerStore) StartNewIncarnation(_ context.Context, networkID string, incarnation uint64, updatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.states[networkID]
	st.Incarnation = incarnation
	st.LastSeq = 0
	st.PrevOpHash = ""
	st.PendingOp = nil
	st.UpdatedAt = updatedAt
	m.states[networkID] = st
	return nil
}

func testKey(t *testing.T, tag byte) meshcrypto.PrivateKey {
	t.Helper()
	k, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{tag}, meshcrypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustCBOR(t *testing.T, v any) cbor.RawMessage {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func selfSignedServerCert(t *testing.T, priv meshcrypto.PrivateKey) tls.Certificate {
	t.Helper()
	stdPriv := ed25519.NewKeyFromSeed(priv.Seed())
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "meshvpn-authority"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, stdPriv.Public(), stdPriv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: stdPriv}
}

func TestResourcesAndSeatsEndToEndWithoutRootKey(t *testing.T) {
	// Fixture setup: root key exists only here to bootstrap genesis, node, user,
	// device, and resource records. The API runtime receives ONLY the delegated
	// service key carrying res:lease (no root, no users:write, no nodes:write).
	rootKey := testKey(t, 1)
	svcKey := testKey(t, 2)
	authKey := testKey(t, 3)
	nodeKey := testKey(t, 4)

	nowMs := time.Now().UTC().UnixMilli()
	nowHLC := hlc.New(nowMs, 0)
	nowSec := uint64(nowMs / 1000)

	c := chain.New()
	var prev chain.Hash
	var aums [][]byte
	addAUM := func(a *chain.AUM) chain.Hash {
		if prev != (chain.Hash{}) {
			a.Prev = prev[:]
		}
		if err := a.Sign(rootKey); err != nil {
			t.Fatal(err)
		}
		raw, err := a.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Add(raw); err != nil {
			t.Fatal(err)
		}
		aums = append(aums, raw)
		h, err := a.Hash()
		if err != nil {
			t.Fatal(err)
		}
		prev = h
		return h
	}
	keyDef := func(k meshcrypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}
	}

	netID := addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     keyDef(rootKey, chain.RoleRoot, 100, chain.ScopeChain, "nodes:write", "res:write", "users:write"),
		Params:  &chain.Params{NetworkName: "e2e-net", ChainThreshold: 100},
		Created: nowHLC.Uint64(),
	})
	head := addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     keyDef(svcKey, chain.RoleService, 0, "res:lease"),
		Created: nowHLC.Uint64() + 1,
	})
	st, ok := c.State(head)
	if !ok {
		t.Fatal("missing chain state")
	}

	// Pre-populate core/sync.Authority with fixture AUMs + Node + User + Device + Resource.
	syncStore := sync.NewMemStore()
	if _, err := syncStore.AddAUMsAtomic(aums); err != nil {
		t.Fatal(err)
	}
	nodePub := nodeKey.Public()
	nodeIDBytes, err := creds.NodeID(nodePub[:])
	if err != nil {
		t.Fatal(err)
	}
	var authID [32]byte
	authPub := authKey.Public()
	authNID, err := creds.NodeID(authPub[:])
	if err != nil {
		t.Fatal(err)
	}
	copy(authID[:], authNID)

	authority := sync.NewAuthority(sync.AuthorityConfig{
		NetworkID:   netID,
		AuthorityID: authID,
		Store:       syncStore,
		Clock:       fixedSyncClock(nowMs + 5000),
	})

	rootPub := rootKey.Public()
	rootKID := chain.KeyIDOf(chain.KeyTypeEd25519, rootPub[:])
	rootCaller := sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(rootKID[:])}

	userID := bytes.Repeat([]byte{0x11}, 16)
	deviceID := bytes.Repeat([]byte{0x22}, 16)
	resNonce := bytes.Repeat([]byte{0x33}, 16)
	resID := oplog.CreatorID(oplog.LabelResourceID, rootKID[:], resNonce)

	var rootSeq uint64
	var rootPrev oplog.Hash
	fixtureOps := []oplog.Op{
		{
			Version: 1,
			Time:    nowHLC.Uint64() + 10,
			Body: oplog.OpBody{
				Entity: oplog.EntityRef{Type: oplog.EntityNode, ID: nodeIDBytes},
				Action: oplog.ActionPut,
				Fields: map[uint64]cbor.RawMessage{
					oplog.NodeRoles:   mustCBOR(t, []string{compile.RoleEntry}),
					oplog.NodeSignKey: mustCBOR(t, nodePub[:]),
					oplog.NodeBoxKey:  mustCBOR(t, bytes.Repeat([]byte{0x44}, 32)),
				},
			},
		},
		{
			Version: 1,
			Time:    nowHLC.Uint64() + 11,
			Body: oplog.OpBody{
				Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: userID},
				Action: oplog.ActionPut,
				Fields: map[uint64]cbor.RawMessage{
					oplog.UserStatus:  mustCBOR(t, uint64(compile.UserActive)),
					oplog.UserCredGen: mustCBOR(t, uint64(1)),
				},
			},
		},
		{
			Version: 1,
			Time:    nowHLC.Uint64() + 12,
			Body: oplog.OpBody{
				Entity: oplog.EntityRef{Type: oplog.EntityDevice, ID: deviceID},
				Action: oplog.ActionPut,
				Fields: map[uint64]cbor.RawMessage{
					oplog.DeviceUser:    mustCBOR(t, userID),
					oplog.DeviceSlot:    mustCBOR(t, uint64(0)),
					oplog.DeviceSlotGen: mustCBOR(t, uint64(1)),
					oplog.DeviceManual:  mustCBOR(t, true),
				},
			},
		},
		{
			Version: 1,
			Time:    nowHLC.Uint64() + 13,
			Body: oplog.OpBody{
				Entity: oplog.EntityRef{Type: oplog.EntityResource, ID: resID},
				Action: oplog.ActionPut,
				Fields: map[uint64]cbor.RawMessage{
					oplog.ResourceLabel:        mustCBOR(t, "ext-gw-1"),
					oplog.ResourceProvider:     mustCBOR(t, "example-provider"),
					oplog.ResourceKind:         mustCBOR(t, uint64(1)),
					oplog.ResourceDelivery:     mustCBOR(t, uint64(1)),
					oplog.ResourceCapacityMode: mustCBOR(t, uint64(1)),
					oplog.ResourceCapacity:     mustCBOR(t, uint64(4)),
					oplog.ResourceCreatorKey:   mustCBOR(t, rootKID[:]),
					oplog.ResourceIDNonce:      mustCBOR(t, resNonce),
					oplog.ResourceStatus:       mustCBOR(t, uint64(1)),
				},
			},
		},
	}

	for i := range fixtureOps {
		op := &fixtureOps[i]
		rootSeq++
		op.Seq = rootSeq
		if rootSeq > 1 {
			op.PrevByAuthor = bytes.Clone(rootPrev[:])
		}
		op.Network = bytes.Clone(netID[:])
		op.TrustHead = bytes.Clone(head[:])
		op.Author = oplog.SignerID{Key: bytes.Clone(rootKID[:]), Incarnation: 1}
		if err := op.Sign(rootKey); err != nil {
			t.Fatal(err)
		}
		raw, err := op.Encode()
		if err != nil {
			t.Fatal(err)
		}
		h, err := op.Hash()
		if err != nil {
			t.Fatal(err)
		}
		resp, err := authority.SubmitOp(rootCaller, &sync.SubmitOpRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: netID[:],
			Op:        raw,
		})
		if err != nil || resp.Status != sync.SubmitAccepted {
			t.Fatalf("seed op %d failed: status=%v err=%v", i, resp, err)
		}
		rootPrev = h
	}

	// Start TLS 1.3 mTLS authority HTTP endpoint allowing only svcKey.
	svcPub := svcKey.Public()
	svcKID := chain.KeyIDOf(chain.KeyTypeEd25519, svcPub[:])
	authSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != sync.PathSubmitOp {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		edPub, ok := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
		if !ok || !bytes.Equal(edPub, svcPub[:]) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		caller := sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(svcKID[:])}
		res := authority.HandleSubmitOpRawResult(caller, body)
		w.Header().Set("Content-Type", "application/cbor")
		w.WriteHeader(res.Status)
		_, _ = w.Write(res.Body)
	}))
	authSrv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAnyClientCert,
		Certificates: []tls.Certificate{selfSignedServerCert(t, authKey)},
	}
	authSrv.StartTLS()
	t.Cleanup(authSrv.Close)

	// Build API-side delegated signer (NO rootKey anywhere past this line!).
	del, err := signing.NewDelegatedSigner(st, netID, head, svcKey, 1)
	if err != nil {
		t.Fatalf("NewDelegatedSigner: %v", err)
	}
	signer, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	netIDHex := hex.EncodeToString(netID[:])
	signerStore := &memSignerStore{
		states: map[string]controlplane.SignerState{
			netIDHex: {
				NetworkID:   netIDHex,
				KeyID:       hex.EncodeToString(svcKID[:]),
				KeyRole:     "service",
				Incarnation: 1,
			},
		},
	}
	authClient, err := authorityclient.New(authorityclient.Config{
		ClientKey: svcKey,
		Peers: []authorityclient.Peer{{
			URL:     authSrv.URL,
			SignKey: authKey.Public().String(),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(authClient.Close)

	submitter, err := controlplane.NewSubmitter(signer, signerStore, authClient, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Boot Laravel for Go API with test SQLite database and real migrations.
	opts, declaredRoutes := bootstrap.BuildOptions()
	var appRef *laravel.App
	opts.Services = laravel.BuildServices(func(e *config.Env, app *laravel.App) services.Services {
		appRef = app
		svcs := services.New(e, app)
		svcs.Seats = seats.NewService(
			dbstore.SeatsStore{},
			dbstore.AuthStore{},
			func(_ context.Context, requestedNet string) (seats.Submitter, error) {
				if requestedNet != netIDHex {
					return nil, nil
				}
				return submitter, nil
			},
			svcs.Policy,
			nil,
		)
		return svcs
	})

	client := laraveltest.New(t, opts, laraveltest.Env(map[string]string{
		"APP_ENV":              "testing",
		"DATABASE_URL":         "sqlite::memory:",
		"CACHE_STORE":          "memory",
		"QUEUE_CONNECTION":     "sync",
		"BROADCAST_CONNECTION": "discard",
		"OTEL_SDK_DISABLED":    "true",
	}), laraveltest.RefreshDatabase)

	// Verify all registered routes satisfy explicit authz audit.
	if err := httpx.AuditRegisteredRoutes(appRef.Routes(), declaredRoutes(), authz.NewDefaultPolicy()); err != nil {
		t.Fatalf("route authorization audit failed: %v", err)
	}

	ctx := client.Context()
	now := time.Now().UTC()
	resIDHex := hex.EncodeToString(resID)
	nodeIDHex := hex.EncodeToString(nodeIDBytes)

	// Seed network, resource, and operator into API SQLite DB.
	if _, err := db.Table("networks").InsertGetID(ctx, db.Values{
		"id":             netIDHex,
		"name":           "e2e-net",
		"authority_node": "192.0.2.10:8443",
		"peers_count":    1,
		"region":         "eu-central",
		"created_at":     now,
		"updated_at":     now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("resources").InsertGetID(ctx, db.Values{
		"network_id":    netIDHex,
		"resource_id":   resIDHex,
		"label":         "ext-gw-1",
		"provider":      "example-provider",
		"kind":          "ext_sub",
		"delivery":      "gateway",
		"capacity_mode": "fixed",
		"capacity":      4,
		"source_gen":    0,
		"status":        "active",
		"tags_json":     "[]",
		"updated_at_ms": now.UnixMilli(),
		"created_at":    now,
		"updated_at":    now,
	}); err != nil {
		t.Fatal(err)
	}
	op, err := services.From(ctx).Auth.CreateOperator(ctx, domainauth.CreateOperatorInput{
		Handle:         "e2e-owner",
		Password:       "fake-test-password-123",
		Role:           authz.RoleOwner,
		GrantNetworkID: netIDHex,
	})
	if err != nil {
		t.Fatal(err)
	}
	loginRes, err := services.From(ctx).Auth.Login(ctx, domainauth.LoginInput{
		NetworkID:  netIDHex,
		Handle:     op.Handle,
		Credential: "fake-test-password-123",
		RemoteIP:   "192.0.2.5",
	})
	if err != nil {
		t.Fatal(err)
	}
	authHeader := "Bearer " + loginRes.Token

	// Unauthenticated request returns 401.
	client.Get("/api/v1/networks/" + netIDHex + "/resources").AssertStatus(http.StatusUnauthorized)

	// Ungranted network returns 404.
	client.WithHeader("Authorization", authHeader).
		Get("/api/v1/networks/" + strings.Repeat("ff", 32) + "/resources").
		AssertStatus(http.StatusNotFound)

	// GET /resources returns the seeded resource.
	resListResp := client.WithHeader("Authorization", authHeader).
		Get("/api/v1/networks/" + netIDHex + "/resources")
	resListResp.AssertStatus(http.StatusOK)
	var resList seats.ResourceListResponse
	if err := json.Unmarshal([]byte(resListResp.Body), &resList); err != nil {
		t.Fatalf("decode resources: %v", err)
	}
	if len(resList.Items) != 1 || resList.Items[0].ID != resIDHex {
		t.Fatalf("unexpected resources response: %+v", resList)
	}

	// POST /resources/{resourceId}/seats issues seat 0 using ONLY delegated res:lease key.
	createResp := client.WithHeader("Authorization", authHeader).
		PostJSON("/api/v1/networks/"+netIDHex+"/resources/"+resIDHex+"/seats", map[string]any{
			"seatIdx":    0,
			"holderKind": "node",
			"holderId":   nodeIDHex,
		})
	createResp.AssertStatus(http.StatusCreated)
	var created seats.SeatLease
	if err := json.Unmarshal([]byte(createResp.Body), &created); err != nil {
		t.Fatalf("decode created seat: %v", err)
	}
	if created.LeaseEpoch != 1 || created.State != seats.SeatStateActive {
		t.Fatalf("unexpected created seat: %+v", created)
	}

	// GET /resources/{resourceId}/seats lists the issued seat.
	seatListResp := client.WithHeader("Authorization", authHeader).
		Get("/api/v1/networks/" + netIDHex + "/resources/" + resIDHex + "/seats")
	seatListResp.AssertStatus(http.StatusOK)
	var seatList seats.SeatLeaseListResponse
	if err := json.Unmarshal([]byte(seatListResp.Body), &seatList); err != nil {
		t.Fatalf("decode seats: %v", err)
	}
	if len(seatList.Items) != 1 || seatList.Items[0].ID != created.ID {
		t.Fatalf("unexpected seats list: %+v", seatList)
	}

	// Verify oplog.State -> Evaluator.Seats() -> compile.FromOplog + compile.GatewaySeats.
	evalState := func() (*oplog.State, *oplog.SeatProjection) {
		t.Helper()
		set := oplog.NewSet()
		for _, h := range syncStore.OpHashes() {
			raws, ok := syncStore.GetOps(h)
			if !ok || len(raws) == 0 {
				t.Fatalf("missing op bytes for %x", h)
			}
			if _, err := set.Add(raws[0]); err != nil {
				t.Fatalf("set.Add: %v", err)
			}
		}
		ev := oplog.NewEvaluator(c, set, hlc.New(nowMs+10_000, 0))
		return ev.State(), ev.Seats()
	}

	oplogState, seatProj := evalState()
	compiledState, err := compile.FromOplog(oplogState, compile.MetaFromOplog(oplogState))
	if err != nil {
		t.Fatalf("compile.FromOplog: %v", err)
	}
	if len(compiledState.Nodes) != 1 || len(compiledState.Users) != 1 || len(compiledState.Devices) != 1 {
		t.Fatalf("unexpected compiled counts: nodes=%d users=%d devices=%d",
			len(compiledState.Nodes), len(compiledState.Users), len(compiledState.Devices))
	}
	snaps := map[string]*extsub.ExternalSubSnapshot{
		string(resID): {
			Version:    1,
			ResourceID: resID,
			FetchedAt:  nowSec,
			Health:     extsub.HealthActive,
			Endpoints: []extsub.ExternalEndpoint{{
				Protocol: "vless",
				Host:     "198.51.100.50",
				Port:     443,
			}},
		},
	}
	gwSeats, err := compile.GatewaySeats(oplogState, seatProj, snaps, nowSec)
	if err != nil {
		t.Fatalf("compile.GatewaySeats: %v", err)
	}
	if len(gwSeats) != 1 || !bytes.Equal(gwSeats[0].Gateway, nodeIDBytes) || gwSeats[0].Seat != 0 {
		t.Fatalf("expected delivered gateway seat 0 on node, got %+v", gwSeats)
	}

	// DELETE /resources/{resourceId}/seats/{seatId} tombstones seat 0 via delegated key.
	client.WithHeader("Authorization", authHeader).
		Delete("/api/v1/networks/" + netIDHex + "/resources/" + resIDHex + "/seats/" + created.ID).
		AssertStatus(http.StatusNoContent)

	oplogStateAfter, seatProjAfter := evalState()
	gwSeatsAfter, err := compile.GatewaySeats(oplogStateAfter, seatProjAfter, snaps, nowSec)
	if err != nil {
		t.Fatalf("compile.GatewaySeats after revoke: %v", err)
	}
	if len(gwSeatsAfter) != 0 {
		t.Fatalf("expected 0 delivered gateway seats after revoke, got %+v", gwSeatsAfter)
	}

	// Verify audit rows recorded both issue and revoke actions without leaking hashes.
	type auditRow struct {
		Action      string `db:"action"`
		Outcome     string `db:"outcome"`
		DetailsJSON string `db:"details_json"`
	}
	rows, err := db.Select[auditRow](ctx,
		"select action, outcome, details_json from audit_logs where network_id = ? and action in ('seat.issued', 'seat.revoked') order by id asc",
		netIDHex,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Action != "seat.issued" || rows[1].Action != "seat.revoked" {
		t.Fatalf("unexpected audit rows: %+v", rows)
	}
	for _, r := range rows {
		if r.Outcome != "success" {
			t.Fatalf("expected success outcome, got %+v", r)
		}
		if strings.Contains(strings.ToLower(r.DetailsJSON), "hash") {
			t.Fatalf("audit details unexpectedly leaked hash key: %s", r.DetailsJSON)
		}
	}
}
