package routes_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.laravel.com/console"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	"meshvpn.local/admin-api/bootstrap"
	"meshvpn.local/admin-api/commands"
	"meshvpn.local/admin-api/database/migrations"
	"meshvpn.local/admin-api/internal/adapter/authorityclient"
	"meshvpn.local/admin-api/internal/adapter/dbstore"
	"meshvpn.local/admin-api/internal/adapter/signerresolver"
	domainauth "meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/seats"
	"meshvpn.local/admin-api/internal/domain/signing"
	"meshvpn.local/admin-api/internal/testenv"
	"meshvpn.local/admin-api/services"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	meshcrypto "meshvpn.local/core/crypto"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

func runImportSigner(t *testing.T, client *laraveltest.Client, seedHex string, args ...string) error {
	t.Helper()
	cmd := &commands.ImportSigner{
		Stdin: strings.NewReader(seedHex + "\n"),
	}
	fs := flag.NewFlagSet("signer:import", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cmd.Flags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	var out bytes.Buffer
	c := console.New(nil, &out, &out)
	err := cmd.Run(client.Context(), c)
	if strings.Contains(out.String(), seedHex) {
		t.Fatalf("signer:import output leaked private key seed")
	}
	return err
}

func TestSeatsRuntimeWiringEndToEnd(t *testing.T) {
	// Fixture setup: rootKey only creates genesis, nodes, users, devices, and
	// resources on the test authority. The API receives ONLY SIGNER_MASTER_KEY
	// and imports the delegated svcKey (res:lease) via signer:import.
	rootKey := testKey(t, 11)
	svcKey := testKey(t, 12)
	usersWriteKey := testKey(t, 13)
	authKey := testKey(t, 14)
	nodeKey := testKey(t, 15)
	kekHex := strings.Repeat("5a", 32)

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
		Params:  &chain.Params{NetworkName: "wired-net", ChainThreshold: 100},
		Created: nowHLC.Uint64(),
	})
	addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     keyDef(svcKey, chain.RoleService, 0, "res:lease"),
		Created: nowHLC.Uint64() + 1,
	})
	head := addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     keyDef(usersWriteKey, chain.RoleService, 0, "res:lease", "users:write"),
		Created: nowHLC.Uint64() + 2,
	})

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
					oplog.ResourceLabel:        mustCBOR(t, "ext-gw-wired"),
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

	// Serve SyncDigest, SyncOps, and SubmitOp over TLS 1.3 mTLS.
	// SubmitOp permits ONLY svcKey.
	svcPub := svcKey.Public()
	svcKID := chain.KeyIDOf(chain.KeyTypeEd25519, svcPub[:])
	authSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		edPub, ok := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
		if !ok || len(edPub) != ed25519.PublicKeySize {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		callerKID := chain.KeyIDOf(chain.KeyTypeEd25519, edPub)
		caller := sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(callerKID[:])}
		var res sync.RawResult
		switch r.URL.Path {
		case sync.PathSyncDigest:
			res = authority.HandleSyncDigestRawResult(caller, body)
		case sync.PathSyncOps:
			res = authority.HandleSyncOpsRawResult(caller, body)
		case sync.PathSubmitOp:
			if !bytes.Equal(edPub, svcPub[:]) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			res = authority.HandleSubmitOpRawResult(caller, body)
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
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

	netIDHex := hex.EncodeToString(netID[:])
	resIDHex := hex.EncodeToString(resID)
	nodeIDHex := hex.EncodeToString(nodeIDBytes)
	peersRaw, err := json.Marshal([]controlplane.AuthorityPeer{{
		URL:     authSrv.URL,
		SignKey: authKey.Public().String(),
		Enabled: true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	peersJSON := string(peersRaw)

	// Shared DB migrated directly so we can test full restarts with fresh
	// services.New instances (laraveltest.RefreshDatabase rewrites sqlite: to :memory:).
	dbURL, drivers := testenv.NewIsolatedDB(t, "signer_wired")
	appKey := crypt.GenerateKey(crypt.AES256CBC)
	bootExisting := func(masterKey string) *laraveltest.Client {
		opts := bootstrap.Options() // REAL services.New wiring, NO override!
		extra := map[string]string{
			"DATABASE_URL": dbURL,
			"APP_KEY":      appKey,
		}
		if masterKey != "" {
			extra[signerresolver.EnvMasterKey] = masterKey
		}
		return laraveltest.New(t, opts, laraveltest.Env(testenv.AppEnv(extra)))
	}

	initConn, err := db.Open(db.Config{URL: dbURL}, drivers...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (db.Migrator{DB: initConn, Migrations: migrations.All}).Migrate(t.Context()); err != nil {
		_ = initConn.Close()
		t.Fatal(err)
	}
	_ = initConn.Close()

	client := bootExisting(kekHex)
	t.Cleanup(func() { services.From(client.Context()).Signers.Close() })
	ctx := client.Context()
	now := time.Now().UTC()

	// Seed network, resource, and owner operator.
	if err := db.Table("networks").Insert(ctx, db.Values{
		"id":             netIDHex,
		"name":           "wired-net",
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
		"label":         "ext-gw-wired",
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
		Handle:         "wired-owner",
		Password:       "fake-test-password-456",
		Role:           authz.RoleOwner,
		GrantNetworkID: netIDHex,
	})
	if err != nil {
		t.Fatal(err)
	}
	loginRes, err := services.From(ctx).Auth.Login(ctx, domainauth.LoginInput{
		NetworkID:  netIDHex,
		Handle:     op.Handle,
		Credential: "fake-test-password-456",
		RemoteIP:   "192.0.2.7",
	})
	if err != nil {
		t.Fatal(err)
	}
	authHeader := "Bearer " + loginRes.Token

	// Before importing a signer, seat issue fails closed with 503.
	client.WithHeader("Authorization", authHeader).
		PostJSON("/api/v1/networks/"+netIDHex+"/resources/"+resIDHex+"/seats", map[string]any{
			"seatIdx":    0,
			"holderKind": "node",
			"holderId":   nodeIDHex,
		}).AssertStatus(http.StatusServiceUnavailable)

	// signer:import rejects root role, root key disguised as service, users:write, and unpinned peer.
	rootSeedHex := hex.EncodeToString(rootKey.Seed())
	uwSeedHex := hex.EncodeToString(usersWriteKey.Seed())
	svcSeedHex := hex.EncodeToString(svcKey.Seed())

	if err := runImportSigner(t, client, rootSeedHex,
		"--network", netIDHex, "--role", "root", "--peers", peersJSON, "--key-stdin"); !errors.Is(err, signing.ErrForbiddenRole) {
		t.Fatalf("import --role root: got %v, want ErrForbiddenRole", err)
	}
	if err := runImportSigner(t, client, rootSeedHex,
		"--network", netIDHex, "--role", "service", "--peers", peersJSON, "--key-stdin"); !errors.Is(err, signing.ErrForbiddenRole) {
		t.Fatalf("import root key as service: got %v, want ErrForbiddenRole", err)
	}
	if err := runImportSigner(t, client, uwSeedHex,
		"--network", netIDHex, "--role", "service", "--peers", peersJSON, "--key-stdin"); !errors.Is(err, signing.ErrForbiddenScope) {
		t.Fatalf("import users:write key: got %v, want ErrForbiddenScope", err)
	}
	unpinnedPeers := `[{"url":"` + authSrv.URL + `","enabled":true}]`
	if err := runImportSigner(t, client, svcSeedHex,
		"--network", netIDHex, "--role", "service", "--peers", unpinnedPeers, "--key-stdin"); !errors.Is(err, authorityclient.ErrMissingPin) {
		t.Fatalf("import unpinned peer: got %v, want ErrMissingPin", err)
	}

	// Import the valid delegated res:lease key.
	if err := runImportSigner(t, client, svcSeedHex,
		"--network", netIDHex, "--role", "service", "--peers", peersJSON, "--key-stdin"); err != nil {
		t.Fatalf("import valid delegated key: %v", err)
	}
	// Repeated import without --rotate fails closed without replacing the row.
	if err := runImportSigner(t, client, svcSeedHex,
		"--network", netIDHex, "--role", "service", "--peers", peersJSON, "--key-stdin"); !errors.Is(err, controlplane.ErrChainConflict) {
		t.Fatalf("repeated import without --rotate: got %v, want ErrChainConflict", err)
	}
	_ = kekHex

	// Stored private key must be sealed (never plaintext seed).
	stored, err := (dbstore.SignerStore{}).GetSigner(ctx, netIDHex)
	if err != nil {
		t.Fatalf("GetSigner after import: %v", err)
	}
	if bytes.Contains(stored.EncryptedPrivateKey, svcKey.Seed()) {
		t.Fatal("encrypted_private_key contains plaintext seed")
	}

	// GET /resources returns 200.
	resListResp := client.WithHeader("Authorization", authHeader).
		Get("/api/v1/networks/" + netIDHex + "/resources")
	resListResp.AssertStatus(http.StatusOK)

	// POST .../seats issues seat 0 (epoch 1) through the REAL runtime wiring.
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

	// Verify persisted author-chain cursor advanced to seq 1 with no pending op left.
	stored, err = (dbstore.SignerStore{}).GetSigner(ctx, netIDHex)
	if err != nil {
		t.Fatalf("GetSigner after issue: %v", err)
	}
	if stored.LastSeq != 1 || stored.PrevOpHash == "" || stored.PendingOp != nil {
		t.Fatalf("unexpected signer cursor after issue: seq=%d prev=%q pending=%+v",
			stored.LastSeq, stored.PrevOpHash, stored.PendingOp)
	}
	op1Hash := stored.PrevOpHash

	// Verify compile.GatewaySeats sees the delivered seat.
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
	snaps := map[string]*extsub.ExternalSubSnapshot{
		string(resID): {
			Version:    1,
			ResourceID: resID,
			FetchedAt:  nowSec,
			Health:     extsub.HealthActive,
			Endpoints: []extsub.ExternalEndpoint{{
				Protocol: "vless",
				Host:     "198.51.100.51",
				Port:     443,
			}},
		},
	}
	st1, sp1 := evalState()
	gw1, err := compile.GatewaySeats(st1, sp1, snaps, nowSec)
	if err != nil || len(gw1) != 1 || !bytes.Equal(gw1[0].Gateway, nodeIDBytes) {
		t.Fatalf("expected 1 delivered gateway seat, got %+v err=%v", gw1, err)
	}

	// Missing SIGNER_MASTER_KEY on a fresh instance fails closed (503 on mutations and signer:import).
	noKeyClient := bootExisting("")
	t.Cleanup(func() { services.From(noKeyClient.Context()).Signers.Close() })
	if err := runImportSigner(t, noKeyClient, svcSeedHex,
		"--network", netIDHex, "--role", "service", "--peers", peersJSON, "--key-stdin"); !errors.Is(err, signerresolver.ErrMissingMasterKey) {
		t.Fatalf("signer:import without master key: got %v, want ErrMissingMasterKey", err)
	}
	noKeyClient.WithHeader("Authorization", authHeader).
		Delete("/api/v1/networks/" + netIDHex + "/resources/" + resIDHex + "/seats/" + created.ID).
		AssertStatus(http.StatusServiceUnavailable)

	// Simulated restart with SIGNER_MASTER_KEY: DELETE .../seats/{seatId} chains seq 2 onto op1Hash.
	restarted := bootExisting(kekHex)
	t.Cleanup(func() { services.From(restarted.Context()).Signers.Close() })
	restarted.WithHeader("Authorization", authHeader).
		Delete("/api/v1/networks/" + netIDHex + "/resources/" + resIDHex + "/seats/" + created.ID).
		AssertStatus(http.StatusNoContent)

	storedAfter, err := (dbstore.SignerStore{}).GetSigner(restarted.Context(), netIDHex)
	if err != nil {
		t.Fatalf("GetSigner after revoke: %v", err)
	}
	if storedAfter.LastSeq != 2 || storedAfter.PrevOpHash == op1Hash || storedAfter.PendingOp != nil {
		t.Fatalf("unexpected signer cursor after revoke: seq=%d prev=%q pending=%+v",
			storedAfter.LastSeq, storedAfter.PrevOpHash, storedAfter.PendingOp)
	}

	// Confirm the tombstone op in the authority store has author=svcKID, seq=2, prev=op1Hash.
	op2HashBytes, err := hex.DecodeString(storedAfter.PrevOpHash)
	if err != nil {
		t.Fatal(err)
	}
	var op2Hash oplog.Hash
	copy(op2Hash[:], op2HashBytes)
	op2Raws, ok := syncStore.GetOps(op2Hash)
	if !ok || len(op2Raws) == 0 {
		t.Fatalf("missing tombstone op %s in authority store", storedAfter.PrevOpHash)
	}
	op2, err := oplog.Decode(op2Raws[0])
	if err != nil {
		t.Fatal(err)
	}
	if op2.Seq != 2 || !bytes.Equal(op2.Author.Key, svcKID[:]) || hex.EncodeToString(op2.PrevByAuthor) != op1Hash {
		t.Fatalf("broken author chain across restart: seq=%d author=%x prev=%x want prev=%s",
			op2.Seq, op2.Author.Key, op2.PrevByAuthor, op1Hash)
	}

	st2, sp2 := evalState()
	gw2, err := compile.GatewaySeats(st2, sp2, snaps, nowSec)
	if err != nil || len(gw2) != 0 {
		t.Fatalf("expected 0 delivered gateway seats after revoke, got %+v err=%v", gw2, err)
	}

	// Explicit --rotate refuses cursor regression for the same (key_id, incarnation).
	if err := runImportSigner(t, restarted, svcSeedHex,
		"--network", netIDHex, "--role", "service", "--peers", peersJSON, "--key-stdin", "--rotate"); !errors.Is(err, controlplane.ErrChainConflict) {
		t.Fatalf("rotate with regressed cursor: got %v, want ErrChainConflict", err)
	}
	// Explicit --rotate with matching cursor succeeds.
	if err := runImportSigner(t, restarted, svcSeedHex,
		"--network", netIDHex, "--role", "service", "--peers", peersJSON, "--key-stdin", "--rotate",
		"--last-seq", "2", "--prev-op-hash", storedAfter.PrevOpHash); err != nil {
		t.Fatalf("rotate with current cursor: %v", err)
	}

	// --peers-file avoids exposing secret authority base paths in argv/sudo logs.
	tmpDir := t.TempDir()
	openPeersPath := filepath.Join(tmpDir, "open-peers.json")
	if err := os.WriteFile(openPeersPath, []byte(peersJSON), 0o644); err != nil { //nolint:gosec // test data
		t.Fatal(err)
	}
	if err := os.Chmod(openPeersPath, 0o644); err != nil { //nolint:gosec // test data
		t.Fatal(err)
	}
	if err := runImportSigner(t, restarted, svcSeedHex,
		"--network", netIDHex, "--role", "service", "--peers-file", openPeersPath, "--key-stdin", "--rotate",
		"--last-seq", "2", "--prev-op-hash", storedAfter.PrevOpHash); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("world-readable --peers-file: got %v, want 0600 permission error", err)
	}
	// Mutually exclusive --peers and --peers-file rejected.
	if err := runImportSigner(t, restarted, svcSeedHex,
		"--network", netIDHex, "--role", "service", "--peers", peersJSON, "--peers-file", openPeersPath, "--key-stdin", "--rotate",
		"--last-seq", "2", "--prev-op-hash", storedAfter.PrevOpHash); err == nil {
		t.Fatal("expected error when both --peers and --peers-file are supplied")
	}
	// Missing both --peers and --peers-file rejected.
	if err := runImportSigner(t, restarted, svcSeedHex,
		"--network", netIDHex, "--role", "service", "--key-stdin"); err == nil {
		t.Fatal("expected error when neither --peers nor --peers-file is supplied")
	}
	// Mode-0600 --peers-file succeeds cleanly.
	securePeersPath := filepath.Join(tmpDir, "peers.json")
	if err := os.WriteFile(securePeersPath, []byte(peersJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(securePeersPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runImportSigner(t, restarted, svcSeedHex,
		"--network", netIDHex, "--role", "service", "--peers-file", securePeersPath, "--key-stdin", "--rotate",
		"--last-seq", "2", "--prev-op-hash", storedAfter.PrevOpHash); err != nil {
		t.Fatalf("import via mode-0600 --peers-file: %v", err)
	}
}
