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
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"

	"meshvpn.local/admin-api/bootstrap"
	"meshvpn.local/admin-api/database/migrations"
	"meshvpn.local/admin-api/internal/adapter/dbstore"
	"meshvpn.local/admin-api/internal/adapter/httpx"
	"meshvpn.local/admin-api/internal/adapter/signerresolver"
	domainauth "meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/users"
	"meshvpn.local/admin-api/services"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
	meshcrypto "meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

type usersAuthorityHarness struct {
	chain       *chain.Chain
	netID       chain.Hash
	netIDHex    string
	authSrv     *httptest.Server
	syncStore   *sync.MemStore
	peersJSON   string
	nowMs       int64
	unreachable atomic.Bool
}

func newUsersAuthorityHarness(t *testing.T, rootKey, authKey, delegatedKey meshcrypto.PrivateKey, role uint8, scopes ...string) *usersAuthorityHarness {
	t.Helper()
	nowMs := time.Now().UTC().UnixMilli()
	nowHLC := hlc.New(nowMs, 0)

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
	keyDef := func(k meshcrypto.PrivateKey, r uint8, w uint16, sc ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: r, Weight: w, Scopes: sc}
	}

	netID := addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     keyDef(rootKey, chain.RoleRoot, 100, chain.ScopeChain, "users:write"),
		Params:  &chain.Params{NetworkName: "users-e2e-net", ChainThreshold: 100},
		Created: nowHLC.Uint64(),
	})
	var weight uint16
	if role == chain.RoleAdmin {
		weight = 10
	}
	addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     keyDef(delegatedKey, role, weight, scopes...),
		Created: nowHLC.Uint64() + 1,
	})

	syncStore := sync.NewMemStore()
	if _, err := syncStore.AddAUMsAtomic(aums); err != nil {
		t.Fatal(err)
	}
	var authID [32]byte
	authPub := authKey.Public()
	nid, err := creds.NodeID(authPub[:])
	if err != nil {
		t.Fatal(err)
	}
	copy(authID[:], nid)
	authority := sync.NewAuthority(sync.AuthorityConfig{
		NetworkID:   netID,
		AuthorityID: authID,
		Store:       syncStore,
		Clock:       fixedSyncClock(nowMs + 5000),
	})

	h := &usersAuthorityHarness{
		chain:     c,
		netID:     netID,
		netIDHex:  hex.EncodeToString(netID[:]),
		syncStore: syncStore,
		nowMs:     nowMs,
	}

	delPub := delegatedKey.Public()
	authSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.unreachable.Load() {
			w.Header().Set("Content-Type", "application/cbor")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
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
			// Enforce that the root key is NEVER used on SubmitOp.
			if !bytes.Equal(edPub, delPub[:]) {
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

	peersRaw, err := json.Marshal([]controlplane.AuthorityPeer{{
		URL:     authSrv.URL,
		SignKey: authKey.Public().String(),
		Enabled: true,
	}})
	if err != nil {
		t.Fatal(err)
	}

	h.authSrv = authSrv
	h.peersJSON = string(peersRaw)
	return h
}

func (h *usersAuthorityHarness) compileState(t *testing.T) (*oplog.State, *compile.State) {
	t.Helper()
	set := oplog.NewSet()
	for _, oh := range h.syncStore.OpHashes() {
		raws, ok := h.syncStore.GetOps(oh)
		if !ok || len(raws) == 0 {
			t.Fatalf("missing op bytes for %x", oh)
		}
		if _, err := set.Add(raws[0]); err != nil {
			t.Fatalf("set.Add: %v", err)
		}
	}
	ev := oplog.NewEvaluator(h.chain, set, hlc.New(h.nowMs+10_000, 0))
	ost := ev.State()
	cst, err := compile.FromOplog(ost, compile.MetaFromOplog(ost))
	if err != nil {
		t.Fatalf("compile.FromOplog: %v", err)
	}
	return ost, cst
}

func bootWiredUsersClient(t *testing.T, netIDHex, kekHex string) (*laraveltest.Client, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "users-e2e.sqlite")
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
	origServices := opts.Services
	opts.Services = laravel.BuildServices(func(e *config.Env, app *laravel.App) services.Services {
		appRef = app
		return services.New(e, app)
	})
	_ = origServices

	client := laraveltest.New(t, opts, laraveltest.Env(map[string]string{
		"APP_ENV":                   "testing",
		"DATABASE_URL":              "sqlite:" + dbPath,
		"CACHE_STORE":               "memory",
		"QUEUE_CONNECTION":          "sync",
		"BROADCAST_CONNECTION":      "discard",
		"OTEL_SDK_DISABLED":         "true",
		signerresolver.EnvMasterKey: kekHex,
	}))
	t.Cleanup(func() { services.From(client.Context()).Signers.Close() })

	if err := httpx.AuditRegisteredRoutes(appRef.Routes(), declaredRoutes(), authz.NewDefaultPolicy()); err != nil {
		t.Fatalf("route authorization audit failed: %v", err)
	}

	ctx := client.Context()
	now := time.Now().UTC()
	if _, err := db.Table("networks").InsertGetID(ctx, db.Values{
		"id":             netIDHex,
		"name":           "users-e2e-net",
		"authority_node": "192.0.2.10:8443",
		"peers_count":    1,
		"region":         "eu-central",
		"created_at":     now,
		"updated_at":     now,
	}); err != nil {
		t.Fatal(err)
	}
	op, err := services.From(ctx).Auth.CreateOperator(ctx, domainauth.CreateOperatorInput{
		Handle:         "users-e2e-owner",
		Password:       "fake-test-password-789",
		Role:           authz.RoleOwner,
		GrantNetworkID: netIDHex,
	})
	if err != nil {
		t.Fatal(err)
	}
	loginRes, err := services.From(ctx).Auth.Login(ctx, domainauth.LoginInput{
		NetworkID:  netIDHex,
		Handle:     op.Handle,
		Credential: "fake-test-password-789",
		RemoteIP:   "192.0.2.9",
	})
	if err != nil {
		t.Fatal(err)
	}
	return client, "Bearer " + loginRes.Token
}

func TestUsersAndDevicesServiceKeyUsersCreateEndToEnd(t *testing.T) {
	// Hosted web server key: RoleService with users:create ONLY (ADR-0041 addendum).
	// Root key is never imported or seen by the API runtime.
	rootKey := testKey(t, 71)
	authKey := testKey(t, 72)
	webKey := testKey(t, 73)
	kekHex := strings.Repeat("6a", 32)

	h := newUsersAuthorityHarness(t, rootKey, authKey, webKey, chain.RoleService, "res:lease", "users:create")
	client, authHeader := bootWiredUsersClient(t, h.netIDHex, kekHex)

	if err := runImportSigner(t, client, hex.EncodeToString(webKey.Seed()),
		"--network", h.netIDHex, "--role", "service", "--peers", h.peersJSON, "--key-stdin"); err != nil {
		t.Fatalf("import service users:create key: %v", err)
	}

	// 1. POST /users -> 201 Created.
	createResp := client.WithHeader("Authorization", authHeader).
		PostJSON("/api/v1/networks/"+h.netIDHex+"/users", map[string]any{
			"displayName": "alice",
			"tags":        []string{"team:ops", "env:test"},
		})
	createResp.AssertStatus(http.StatusCreated)
	var created users.User
	if err := json.Unmarshal([]byte(createResp.Body), &created); err != nil {
		t.Fatalf("decode created user: %v", err)
	}
	if created.Status != users.UserStatusActive || created.Revoked || len(created.Tags) != 2 || created.Tags[0] != "env:test" {
		t.Fatalf("unexpected created user: %+v", created)
	}

	// 2. GET /users and GET /users/{userId}.
	listResp := client.WithHeader("Authorization", authHeader).Get("/api/v1/networks/" + h.netIDHex + "/users")
	listResp.AssertStatus(http.StatusOK)
	var list users.UserListResponse
	if err := json.Unmarshal([]byte(listResp.Body), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 1 || list.Items[0].ID != created.ID {
		t.Fatalf("unexpected user list: %+v", list)
	}
	client.WithHeader("Authorization", authHeader).
		Get("/api/v1/networks/" + h.netIDHex + "/users/" + created.ID).
		AssertStatus(http.StatusOK)

	// 3. PATCH /users/{userId} suspend -> 200 OK; visible in compile.FromOplog.
	suspendResp := client.WithHeader("Authorization", authHeader).
		PatchJSON("/api/v1/networks/"+h.netIDHex+"/users/"+created.ID, map[string]any{"status": "suspended"})
	suspendResp.AssertStatus(http.StatusOK)
	var suspended users.User
	if err := json.Unmarshal([]byte(suspendResp.Body), &suspended); err != nil {
		t.Fatal(err)
	}
	if suspended.Status != users.UserStatusSuspended {
		t.Fatalf("expected suspended, got %+v", suspended)
	}
	suspListResp := client.WithHeader("Authorization", authHeader).Get("/api/v1/networks/" + h.netIDHex + "/users?status=suspended")
	suspListResp.AssertStatus(http.StatusOK)
	var suspList users.UserListResponse
	if err := json.Unmarshal([]byte(suspListResp.Body), &suspList); err != nil || len(suspList.Items) != 1 {
		t.Fatalf("expected 1 suspended user, got %+v err=%v", suspList, err)
	}
	_, cst := h.compileState(t)
	if len(cst.Users) != 1 || cst.Users[0].Status != compile.UserSuspended {
		t.Fatalf("expected compiled user suspended, got %+v", cst.Users)
	}

	// 4. PATCH /users/{userId} reactivate + bumpCredGen -> 200 OK.
	reactResp := client.WithHeader("Authorization", authHeader).
		PatchJSON("/api/v1/networks/"+h.netIDHex+"/users/"+created.ID, map[string]any{"status": "active", "bumpCredGen": true, "credGraceSec": 3600})
	reactResp.AssertStatus(http.StatusOK)
	_, cst = h.compileState(t)
	if len(cst.Users) != 1 || cst.Users[0].Status != compile.UserActive || cst.Users[0].CredGen != 1 || cst.Users[0].CGrace != 3600 {
		t.Fatalf("unexpected compiled user after reactivate: %+v", cst.Users)
	}

	// 5. POST /users/{userId}/devices (native with boxKey + manual without boxKey).
	boxKeyHex := strings.Repeat("42", 32)
	dev0Resp := client.WithHeader("Authorization", authHeader).
		PostJSON("/api/v1/networks/"+h.netIDHex+"/users/"+created.ID+"/devices", map[string]any{
			"kind":   "linux",
			"label":  "workstation",
			"boxKey": boxKeyHex,
		})
	dev0Resp.AssertStatus(http.StatusCreated)
	var dev0 users.Device
	if err := json.Unmarshal([]byte(dev0Resp.Body), &dev0); err != nil {
		t.Fatal(err)
	}
	if dev0.Slot != 0 || dev0.Manual || dev0.BoxKey == nil || *dev0.BoxKey != boxKeyHex {
		t.Fatalf("unexpected native device: %+v", dev0)
	}

	dev1Resp := client.WithHeader("Authorization", authHeader).
		PostJSON("/api/v1/networks/"+h.netIDHex+"/users/"+created.ID+"/devices", map[string]any{
			"kind":   "android",
			"label":  "third-party-client",
			"manual": true,
		})
	dev1Resp.AssertStatus(http.StatusCreated)
	var dev1 users.Device
	if err := json.Unmarshal([]byte(dev1Resp.Body), &dev1); err != nil {
		t.Fatal(err)
	}
	if dev1.Slot != 1 || !dev1.Manual || dev1.BoxKey != nil {
		t.Fatalf("unexpected manual device: %+v", dev1)
	}

	devListResp := client.WithHeader("Authorization", authHeader).
		Get("/api/v1/networks/" + h.netIDHex + "/users/" + created.ID + "/devices")
	devListResp.AssertStatus(http.StatusOK)
	var devList users.DeviceListResponse
	if err := json.Unmarshal([]byte(devListResp.Body), &devList); err != nil || len(devList.Items) != 2 {
		t.Fatalf("expected 2 devices, got %+v err=%v", devList, err)
	}
	_, cst = h.compileState(t)
	if len(cst.Devices) != 2 {
		t.Fatalf("expected 2 compiled devices, got %d", len(cst.Devices))
	}

	// 6. ADR-0041 addendum enforcement: users:create service key CANNOT revoke
	// users or devices and CANNOT amend/add devices to foreign users.
	client.WithHeader("Authorization", authHeader).
		Delete("/api/v1/networks/" + h.netIDHex + "/users/" + created.ID).
		AssertStatus(http.StatusServiceUnavailable)
	client.WithHeader("Authorization", authHeader).
		Delete("/api/v1/networks/" + h.netIDHex + "/devices/" + dev0.ID).
		AssertStatus(http.StatusServiceUnavailable)

	foreignUserID := strings.Repeat("9e", 16)
	now := time.Now().UTC()
	if _, err := db.Table("users").InsertGetID(client.Context(), db.Values{
		"network_id":     h.netIDHex,
		"user_id":        foreignUserID,
		"display_name":   "created-by-meshctl",
		"status":         "active",
		"cred_gen":       0,
		"groups_json":    "[]",
		"tags_json":      "[]",
		"revoked":        false,
		"creator_key":    "",
		"id_nonce":       "",
		"create_op_hash": "",
		"op_hash":        "",
		"updated_at_ms":  now.UnixMilli(),
		"created_at":     now,
		"updated_at":     now,
	}); err != nil {
		t.Fatal(err)
	}
	client.WithHeader("Authorization", authHeader).
		PatchJSON("/api/v1/networks/"+h.netIDHex+"/users/"+foreignUserID, map[string]any{"status": "suspended"}).
		AssertStatus(http.StatusServiceUnavailable)
	client.WithHeader("Authorization", authHeader).
		PostJSON("/api/v1/networks/"+h.netIDHex+"/users/"+foreignUserID+"/devices", map[string]any{
			"kind":   "linux",
			"label":  "blocked",
			"manual": true,
		}).AssertStatus(http.StatusServiceUnavailable)

	// 7. Audit rows recorded cleanly without leaking hashes or secrets.
	type auditRow struct {
		Action      string `db:"action"`
		Outcome     string `db:"outcome"`
		DetailsJSON string `db:"details_json"`
	}
	rows, err := db.Select[auditRow](client.Context(),
		"select action, outcome, details_json from audit_logs where network_id = ? and action in ('user.created','user.suspended','user.activated','device.created') order by id asc",
		h.netIDHex,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 5 {
		t.Fatalf("expected 5 audit rows, got %+v", rows)
	}
	for _, r := range rows {
		if r.Outcome != "success" {
			t.Fatalf("unexpected audit outcome: %+v", r)
		}
		if strings.Contains(strings.ToLower(r.DetailsJSON), "hash") || strings.Contains(strings.ToLower(r.DetailsJSON), "secret") {
			t.Fatalf("audit details leaked sensitive key: %s", r.DetailsJSON)
		}
	}
}

func TestUsersAndDevicesDelegatedAdminKeyFullLifecycleEndToEnd(t *testing.T) {
	// Delegated non-root RoleAdmin key carrying users:write (no root, no chain:*).
	rootKey := testKey(t, 81)
	authKey := testKey(t, 82)
	adminKey := testKey(t, 83)
	kekHex := strings.Repeat("7b", 32)

	h := newUsersAuthorityHarness(t, rootKey, authKey, adminKey, chain.RoleAdmin, "users:write")
	client, authHeader := bootWiredUsersClient(t, h.netIDHex, kekHex)

	if err := runImportSigner(t, client, hex.EncodeToString(adminKey.Seed()),
		"--network", h.netIDHex, "--role", "admin", "--peers", h.peersJSON, "--key-stdin"); err != nil {
		t.Fatalf("import delegated admin users:write key: %v", err)
	}

	// Create user -> suspend -> create 2 devices -> revoke device 0 -> tombstone device 1 -> revoke user.
	uResp := client.WithHeader("Authorization", authHeader).
		PostJSON("/api/v1/networks/"+h.netIDHex+"/users", map[string]any{"displayName": "bob"})
	uResp.AssertStatus(http.StatusCreated)
	var u users.User
	if err := json.Unmarshal([]byte(uResp.Body), &u); err != nil {
		t.Fatal(err)
	}

	client.WithHeader("Authorization", authHeader).
		PatchJSON("/api/v1/networks/"+h.netIDHex+"/users/"+u.ID, map[string]any{"status": "suspended"}).
		AssertStatus(http.StatusOK)

	bk := strings.Repeat("33", 32)
	d0Resp := client.WithHeader("Authorization", authHeader).
		PostJSON("/api/v1/networks/"+h.netIDHex+"/users/"+u.ID+"/devices", map[string]any{
			"kind":   "windows",
			"label":  "desktop",
			"boxKey": bk,
		})
	d0Resp.AssertStatus(http.StatusCreated)
	var d0 users.Device
	if err := json.Unmarshal([]byte(d0Resp.Body), &d0); err != nil {
		t.Fatal(err)
	}

	d1Resp := client.WithHeader("Authorization", authHeader).
		PostJSON("/api/v1/networks/"+h.netIDHex+"/users/"+u.ID+"/devices", map[string]any{
			"kind":   "openwrt",
			"label":  "router",
			"manual": true,
		})
	d1Resp.AssertStatus(http.StatusCreated)
	var d1 users.Device
	if err := json.Unmarshal([]byte(d1Resp.Body), &d1); err != nil {
		t.Fatal(err)
	}

	// Permanent revoke of device 0 (default empty body).
	client.WithHeader("Authorization", authHeader).
		Delete("/api/v1/networks/" + h.netIDHex + "/devices/" + d0.ID).
		AssertStatus(http.StatusNoContent)
	// Repeated revoke returns 409 conflict.
	client.WithHeader("Authorization", authHeader).
		Delete("/api/v1/networks/" + h.netIDHex + "/devices/" + d0.ID).
		AssertStatus(http.StatusConflict)

	// Tombstone of device 1 (explicit mode body).
	client.WithHeader("Authorization", authHeader).
		DeleteJSON("/api/v1/networks/"+h.netIDHex+"/devices/"+d1.ID, map[string]any{"mode": "tombstone"}).
		AssertStatus(http.StatusNoContent)

	// Tombstone of user.
	client.WithHeader("Authorization", authHeader).
		Delete("/api/v1/networks/" + h.netIDHex + "/users/" + u.ID).
		AssertStatus(http.StatusNoContent)
	// Repeated user revoke returns 409 conflict; updating revoked user returns 409.
	client.WithHeader("Authorization", authHeader).
		Delete("/api/v1/networks/" + h.netIDHex + "/users/" + u.ID).
		AssertStatus(http.StatusConflict)
	client.WithHeader("Authorization", authHeader).
		PatchJSON("/api/v1/networks/"+h.netIDHex+"/users/"+u.ID, map[string]any{"status": "active"}).
		AssertStatus(http.StatusConflict)

	// Verify oplog.State and compile.FromOplog reflect permanent revoke & tombstones.
	ost, cst := h.compileState(t)
	d0Raw, _ := hex.DecodeString(d0.ID)
	if !ost.Revoked[oplog.EntityKey{Type: oplog.EntityDevice, ID: string(d0Raw)}] {
		t.Fatal("expected device 0 permanently revoked in oplog state")
	}
	if len(cst.Users) != 0 || len(cst.Devices) != 0 {
		t.Fatalf("expected 0 compiled users and 0 devices after revokes, got users=%d devices=%d", len(cst.Users), len(cst.Devices))
	}

	// Verify continuous author chain: 7 ops signed (create user, suspend, create d0, create d1, revoke d0, tombstone d1, revoke user).
	stored, err := (dbstore.SignerStore{}).GetSigner(client.Context(), h.netIDHex)
	if err != nil {
		t.Fatal(err)
	}
	if stored.LastSeq != 7 || stored.PrevOpHash == "" || stored.PendingOp != nil {
		t.Fatalf("unexpected signer state: seq=%d prev=%q pending=%+v", stored.LastSeq, stored.PrevOpHash, stored.PendingOp)
	}
}

func TestUsersStartupReconciliationTickAndEmergencyRevokeEndToEnd(t *testing.T) {
	rootKey := testKey(t, 91)
	authKey := testKey(t, 92)
	adminKey := testKey(t, 93)
	kekHex := strings.Repeat("8c", 32)

	h := newUsersAuthorityHarness(t, rootKey, authKey, adminKey, chain.RoleAdmin, "users:write")
	client, authHeader := bootWiredUsersClient(t, h.netIDHex, kekHex)

	if err := runImportSigner(t, client, hex.EncodeToString(adminKey.Seed()),
		"--network", h.netIDHex, "--role", "admin", "--peers", h.peersJSON, "--key-stdin"); err != nil {
		t.Fatalf("import delegated admin key: %v", err)
	}

	// Create user via HTTP API.
	uResp := client.WithHeader("Authorization", authHeader).
		PostJSON("/api/v1/networks/"+h.netIDHex+"/users", map[string]any{"displayName": "eve"})
	uResp.AssertStatus(http.StatusCreated)
	var u users.User
	if err := json.Unmarshal([]byte(uResp.Body), &u); err != nil {
		t.Fatal(err)
	}

	// Simulate a crash right after SubmitUserPut (suspend) was accepted by the
	// real TLS 1.3 mTLS authority, before CommitUserUpdate ran.
	ctx := client.Context()
	sub, err := services.From(ctx).Signers.ResolveUsers(ctx, h.netIDHex)
	if err != nil {
		t.Fatalf("ResolveUsers: %v", err)
	}
	kid := sub.KeyID()
	kidHex := hex.EncodeToString(kid[:])
	nowMs := time.Now().UTC().UnixMilli()
	resv, err := (dbstore.UsersStore{}).ReserveUserMutation(ctx, h.netIDHex, u.ID, users.ReserveMutationInput{
		Action:          users.MutationActionUpdate,
		CandidateOpTime: hlc.New(nowMs, 0).Uint64() + 10,
		AuthorKey:       kidHex,
		ReservedAt:      nowMs,
	})
	if err != nil {
		t.Fatalf("ReserveUserMutation: %v", err)
	}
	if err := (dbstore.UsersStore{}).RecordMutationPendingOp(ctx, h.netIDHex, resv.ID, users.PendingMutationOp{
		OpTime:    resv.PendingOpTime,
		AuthorKey: kidHex,
		UpdatedAt: nowMs,
		UserState: &users.PendingUserUpdate{
			DisplayName: u.DisplayName,
			Status:      users.UserStatusSuspended,
			CredGen:     u.CredGen,
			Groups:      []string{},
			Tags:        []string{},
		},
	}); err != nil {
		t.Fatalf("RecordMutationPendingOp: %v", err)
	}
	uidBytes, _ := hex.DecodeString(u.ID)
	submitCtx := controlplane.WithBeforeSubmit(ctx, func(bCtx context.Context, opHash oplog.Hash) error {
		return (dbstore.UsersStore{}).RecordMutationPendingOp(bCtx, h.netIDHex, resv.ID, users.PendingMutationOp{
			OpHash:    hex.EncodeToString(opHash[:]),
			UpdatedAt: nowMs,
		})
	})
	if _, _, err := sub.SubmitUserPut(submitCtx, controlplane.UserPut{
		UserID: uidBytes,
		Status: controlplane.UserStatusSuspended,
		Time:   resv.PendingOpTime,
	}); err != nil {
		t.Fatalf("SubmitUserPut: %v", err)
	}

	// 1. While authority is unreachable, startup tick reports an error and keeps
	// the reservation intact without releasing or modifying the user.
	h.unreachable.Store(true)
	if err := client.Tick(bootstrap.UsersReconcileTickName); err == nil {
		t.Fatal("expected startup reconcile tick to return error while authority is unreachable")
	}
	if _, err := (dbstore.UsersStore{}).GetMutationReservation(ctx, h.netIDHex, users.EntityTypeUser, u.ID); err != nil {
		t.Fatalf("expected reservation preserved while authority unreachable: %v", err)
	}

	// 2. Authority comes back online: startup tick queries real SyncOps over
	// TLS 1.3 mTLS, commits the accepted suspend update, and clears the reservation.
	h.unreachable.Store(false)
	if err := client.Tick(bootstrap.UsersReconcileTickName); err != nil {
		t.Fatalf("startup reconcile tick after authority recovery: %v", err)
	}
	showResp := client.WithHeader("Authorization", authHeader).
		Get("/api/v1/networks/" + h.netIDHex + "/users/" + u.ID)
	showResp.AssertStatus(http.StatusOK)
	var afterReconcile users.User
	if err := json.Unmarshal([]byte(showResp.Body), &afterReconcile); err != nil {
		t.Fatal(err)
	}
	if afterReconcile.Status != users.UserStatusSuspended || afterReconcile.Revoked {
		t.Fatalf("expected user reconciled to suspended, got %+v", afterReconcile)
	}

	// 3. Emergency DELETE /users/{id} succeeds with 204 and compiled oplog has 0 active users.
	client.WithHeader("Authorization", authHeader).
		Delete("/api/v1/networks/" + h.netIDHex + "/users/" + u.ID).
		AssertStatus(http.StatusNoContent)
	_, cst := h.compileState(t)
	if len(cst.Users) != 0 {
		t.Fatalf("expected 0 compiled users after emergency revoke, got %+v", cst.Users)
	}
}
