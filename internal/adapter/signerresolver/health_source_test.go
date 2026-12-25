package signerresolver_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/admin-api/internal/adapter/authorityclient"
	"meshvpn.local/admin-api/internal/adapter/signerresolver"
	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/signing"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	meshcrypto "meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/sync"
)

func TestResolveHealthClientChecksAndCertRefresh(t *testing.T) {
	rootKey := testKey(t, 71)
	recoveryKey := testKey(t, 72)
	svcKey := testKey(t, 73)
	expKey := testKey(t, 74)
	authKey := testKey(t, 75)
	kek := bytes.Repeat([]byte{0x66}, 32)
	kekHex := hex.EncodeToString(kek)

	baseTime := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	nowMs := baseTime.UnixMilli()
	nowHLC := hlc.New(nowMs, 0)
	clk := &mutableClock{now: baseTime}

	c := chain.New()
	syncStore := sync.NewMemStore()
	var prev chain.Hash
	var seq uint64 = 1
	appendAUM := func(a *chain.AUM) chain.Hash {
		t.Helper()
		if prev != (chain.Hash{}) {
			a.Prev = prev[:]
		}
		a.Version = 1
		a.Created = nowHLC.Uint64() + seq
		seq++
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
		if _, err := syncStore.AddAUMsAtomic([][]byte{raw}); err != nil {
			t.Fatal(err)
		}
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

	netID := appendAUM(&chain.AUM{
		Kind:   chain.KindGenesis,
		Key:    keyDef(rootKey, chain.RoleRoot, 100, chain.ScopeChain, "res:write", "users:write"),
		Params: &chain.Params{NetworkName: "health-resolver-net", ChainThreshold: 100},
	})
	appendAUM(&chain.AUM{
		Kind: chain.KindAddKey,
		Key:  keyDef(recoveryKey, chain.RoleRecovery, 50, chain.ScopeChain),
	})
	appendAUM(&chain.AUM{
		Kind: chain.KindAddKey,
		Key:  keyDef(svcKey, chain.RoleService, 0, "res:lease"),
	})
	expDef := keyDef(expKey, chain.RoleService, 0, "res:lease")
	expDef.NotAfter = hlc.New(nowMs+60_000, 0).Uint64()
	appendAUM(&chain.AUM{
		Kind: chain.KindAddKey,
		Key:  expDef,
	})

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
		Clock:       fixedSyncClock(nowMs),
	})

	authSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		caller := sync.Caller{Role: sync.CallerAdmin, ID: "test"}
		var res sync.RawResult
		switch r.URL.Path {
		case sync.PathSyncDigest:
			res = authority.HandleSyncDigestRawResult(caller, body)
		case sync.PathSyncOps:
			res = authority.HandleSyncOpsRawResult(caller, body)
		case sync.PathHealth:
			res = authority.HandleHealthRawResult(caller)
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

	netHex := hex.EncodeToString(netID[:])
	peers := []controlplane.AuthorityPeer{{
		URL:     authSrv.URL,
		SignKey: authKey.Public().String(),
		Enabled: true,
	}}
	seal := func(priv meshcrypto.PrivateKey) (chain.KeyID, string, []byte) {
		pub := priv.Public()
		kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
		sealed, err := controlplane.SealPrivateKey(kek, rand.Reader, netID, kid, priv)
		if err != nil {
			t.Fatal(err)
		}
		return kid, hex.EncodeToString(kid[:]), sealed
	}
	_, rootKIDHex, rootSealed := seal(rootKey)
	_, recKIDHex, recSealed := seal(recoveryKey)
	svcKID, svcKIDHex, svcSealed := seal(svcKey)
	_, expKIDHex, expSealed := seal(expKey)

	store := &memStore{states: make(map[string]controlplane.SignerState)}
	res := signerresolver.New(kekHex, store, clk)
	t.Cleanup(res.Close)
	ctx := context.Background()

	// Root and recovery keys must be rejected by ResolveHealthClient.
	for _, tc := range []struct {
		name   string
		keyID  string
		role   string
		sealed []byte
	}{
		{name: "root disguised as service", keyID: rootKIDHex, role: "service", sealed: rootSealed},
		{name: "recovery key", keyID: recKIDHex, role: "recovery", sealed: recSealed},
		{name: "recovery disguised as admin", keyID: recKIDHex, role: "admin", sealed: recSealed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_ = store.SaveSigner(ctx, controlplane.SignerState{
				NetworkID: netHex, KeyID: tc.keyID, KeyRole: tc.role, Incarnation: 1,
				EncryptedPrivateKey: tc.sealed, AuthorityPeers: peers,
			})
			if _, err := res.ResolveHealthClient(ctx, netHex); !errors.Is(err, domain.ErrUnavailable) || !errors.Is(err, signing.ErrForbiddenRole) {
				t.Fatalf("got %v, want ErrUnavailable + ErrForbiddenRole", err)
			}
		})
	}

	// Expired key fails closed.
	_ = store.SaveSigner(ctx, controlplane.SignerState{
		NetworkID: netHex, KeyID: expKIDHex, KeyRole: "service", Incarnation: 1,
		EncryptedPrivateKey: expSealed, AuthorityPeers: peers,
	})
	if _, err := res.ResolveHealthClient(ctx, netHex); err != nil {
		t.Fatalf("initial ResolveHealthClient expKey: %v", err)
	}
	clk.Set(baseTime.Add(2 * time.Minute))
	if _, err := res.ResolveHealthClient(ctx, netHex); !errors.Is(err, domain.ErrUnavailable) || !errors.Is(err, signing.ErrKeyExpired) {
		t.Fatalf("expired key ResolveHealthClient: got %v, want ErrUnavailable + ErrKeyExpired", err)
	}

	// Valid service key resolves and recreates cached client BEFORE mTLS cert expires.
	clk.Set(baseTime)
	_ = store.SaveSigner(ctx, controlplane.SignerState{
		NetworkID: netHex, KeyID: svcKIDHex, KeyRole: "service", Incarnation: 1,
		EncryptedPrivateKey: svcSealed, AuthorityPeers: peers,
	})
	c1, err := res.ResolveHealthClient(ctx, netHex)
	if err != nil {
		t.Fatalf("ResolveHealthClient svcKey: %v", err)
	}
	c2, err := res.ResolveHealthClient(ctx, netHex)
	if err != nil || c1 != c2 {
		t.Fatalf("expected cached health client reuse, c1=%p c2=%p err=%v", c1, c2, err)
	}

	// Advance clock into the mTLS cert renewal window (within 24h of 365d NotAfter).
	clk.Set(baseTime.Add(364*24*time.Hour + time.Hour))
	c3, err := res.ResolveHealthClient(ctx, netHex)
	if err != nil {
		t.Fatalf("ResolveHealthClient near cert expiry: %v", err)
	}
	if c3 == c1 {
		t.Fatal("expected cached health client to be recreated before mTLS certificate expiration")
	}
	if !c3.CertNotAfter().After(c1.CertNotAfter()) {
		t.Fatalf("expected refreshed cert NotAfter > old NotAfter (%v <= %v)", c3.CertNotAfter(), c1.CertNotAfter())
	}

	// Revoking the key on chain fails closed on next ResolveHealthClient call.
	appendAUM(&chain.AUM{
		Kind:   chain.KindRemoveKey,
		KeyID:  svcKID[:],
		Revoke: &chain.RevokeSpec{Mode: chain.RevokeForward},
	})
	if _, err := res.ResolveHealthClient(ctx, netHex); !errors.Is(err, domain.ErrUnavailable) || !errors.Is(err, signing.ErrKeyRevoked) {
		t.Fatalf("revoked key ResolveHealthClient: got %v, want ErrUnavailable + ErrKeyRevoked", err)
	}
}

func TestPollNetworkFiltersErrorsMergesURLsDerivesPinnedIDAndClampsHost(t *testing.T) {
	rootKey := testKey(t, 81)
	svcKey := testKey(t, 82)
	auth1Key := testKey(t, 83)
	auth2Key := testKey(t, 84)
	wrongNetAuthKey := testKey(t, 85)
	wrongPinKey := testKey(t, 86)
	anonAuthKey := testKey(t, 87)
	kek := bytes.Repeat([]byte{0x55}, 32)
	kekHex := hex.EncodeToString(kek)

	baseTime := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	nowMs := baseTime.UnixMilli()
	if nowMs < 0 {
		t.Fatalf("unexpected negative timestamp: %d", nowMs)
	}
	nowMsU64 := uint64(nowMs)
	nowHLC := hlc.New(nowMs, 0)

	c := chain.New()
	syncStore := sync.NewMemStore()
	keyDef := func(k meshcrypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}
	}
	genesis := &chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     keyDef(rootKey, chain.RoleRoot, 100, chain.ScopeChain, "users:write"),
		Params:  &chain.Params{NetworkName: "poll-source-net", ChainThreshold: 100},
		Created: nowHLC.Uint64(),
	}
	if err := genesis.Sign(rootKey); err != nil {
		t.Fatal(err)
	}
	gRaw, _ := genesis.Encode()
	_, _ = c.Add(gRaw)
	netID, _ := genesis.Hash()
	addKey := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    netID[:],
		Key:     keyDef(svcKey, chain.RoleService, 0, "res:lease"),
		Created: nowHLC.Uint64() + 1,
	}
	if err := addKey.Sign(rootKey); err != nil {
		t.Fatal(err)
	}
	aRaw, _ := addKey.Encode()
	_, _ = c.Add(aRaw)
	_, _ = syncStore.AddAUMsAtomic([][]byte{gRaw, aRaw})

	nidOf := func(k meshcrypto.PrivateKey) ([32]byte, string) {
		p := k.Public()
		b, err := creds.NodeID(p[:])
		if err != nil {
			t.Fatal(err)
		}
		var out [32]byte
		copy(out[:], b)
		return out, hex.EncodeToString(b)
	}
	auth1ID, auth1Hex := nidOf(auth1Key)
	_, auth2Hex := nidOf(auth2Key)
	wrongNetID, wrongNetHex := nidOf(wrongNetAuthKey)
	_, wrongPinHex := nidOf(wrongPinKey)
	_, anonHex := nidOf(anonAuthKey)

	// Auth1 healthy server (also serves SyncDigest/SyncOps for ResolveHealthClient).
	// On /v1/health it returns a spoofed AuthorityID; PollNetwork must use pinned NodeID.
	auth1Obj := sync.NewAuthority(sync.AuthorityConfig{
		NetworkID:   netID,
		AuthorityID: auth1ID,
		Store:       syncStore,
		Clock:       fixedSyncClock(nowMs),
	})
	startServer := func(srvKey meshcrypto.PrivateKey, h http.HandlerFunc) *httptest.Server {
		s := httptest.NewUnstartedServer(h)
		s.TLS = &tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			ClientAuth:   tls.RequireAnyClientCert,
			Certificates: []tls.Certificate{selfSignedServerCert(t, srvKey)},
		}
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}

	auth1Srv := startServer(auth1Key, func(w http.ResponseWriter, r *http.Request) {
		caller := sync.Caller{Role: sync.CallerAdmin, ID: "test"}
		body, _ := io.ReadAll(r.Body)
		var res sync.RawResult
		switch r.URL.Path {
		case sync.PathSyncDigest:
			res = auth1Obj.HandleSyncDigestRawResult(caller, body)
		case sync.PathSyncOps:
			res = auth1Obj.HandleSyncOpsRawResult(caller, body)
		case sync.PathHealth:
			spoof := bytes.Repeat([]byte{0xdd}, 32)
			b, _ := (&sync.HealthResponse{
				Version:     sync.ProtocolVersion,
				OK:          true,
				NetworkID:   netID[:],
				AuthorityID: spoof,
				TimeHLC:     nowMsU64,
				ChainHead:   bytes.Repeat([]byte{0x12}, 32),
				OpsDigest:   bytes.Repeat([]byte{0x34}, 32),
				ProtoMin:    1,
				ProtoMax:    1,
			}).Encode()
			res = sync.RawResult{Status: http.StatusOK, Body: b}
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/cbor")
		w.WriteHeader(res.Status)
		_, _ = w.Write(res.Body)
	})

	// Auth2 has two URLs: URL A returns 503, URL B responds OK (with slight delay).
	auth2DownURL := startServer(auth2Key, func(w http.ResponseWriter, _ *http.Request) {
		b, _ := (&sync.ErrorResponse{Version: sync.ProtocolVersion, Code: sync.CodeUnavailable}).Encode()
		w.Header().Set("Content-Type", "application/cbor")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write(b)
	})
	auth2UpURL := startServer(auth2Key, func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(25 * time.Millisecond)
		b, _ := (&sync.HealthResponse{
			Version:     sync.ProtocolVersion,
			OK:          true,
			NetworkID:   netID[:],
			AuthorityID: bytes.Repeat([]byte{0xee}, 32),
			TimeHLC:     nowMsU64,
			ChainHead:   bytes.Repeat([]byte{0x12}, 32),
			OpsDigest:   bytes.Repeat([]byte{0x34}, 32),
			ProtoMin:    1,
			ProtoMax:    1,
		}).Encode()
		w.Header().Set("Content-Type", "application/cbor")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	})

	// Wrong-network peer responds with a different network_id.
	otherNet := bytes.Repeat([]byte{0xaa}, 32)
	wrongNetSrv := startServer(wrongNetAuthKey, func(w http.ResponseWriter, _ *http.Request) {
		b, _ := (&sync.HealthResponse{
			Version:     sync.ProtocolVersion,
			OK:          true,
			NetworkID:   otherNet,
			AuthorityID: wrongNetID[:],
			TimeHLC:     nowMsU64,
			ChainHead:   bytes.Repeat([]byte{0x12}, 32),
			OpsDigest:   bytes.Repeat([]byte{0x34}, 32),
			ProtoMin:    1,
			ProtoMax:    1,
		}).Encode()
		w.Header().Set("Content-Type", "application/cbor")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	})

	// Pin-mismatch peer uses a different TLS leaf key than pinned.
	wrongPinSrv := startServer(testKey(t, 88), func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Anonymous health peer omits mTLS metadata fields.
	anonSrv := startServer(anonAuthKey, func(w http.ResponseWriter, _ *http.Request) {
		_ = ed25519.PublicKey(nil)
		b, _ := (&sync.HealthResponse{
			Version: sync.ProtocolVersion,
			OK:      true,
		}).Encode()
		w.Header().Set("Content-Type", "application/cbor")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	})

	netHex := hex.EncodeToString(netID[:])
	svcPub := svcKey.Public()
	svcKID := chain.KeyIDOf(chain.KeyTypeEd25519, svcPub[:])
	svcSealed, err := controlplane.SealPrivateKey(kek, rand.Reader, netID, svcKID, svcKey)
	if err != nil {
		t.Fatal(err)
	}

	peers := []controlplane.AuthorityPeer{
		{URL: auth1Srv.URL, SignKey: auth1Key.Public().String(), Enabled: true, Priority: 1},
		{URL: auth2DownURL.URL, SignKey: auth2Key.Public().String(), Enabled: true, Priority: 2},
		{URL: auth2UpURL.URL, SignKey: auth2Key.Public().String(), Enabled: true, Priority: 3},
		{URL: wrongNetSrv.URL, SignKey: wrongNetAuthKey.Public().String(), Enabled: true, Priority: 4},
		{URL: wrongPinSrv.URL, SignKey: wrongPinKey.Public().String(), Enabled: true, Priority: 5},
		{URL: anonSrv.URL, SignKey: anonAuthKey.Public().String(), Enabled: true, Priority: 6},
	}

	store := &memStore{states: map[string]controlplane.SignerState{
		netHex: {
			NetworkID: netHex, KeyID: hex.EncodeToString(svcKID[:]), KeyRole: "service", Incarnation: 1,
			EncryptedPrivateKey: svcSealed, AuthorityPeers: peers,
		},
	}}

	var ticks atomic.Int64
	var mu gosync.Mutex
	advClock := &stepClock{base: baseTime, ticks: &ticks, mu: &mu}
	res := signerresolver.New(kekHex, store, advClock)
	t.Cleanup(res.Close)

	src := signerresolver.NewHealthSource(res, advClock)
	pollRes, err := src.PollNetwork(context.Background(), netHex)
	if err != nil {
		t.Fatalf("PollNetwork: %v", err)
	}

	if !pollRes.HasConfiguredPeers {
		t.Fatal("expected HasConfiguredPeers=true")
	}
	// ConfiguredAuthorityIDs includes all 5 unique pinned authorities (even ignored ones so they are not pruned).
	if len(pollRes.ConfiguredAuthorityIDs) != 5 {
		t.Fatalf("ConfiguredAuthorityIDs = %v (want 5 unique)", pollRes.ConfiguredAuthorityIDs)
	}
	_ = wrongNetHex
	_ = wrongPinHex
	_ = anonHex

	// Only auth1 and merged auth2 must produce NodeReports; ErrWrongNetwork, ErrPinMismatch,
	// and ErrUnauthenticatedHealth must be omitted!
	if len(pollRes.Reports) != 2 {
		t.Fatalf("got %d reports, want 2 (auth1 + merged auth2): %+v", len(pollRes.Reports), pollRes.Reports)
	}
	if pollRes.Reports[0].ServerID != auth1Hex || !pollRes.Reports[0].Reachable || !pollRes.Reports[0].Healthy {
		t.Fatalf("unexpected report 0 (expected pinned ID %s): %+v", auth1Hex, pollRes.Reports[0])
	}
	if pollRes.Reports[1].ServerID != auth2Hex || !pollRes.Reports[1].Reachable || !pollRes.Reports[1].Healthy {
		t.Fatalf("unexpected merged report 1 (expected reachable auth2 %s): %+v", auth2Hex, pollRes.Reports[1])
	}
	if pollRes.Reports[0].ObservedAt.IsZero() || !pollRes.Reports[0].ObservedAt.Before(pollRes.Reports[1].ObservedAt) {
		t.Fatalf("expected fast peer ObservedAt before slow peer ObservedAt, got %v vs %v", pollRes.Reports[0].ObservedAt, pollRes.Reports[1].ObservedAt)
	}

	// Host clamping and invalid 32-byte ChainHead/OpsDigest guard in buildNodeReport.
	if got := signerresolver.ClampServerHostForTest("   "); got != "" {
		t.Fatalf("expected empty clamped host, got %q", got)
	}
	if got := signerresolver.ClampServerHostForTest(strings.Repeat("x", 90)); len(got) != 64 {
		t.Fatalf("expected host clamped to 64 bytes, got %d", len(got))
	}
	if _, ok := signerresolver.BuildNodeReportForTest(netID[:], authorityclient.PeerHealth{
		AuthorityID: auth1Hex,
		Response: &sync.HealthResponse{
			Version:     sync.ProtocolVersion,
			OK:          true,
			NetworkID:   netID[:],
			AuthorityID: auth1ID[:],
			ChainHead:   []byte{1, 2, 3},
			OpsDigest:   bytes.Repeat([]byte{0x34}, 32),
		},
	}, "192.0.2.1", baseTime); ok {
		t.Fatal("expected BuildNodeReport to reject non-32-byte ChainHead")
	}

	// Empty / all-disabled peers returns HasConfiguredPeers=true with empty ConfiguredAuthorityIDs.
	_ = store.SaveSigner(context.Background(), controlplane.SignerState{
		NetworkID: netHex, KeyID: hex.EncodeToString(svcKID[:]), KeyRole: "service", Incarnation: 1,
		EncryptedPrivateKey: svcSealed, AuthorityPeers: nil,
	})
	emptyRes, err := src.PollNetwork(context.Background(), netHex)
	if err != nil {
		t.Fatalf("PollNetwork empty peers: %v", err)
	}
	if !emptyRes.HasConfiguredPeers || len(emptyRes.ConfiguredAuthorityIDs) != 0 || len(emptyRes.Reports) != 0 {
		t.Fatalf("expected empty ConfiguredAuthorityIDs with HasConfiguredPeers=true, got %+v", emptyRes)
	}
}

type stepClock struct {
	base  time.Time
	ticks *atomic.Int64
	mu    *gosync.Mutex
}

func (c *stepClock) NowUTC(context.Context) time.Time {
	n := c.ticks.Add(1)
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.base.Add(time.Duration(n) * time.Second)
}
