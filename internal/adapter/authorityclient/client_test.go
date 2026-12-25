package authorityclient_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"meshvpn.local/admin-api/internal/adapter/authorityclient"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/signing"
	"meshvpn.local/core/authurl"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	meshcrypto "meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

type fixedClock int64

func (c fixedClock) Now() int64                        { return int64(c) }
func (c fixedClock) AfterFunc(int64, func()) env.Timer { return noopTimer{} }

type noopTimer struct{}

func (noopTimer) Stop() bool { return false }

type testAuthServer struct {
	server    *httptest.Server
	auth      *sync.Authority
	store     *sync.MemStore
	signKey   meshcrypto.PrivateKey
	signPub   meshcrypto.PublicKey
	nodeIDHex string
}

func testKey(t *testing.T, tag byte) meshcrypto.PrivateKey {
	t.Helper()
	k, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{tag}, meshcrypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return k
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

func newTestAuthority(t *testing.T, netID chain.Hash, aums [][]byte, serverKey meshcrypto.PrivateKey, allowedClient meshcrypto.PublicKey) *testAuthServer {
	t.Helper()
	store := sync.NewMemStore()
	if _, err := store.AddAUMsAtomic(aums); err != nil {
		t.Fatalf("seed store: %v", err)
	}
	pub := serverKey.Public()
	nidBytes, err := creds.NodeID(pub[:])
	if err != nil {
		t.Fatal(err)
	}
	var aid [32]byte
	copy(aid[:], nidBytes)
	auth := sync.NewAuthority(sync.AuthorityConfig{
		NetworkID:   netID,
		AuthorityID: aid,
		Store:       store,
		Clock:       fixedClock(1_700_000_000_000),
	})

	callerFromTLS := func(r *http.Request) (sync.Caller, bool) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			return sync.Caller{}, false
		}
		edPub, ok := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
		if !ok || !bytes.Equal(edPub, allowedClient[:]) {
			return sync.Caller{}, false
		}
		kid := chain.KeyIDOf(chain.KeyTypeEd25519, edPub)
		return sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}, true
	}

	writeResult := func(w http.ResponseWriter, r sync.RawResult) {
		w.Header().Set("Content-Type", "application/cbor")
		w.WriteHeader(r.Status)
		_, _ = w.Write(r.Body)
	}

	mux := http.NewServeMux()
	mux.HandleFunc(sync.PathSubmitOp, func(w http.ResponseWriter, r *http.Request) {
		caller, ok := callerFromTLS(r)
		if !ok {
			writeResult(w, sync.RawResult{Status: http.StatusUnauthorized, Body: mustErrCBOR(sync.CodeUnauthorized)})
			return
		}
		body, _ := io.ReadAll(r.Body)
		writeResult(w, auth.HandleSubmitOpRawResult(caller, body))
	})
	mux.HandleFunc(sync.PathSyncDigest, func(w http.ResponseWriter, r *http.Request) {
		caller, ok := callerFromTLS(r)
		if !ok {
			writeResult(w, sync.RawResult{Status: http.StatusUnauthorized, Body: mustErrCBOR(sync.CodeUnauthorized)})
			return
		}
		body, _ := io.ReadAll(r.Body)
		writeResult(w, auth.HandleSyncDigestRawResult(caller, body))
	})
	mux.HandleFunc(sync.PathSyncOps, func(w http.ResponseWriter, r *http.Request) {
		caller, ok := callerFromTLS(r)
		if !ok {
			writeResult(w, sync.RawResult{Status: http.StatusUnauthorized, Body: mustErrCBOR(sync.CodeUnauthorized)})
			return
		}
		body, _ := io.ReadAll(r.Body)
		writeResult(w, auth.HandleSyncOpsRawResult(caller, body))
	})
	mux.HandleFunc(sync.PathHealth, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeResult(w, sync.RawResult{Status: http.StatusMethodNotAllowed, Body: mustErrCBOR(sync.CodeBadFormat)})
			return
		}
		caller, ok := callerFromTLS(r)
		if !ok {
			caller = sync.Caller{Role: sync.CallerAnonymous}
		}
		writeResult(w, auth.HandleHealthRawResult(caller))
	})

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAnyClientCert,
		Certificates: []tls.Certificate{selfSignedServerCert(t, serverKey)},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return &testAuthServer{
		server:    srv,
		auth:      auth,
		store:     store,
		signKey:   serverKey,
		signPub:   pub,
		nodeIDHex: hex.EncodeToString(nidBytes),
	}
}

func mustErrCBOR(code string) []byte {
	b, _ := (&sync.ErrorResponse{Version: sync.ProtocolVersion, Code: code}).Encode()
	return b
}

func newChainAndSignedOp(t *testing.T) (netID chain.Hash, aums [][]byte, svcKey meshcrypto.PrivateKey, opRaw []byte, opHash oplog.Hash) {
	t.Helper()
	root := testKey(t, 1)
	svcKey = testKey(t, 2)
	c := chain.New()
	makeDef := func(k meshcrypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}
	}
	add := func(a *chain.AUM) chain.Hash {
		if err := a.Sign(root); err != nil {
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
		return h
	}
	netID = add(&chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     makeDef(root, chain.RoleRoot, 100, chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "test-net", ChainThreshold: 100},
		Created: 1,
	})
	head := add(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    netID[:],
		Key:     makeDef(svcKey, chain.RoleService, 0, "res:lease"),
		Created: 2,
	})
	st, ok := c.State(head)
	if !ok {
		t.Fatal("missing chain state")
	}
	del, err := signing.NewDelegatedSigner(st, netID, head, svcKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	op, h, err := signer.SignSeatLeasePut(controlplane.SeatLeasePut{
		ResourceID: bytes.Repeat([]byte{0x22}, 16),
		SeatIdx:    0,
		Epoch:      1,
		HolderKind: oplog.HolderNode,
		HolderID:   bytes.Repeat([]byte{0x33}, 32),
		State:      oplog.SeatActive,
		Time:       hlc.New(1_700_000_000_000, 0).Uint64(),
	})
	if err != nil {
		t.Fatal(err)
	}
	opRaw, err = op.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return netID, aums, svcKey, opRaw, h
}

func TestNewValidationFailsClosed(t *testing.T) {
	key := testKey(t, 2)
	goodPin := hex.EncodeToString(bytes.Repeat([]byte{0xaa}, 32))

	cases := []struct {
		name string
		cfg  authorityclient.Config
		want error
	}{
		{
			name: "no peers",
			cfg:  authorityclient.Config{ClientKey: key},
			want: authorityclient.ErrNoPeers,
		},
		{
			name: "zero client key",
			cfg:  authorityclient.Config{Peers: []authorityclient.Peer{{URL: "https://192.0.2.1:8443", SignKey: goodPin}}},
			want: authorityclient.ErrInvalidClientKey,
		},
		{
			name: "http scheme rejected",
			cfg:  authorityclient.Config{ClientKey: key, Peers: []authorityclient.Peer{{URL: "http://192.0.2.1:8443", SignKey: goodPin}}},
			want: authorityclient.ErrInsecureScheme,
		},
		{
			name: "missing pin rejected",
			cfg:  authorityclient.Config{ClientKey: key, Peers: []authorityclient.Peer{{URL: "https://192.0.2.1:8443"}}},
			want: authorityclient.ErrMissingPin,
		},
		{
			name: "short sign_key pin rejected",
			cfg:  authorityclient.Config{ClientKey: key, Peers: []authorityclient.Peer{{URL: "https://192.0.2.1:8443", SignKey: "abcd"}}},
			want: authorityclient.ErrInvalidPin,
		},
		{
			name: "invalid node_id hex rejected",
			cfg:  authorityclient.Config{ClientKey: key, Peers: []authorityclient.Peer{{URL: "https://192.0.2.1:8443", NodeID: "zzzz"}}},
			want: authorityclient.ErrInvalidPin,
		},
		{
			name: "userinfo in url rejected",
			cfg:  authorityclient.Config{ClientKey: key, Peers: []authorityclient.Peer{{URL: "https://admin:topsecret@192.0.2.1:8443", SignKey: goodPin}}}, //nolint:gosec // test fixture verifying userinfo in URL is rejected
			want: authorityclient.ErrInsecureScheme,
		},
		{
			name: "query string in url rejected",
			cfg:  authorityclient.Config{ClientKey: key, Peers: []authorityclient.Peer{{URL: "https://192.0.2.1:8443?token=topsecret", SignKey: goodPin}}},
			want: authorityclient.ErrInsecureScheme,
		},
		{
			name: "fragment in url rejected",
			cfg:  authorityclient.Config{ClientKey: key, Peers: []authorityclient.Peer{{URL: "https://192.0.2.1:8443#topsecret", SignKey: goodPin}}},
			want: authorityclient.ErrInsecureScheme,
		},
		{
			name: "empty host in url rejected",
			cfg:  authorityclient.Config{ClientKey: key, Peers: []authorityclient.Peer{{URL: "https://:8443", SignKey: goodPin}}},
			want: authorityclient.ErrInsecureScheme,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := authorityclient.New(tc.cfg)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if strings.Contains(err.Error(), "topsecret") {
				t.Fatalf("error leaked URL secret: %v", err)
			}
		})
	}
}

func TestSubmitOpSyncDigestAndSyncOpsRoundTrip(t *testing.T) {
	netID, aums, svcKey, opRaw, opHash := newChainAndSignedOp(t)
	authKey := testKey(t, 10)
	srv := newTestAuthority(t, netID, aums, authKey, svcKey.Public())

	client, err := authorityclient.New(authorityclient.Config{
		ClientKey: svcKey,
		Peers: []authorityclient.Peer{{
			URL:     srv.server.URL,
			SignKey: srv.signPub.String(),
			NodeID:  srv.nodeIDHex,
		}},
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer client.Close()

	ctx := context.Background()
	subResp, err := client.SubmitOp(ctx, &sync.SubmitOpRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: netID[:],
		Op:        opRaw,
	})
	if err != nil {
		t.Fatalf("SubmitOp: %v", err)
	}
	if subResp.Status != sync.SubmitAccepted || !bytes.Equal(subResp.OpHash, opHash[:]) {
		t.Fatalf("unexpected SubmitOp response: status=%d reason=%q hash=%x", subResp.Status, subResp.Reason, subResp.OpHash)
	}

	dupResp, err := client.SubmitOp(ctx, &sync.SubmitOpRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: netID[:],
		Op:        opRaw,
	})
	if err != nil {
		t.Fatalf("duplicate SubmitOp: %v", err)
	}
	if dupResp.Status != sync.SubmitDuplicate {
		t.Fatalf("duplicate status=%d, want %d", dupResp.Status, sync.SubmitDuplicate)
	}

	digResp, err := client.SyncDigest(ctx, &sync.SyncDigestRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: netID[:],
		Mode:      sync.DigestSummary,
	})
	if err != nil {
		t.Fatalf("SyncDigest: %v", err)
	}
	if digResp.OpCount != 1 {
		t.Fatalf("SyncDigest op_count=%d, want 1", digResp.OpCount)
	}

	opsResp, err := client.SyncOps(ctx, &sync.SyncOpsRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: netID[:],
		OpIDs:     [][]byte{opHash[:]},
	})
	if err != nil {
		t.Fatalf("SyncOps: %v", err)
	}
	if len(opsResp.Ops) != 1 || !bytes.Equal(opsResp.Ops[0], opRaw) {
		t.Fatalf("unexpected SyncOps ops count=%d", len(opsResp.Ops))
	}
}

func TestWrongPinFailsClosed(t *testing.T) {
	netID, aums, svcKey, _, _ := newChainAndSignedOp(t)
	authKey := testKey(t, 10)
	wrongKey := testKey(t, 11)
	srv := newTestAuthority(t, netID, aums, authKey, svcKey.Public())

	client, err := authorityclient.New(authorityclient.Config{
		ClientKey: svcKey,
		Peers: []authorityclient.Peer{{
			URL:     srv.server.URL,
			SignKey: wrongKey.Public().String(),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	_, err = client.SyncDigest(context.Background(), &sync.SyncDigestRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: netID[:],
		Mode:      sync.DigestSummary,
	})
	if !errors.Is(err, authorityclient.ErrPinMismatch) {
		t.Fatalf("wrong sign_key pin: got %v, want ErrPinMismatch", err)
	}

	// Wrong node_id with matching sign_key must still fail closed.
	client2, err := authorityclient.New(authorityclient.Config{
		ClientKey: svcKey,
		Peers: []authorityclient.Peer{{
			URL:     srv.server.URL,
			SignKey: srv.signPub.String(),
			NodeID:  hex.EncodeToString(bytes.Repeat([]byte{0x99}, 32)),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client2.Close()

	_, err = client2.SyncDigest(context.Background(), &sync.SyncDigestRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: netID[:],
		Mode:      sync.DigestSummary,
	})
	if !errors.Is(err, authorityclient.ErrPinMismatch) {
		t.Fatalf("wrong node_id pin: got %v, want ErrPinMismatch", err)
	}
}

func TestFailoverAcrossPeersAndNoFailoverOn4xx(t *testing.T) {
	netID, aums, svcKey, opRaw, _ := newChainAndSignedOp(t)
	authKey1 := testKey(t, 20)
	authKey2 := testKey(t, 21)
	authKey3 := testKey(t, 22)

	// Primary fails with 503.
	downSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/cbor")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write(mustErrCBOR(sync.CodeUnavailable))
	}))
	downSrv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAnyClientCert,
		Certificates: []tls.Certificate{selfSignedServerCert(t, authKey1)},
	}
	downSrv.StartTLS()
	t.Cleanup(downSrv.Close)

	// Secondary is healthy.
	healthy := newTestAuthority(t, netID, aums, authKey2, svcKey.Public())

	client, err := authorityclient.New(authorityclient.Config{
		ClientKey: svcKey,
		Peers: []authorityclient.Peer{
			{URL: healthy.server.URL, SignKey: healthy.signPub.String(), Priority: 20},
			{URL: downSrv.URL, SignKey: authKey1.Public().String(), Priority: 10},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	resp, err := client.SubmitOp(context.Background(), &sync.SubmitOpRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: netID[:],
		Op:        opRaw,
	})
	if err != nil {
		t.Fatalf("expected failover to healthy authority, got %v", err)
	}
	if resp.Status != sync.SubmitAccepted {
		t.Fatalf("status=%d, want accepted", resp.Status)
	}

	// Deterministic 422 SubmitRejected must NOT fail over to secondary.
	badOp := bytes.Clone(opRaw)
	badOp[len(badOp)-1] ^= 0xff // corrupt signature
	secondaryCalled := false
	watchSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secondaryCalled = true
		w.Header().Set("Content-Type", "application/cbor")
		w.WriteHeader(http.StatusOK)
	}))
	watchSrv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAnyClientCert,
		Certificates: []tls.Certificate{selfSignedServerCert(t, authKey3)},
	}
	watchSrv.StartTLS()
	t.Cleanup(watchSrv.Close)

	rejClient, err := authorityclient.New(authorityclient.Config{
		ClientKey: svcKey,
		Peers: []authorityclient.Peer{
			{URL: healthy.server.URL, SignKey: healthy.signPub.String(), Priority: 1},
			{URL: watchSrv.URL, SignKey: authKey3.Public().String(), Priority: 2},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rejClient.Close()

	rejResp, err := rejClient.SubmitOp(context.Background(), &sync.SubmitOpRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: netID[:],
		Op:        badOp,
	})
	if err != nil {
		t.Fatalf("expected SubmitRejected response without transport error, got %v", err)
	}
	if rejResp.Status != sync.SubmitRejected {
		t.Fatalf("status=%d, want SubmitRejected", rejResp.Status)
	}
	if secondaryCalled {
		t.Fatal("must not fail over on deterministic SubmitRejected")
	}
}

func TestSubmitOpFailoverSendsIdenticalBytesAndMarksAmbiguous(t *testing.T) {
	netID, aums, svcKey, opRaw, _ := newChainAndSignedOp(t)
	authKey1 := testKey(t, 30)
	authKey2 := testKey(t, 31)

	var body1, body2 []byte
	peer1 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body1, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/cbor")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write(mustErrCBOR(sync.CodeUnavailable))
	}))
	peer1.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAnyClientCert,
		Certificates: []tls.Certificate{selfSignedServerCert(t, authKey1)},
	}
	peer1.StartTLS()
	t.Cleanup(peer1.Close)

	peer2 := newTestAuthority(t, netID, aums, authKey2, svcKey.Public())
	origHandler := peer2.server.Config.Handler
	peer2.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body2 = bytes.Clone(b)
		r.Body = io.NopCloser(bytes.NewReader(b))
		origHandler.ServeHTTP(w, r)
	})

	client, err := authorityclient.New(authorityclient.Config{
		ClientKey: svcKey,
		Peers: []authorityclient.Peer{
			{URL: peer1.URL, SignKey: authKey1.Public().String(), Priority: 1},
			{URL: peer2.server.URL, SignKey: peer2.signPub.String(), Priority: 2},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	resp, err := client.SubmitOp(context.Background(), &sync.SubmitOpRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: netID[:],
		Op:        opRaw,
	})
	if err != nil {
		t.Fatalf("SubmitOp failover: %v", err)
	}
	if resp.Status != sync.SubmitAccepted {
		t.Fatalf("status=%d, want SubmitAccepted", resp.Status)
	}
	if len(body1) == 0 || !bytes.Equal(body1, body2) {
		t.Fatalf("failover did not send identical bytes (len1=%d len2=%d)", len(body1), len(body2))
	}

	// All peers returning 503 after request dispatch must wrap ErrAmbiguousSubmit.
	down2 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/cbor")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write(mustErrCBOR(sync.CodeUnavailable))
	}))
	down2.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAnyClientCert,
		Certificates: []tls.Certificate{selfSignedServerCert(t, authKey2)},
	}
	down2.StartTLS()
	t.Cleanup(down2.Close)

	ambClient, err := authorityclient.New(authorityclient.Config{
		ClientKey: svcKey,
		Peers: []authorityclient.Peer{
			{URL: peer1.URL, SignKey: authKey1.Public().String(), Priority: 1},
			{URL: down2.URL, SignKey: authKey2.Public().String(), Priority: 2},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ambClient.Close()

	if _, err := ambClient.SubmitOp(context.Background(), &sync.SubmitOpRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: netID[:],
		Op:        opRaw,
	}); !errors.Is(err, controlplane.ErrAmbiguousSubmit) {
		t.Fatalf("all 503 error = %v, want ErrAmbiguousSubmit", err)
	}

	// If peer1 returned 503 (ambiguous) and peer2 returned 422 SubmitRejected,
	// the outcome must still be treated as ambiguous.
	badOp := bytes.Clone(opRaw)
	badOp[len(badOp)-1] ^= 0xff
	ambRejClient, err := authorityclient.New(authorityclient.Config{
		ClientKey: svcKey,
		Peers: []authorityclient.Peer{
			{URL: peer1.URL, SignKey: authKey1.Public().String(), Priority: 1},
			{URL: peer2.server.URL, SignKey: peer2.signPub.String(), Priority: 2},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ambRejClient.Close()

	if _, err := ambRejClient.SubmitOp(context.Background(), &sync.SubmitOpRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: netID[:],
		Op:        badOp,
	}); !errors.Is(err, controlplane.ErrAmbiguousSubmit) {
		t.Fatalf("503 then 422 error = %v, want ErrAmbiguousSubmit", err)
	}

	// Pin mismatch aborts TLS before sending HTTP payload, so it is not ambiguous.
	badPinClient, err := authorityclient.New(authorityclient.Config{
		ClientKey: svcKey,
		Peers: []authorityclient.Peer{
			{URL: peer2.server.URL, SignKey: authKey1.Public().String(), Priority: 1},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer badPinClient.Close()

	_, err = badPinClient.SubmitOp(context.Background(), &sync.SubmitOpRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: netID[:],
		Op:        opRaw,
	})
	if !errors.Is(err, authorityclient.ErrPinMismatch) {
		t.Fatalf("pin mismatch error = %v, want ErrPinMismatch", err)
	}
	if errors.Is(err, controlplane.ErrAmbiguousSubmit) {
		t.Fatalf("pin mismatch should not be marked ambiguous: %v", err)
	}
}

func TestHealthAndHealthAllFailClosedAndDetectDivergence(t *testing.T) {
	netID, aums, svcKey, opRaw, _ := newChainAndSignedOp(t)
	authKey1 := testKey(t, 40)
	authKey2 := testKey(t, 41)
	authKey3 := testKey(t, 42)

	srv1 := newTestAuthority(t, netID, aums, authKey1, svcKey.Public())
	srv2 := newTestAuthority(t, netID, aums, authKey2, svcKey.Public())

	// Peer 2 receives an op so its OpsDigest differs from peer 1.
	if _, err := srv2.auth.SubmitOp(sync.Caller{Role: sync.CallerAdmin, ID: "seed"}, &sync.SubmitOpRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: netID[:],
		Op:        opRaw,
	}); err != nil {
		t.Fatalf("seed op on srv2: %v", err)
	}

	// Peer 3 is unreachable (returns 503).
	secretPath := "/SecretBasePath-1234567890"
	downSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != secretPath+sync.PathHealth {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/cbor")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write(mustErrCBOR(sync.CodeUnavailable))
	}))
	downSrv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAnyClientCert,
		Certificates: []tls.Certificate{selfSignedServerCert(t, authKey3)},
	}
	downSrv.StartTLS()
	t.Cleanup(downSrv.Close)

	auth3Pub := authKey3.Public()
	auth3NID, err := creds.NodeID(auth3Pub[:])
	if err != nil {
		t.Fatal(err)
	}
	auth3NIDHex := hex.EncodeToString(auth3NID)

	client, err := authorityclient.New(authorityclient.Config{
		ClientKey: svcKey,
		Peers: []authorityclient.Peer{
			{URL: srv1.server.URL, SignKey: srv1.signPub.String(), NodeID: srv1.nodeIDHex, Priority: 1},
			{URL: srv2.server.URL, SignKey: srv2.signPub.String(), NodeID: srv2.nodeIDHex, Priority: 2},
			{URL: downSrv.URL + secretPath, SignKey: authKey3.Public().String(), Priority: 3},
		},
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer client.Close()

	// Single Health call succeeds on peer 1.
	h1, err := client.Health(context.Background(), netID[:])
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if !h1.OK || hex.EncodeToString(h1.AuthorityID) != srv1.nodeIDHex {
		t.Fatalf("unexpected Health response: %+v", h1)
	}

	// Wrong expected network fails closed.
	wrongNet := bytes.Repeat([]byte{0x99}, 32)
	if _, err := client.Health(context.Background(), wrongNet); !errors.Is(err, authorityclient.ErrWrongNetwork) {
		t.Fatalf("expected ErrWrongNetwork, got %v", err)
	}

	// HealthAll queries every peer independently, preserves order, detects
	// differing OpsDigest, derives AuthorityID for down peers, and redacts secret paths.
	all := client.HealthAll(context.Background(), netID[:])
	if len(all) != 3 {
		t.Fatalf("got %d peers, want 3", len(all))
	}
	if all[0].Err != nil || all[0].Response == nil || !all[0].Response.OK || all[0].AuthorityID != srv1.nodeIDHex {
		t.Fatalf("unexpected peer 0 health: %+v", all[0])
	}
	if all[1].Err != nil || all[1].Response == nil || !all[1].Response.OK || all[1].AuthorityID != srv2.nodeIDHex {
		t.Fatalf("unexpected peer 1 health: %+v", all[1])
	}
	if bytes.Equal(all[0].Response.OpsDigest, all[1].Response.OpsDigest) {
		t.Fatal("expected peer 0 and peer 1 OpsDigest to differ")
	}
	if all[2].Err == nil || all[2].Response != nil || all[2].AuthorityID != auth3NIDHex {
		t.Fatalf("unexpected peer 2 health: %+v", all[2])
	}
	if strings.Contains(all[2].URL, "SecretBasePath") || strings.Contains(all[2].Err.Error(), "SecretBasePath") {
		t.Fatalf("secret base path leaked in URL=%q Err=%v", all[2].URL, all[2].Err)
	}
	if all[2].URL != authurl.Redact(downSrv.URL+secretPath) {
		t.Fatalf("expected redacted URL %q, got %q", authurl.Redact(downSrv.URL+secretPath), all[2].URL)
	}

	// Server returning anonymous HealthResponse (without fields 3..9) fails closed.
	anonKey := testKey(t, 43)
	anonSrv := newTestAuthority(t, netID, aums, anonKey, testKey(t, 44).Public())
	anonClient, err := authorityclient.New(authorityclient.Config{
		ClientKey: svcKey,
		Peers:     []authorityclient.Peer{{URL: anonSrv.server.URL, SignKey: anonSrv.signPub.String()}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer anonClient.Close()
	if _, err := anonClient.Health(context.Background(), netID[:]); !errors.Is(err, authorityclient.ErrUnauthenticatedHealth) {
		t.Fatalf("expected ErrUnauthenticatedHealth, got %v", err)
	}
}

func TestHealthAllUsesPinnedIdentityAndPerPeerObservedAt(t *testing.T) {
	netID, aums, svcKey, _, _ := newChainAndSignedOp(t)
	authKey1 := testKey(t, 50)
	authKey2 := testKey(t, 51)

	// Peer 1 returns a spoofed AuthorityID in its HealthResponse body; only SignKey
	// is pinned in the client config. HealthAll must still report derived NodeID.
	spoofID := bytes.Repeat([]byte{0xee}, 32)
	fastSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		resp := &sync.HealthResponse{
			Version:     sync.ProtocolVersion,
			OK:          true,
			NetworkID:   netID[:],
			AuthorityID: spoofID,
			TimeHLC:     1000,
			ChainHead:   bytes.Repeat([]byte{0x11}, 32),
			OpsDigest:   bytes.Repeat([]byte{0x22}, 32),
			ProtoMin:    1,
			ProtoMax:    1,
		}
		b, err := resp.Encode()
		if err != nil {
			t.Fatal(err)
		}
		w.Header().Set("Content-Type", "application/cbor")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	}))
	fastSrv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAnyClientCert,
		Certificates: []tls.Certificate{selfSignedServerCert(t, authKey1)},
	}
	fastSrv.StartTLS()
	t.Cleanup(fastSrv.Close)

	// Peer 2 stalls before sending response headers so ResponseHeaderTimeout / RequestTimeout triggers.
	slowUnblock := make(chan struct{})
	t.Cleanup(func() { close(slowUnblock) })
	slowSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-slowUnblock:
		}
	}))
	slowSrv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAnyClientCert,
		Certificates: []tls.Certificate{selfSignedServerCert(t, authKey2)},
	}
	slowSrv.StartTLS()
	t.Cleanup(slowSrv.Close)

	_ = aums
	auth1Pub := authKey1.Public()
	auth1NID, err := creds.NodeID(auth1Pub[:])
	if err != nil {
		t.Fatal(err)
	}
	wantAuth1ID := hex.EncodeToString(auth1NID)

	var clockCalls atomic.Int64
	baseTime := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)
	var mu gosync.Mutex
	curTime := baseTime
	nowFn := func(context.Context) time.Time {
		n := clockCalls.Add(1)
		mu.Lock()
		defer mu.Unlock()
		if n == 1 {
			return curTime
		}
		// Advance between fast peer response and slow peer timeout.
		return curTime.Add(time.Duration(n) * time.Second)
	}

	client, err := authorityclient.New(authorityclient.Config{
		ClientKey:      svcKey,
		RequestTimeout: 80 * time.Millisecond,
		SyncOpsTimeout: 200 * time.Millisecond,
		Now:            func() time.Time { return baseTime },
		NowContext:     nowFn,
		Peers: []authorityclient.Peer{
			{URL: fastSrv.URL, SignKey: authKey1.Public().String(), Priority: 1},
			{URL: slowSrv.URL, SignKey: authKey2.Public().String(), Priority: 2},
		},
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer client.Close()

	// Verify CertNotAfter and transport timeouts are configured.
	if wantExp := baseTime.Add(365 * 24 * time.Hour); !client.CertNotAfter().Equal(wantExp) {
		t.Fatalf("CertNotAfter = %v, want %v", client.CertNotAfter(), wantExp)
	}
	idle, tlsHS, respHdr := authorityclient.PeerTransportTimeouts(client)
	if idle <= 0 || tlsHS <= 0 || respHdr <= 0 {
		t.Fatalf("expected non-zero transport timeouts, got idle=%v tls=%v resp=%v", idle, tlsHS, respHdr)
	}

	all := client.HealthAll(context.Background(), netID[:])
	if len(all) != 2 {
		t.Fatalf("got %d peers, want 2", len(all))
	}
	if all[0].Err != nil || all[0].Response == nil {
		t.Fatalf("expected peer 0 to succeed, got %+v", all[0])
	}
	if all[0].AuthorityID != wantAuth1ID {
		t.Fatalf("AuthorityID = %q, want pinned derived NodeID %q (must ignore unsigned response field)", all[0].AuthorityID, wantAuth1ID)
	}
	if all[1].Err == nil {
		t.Fatalf("expected slow peer 1 to time out")
	}
	if all[0].ObservedAt.IsZero() || all[1].ObservedAt.IsZero() || !all[0].ObservedAt.Before(all[1].ObservedAt) {
		t.Fatalf("expected per-peer ObservedAt (fast < slow), got fast=%v slow=%v", all[0].ObservedAt, all[1].ObservedAt)
	}
}

func TestHealthRejectsNon32ByteChainHeadOrOpsDigest(t *testing.T) {
	netID, _, svcKey, _, _ := newChainAndSignedOp(t)
	authKey := testKey(t, 52)
	authPub := authKey.Public()
	authNID, err := creds.NodeID(authPub[:])
	if err != nil {
		t.Fatal(err)
	}

	badHead := sync.HealthResponse{
		Version:     sync.ProtocolVersion,
		OK:          true,
		NetworkID:   netID[:],
		AuthorityID: authNID,
		TimeHLC:     1000,
		ChainHead:   []byte{1, 2, 3},
		OpsDigest:   bytes.Repeat([]byte{0x22}, 32),
		ProtoMin:    1,
		ProtoMax:    1,
	}
	rawBad, err := cbor.MarshalRecord(badHead)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/cbor")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(rawBad)
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAnyClientCert,
		Certificates: []tls.Certificate{selfSignedServerCert(t, authKey)},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	client, err := authorityclient.New(authorityclient.Config{
		ClientKey: svcKey,
		Peers:     []authorityclient.Peer{{URL: srv.URL, SignKey: authKey.Public().String()}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	if _, err := client.Health(context.Background(), netID[:]); !errors.Is(err, sync.ErrBadLength) {
		t.Fatalf("expected ErrBadLength for 3-byte ChainHead, got %v", err)
	}
}
