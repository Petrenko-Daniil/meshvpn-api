package signerresolver_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	gosync "sync"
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
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/sync"
)

type fixedSyncClock int64

func (c fixedSyncClock) Now() int64                        { return int64(c) }
func (c fixedSyncClock) AfterFunc(int64, func()) env.Timer { return noopTimer{} }

type noopTimer struct{}

func (noopTimer) Stop() bool { return false }

type memStore struct {
	mu     gosync.Mutex
	states map[string]controlplane.SignerState
}

func (m *memStore) GetSigner(_ context.Context, networkID string) (controlplane.SignerState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[networkID]
	if !ok {
		return controlplane.SignerState{}, domain.ErrNotFound
	}
	return st, nil
}
func (m *memStore) SaveSigner(_ context.Context, st controlplane.SignerState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.states[st.NetworkID] = st
	return nil
}
func (m *memStore) ReservePendingOp(context.Context, string, uint64, uint64, controlplane.PendingOp) error {
	return nil
}
func (m *memStore) CommitPendingOp(context.Context, string, uint64, uint64, string, time.Time) error {
	return nil
}
func (m *memStore) ClearPendingOp(context.Context, string, uint64, uint64, string, time.Time) error {
	return nil
}
func (m *memStore) UpdateChainHead(context.Context, string, uint64, uint64, uint64, string, time.Time) error {
	return nil
}
func (m *memStore) StartNewIncarnation(context.Context, string, uint64, time.Time) error {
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

func TestParseMasterKey(t *testing.T) {
	raw := bytes.Repeat([]byte{0x42}, 32)
	hexKey := hex.EncodeToString(raw)
	b64Key := "base64:" + base64.StdEncoding.EncodeToString(raw)

	got, err := signerresolver.ParseMasterKey(hexKey)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("hex ParseMasterKey: got %x err=%v", got, err)
	}
	got, err = signerresolver.ParseMasterKey(b64Key)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("base64 ParseMasterKey: got %x err=%v", got, err)
	}
	if _, err := signerresolver.ParseMasterKey("   "); !errors.Is(err, signerresolver.ErrMissingMasterKey) {
		t.Fatalf("empty ParseMasterKey: got %v, want ErrMissingMasterKey", err)
	}

	badKeyInput := "not-a-valid-secret-value-12345"
	if _, err := signerresolver.ParseMasterKey(badKeyInput); !errors.Is(err, signerresolver.ErrInvalidMasterKey) {
		t.Fatalf("bad ParseMasterKey: got %v, want ErrInvalidMasterKey", err)
	} else if strings.Contains(err.Error(), badKeyInput) {
		t.Fatalf("ParseMasterKey error leaked raw secret: %v", err)
	}
}

func TestResolverPoliciesAndFailClosed(t *testing.T) {
	rootKey := testKey(t, 1)
	svcKey := testKey(t, 2)
	usersWriteKey := testKey(t, 3)
	noLeaseKey := testKey(t, 4)
	authKey := testKey(t, 5)
	ownLeaseKey := testKey(t, 6)
	kek := bytes.Repeat([]byte{0x77}, 32)
	kekHex := hex.EncodeToString(kek)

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
	keyDef := func(k meshcrypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}
	}

	netID := addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     keyDef(rootKey, chain.RoleRoot, 100, chain.ScopeChain, "res:write", "users:write"),
		Params:  &chain.Params{NetworkName: "resolver-net", ChainThreshold: 100},
		Created: nowHLC.Uint64(),
	})
	addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     keyDef(svcKey, chain.RoleService, 0, "res:lease"),
		Created: nowHLC.Uint64() + 1,
	})
	addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     keyDef(usersWriteKey, chain.RoleService, 0, "res:lease", "users:write"),
		Created: nowHLC.Uint64() + 2,
	})
	addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     keyDef(noLeaseKey, chain.RoleAdmin, 0, "res:policy"),
		Created: nowHLC.Uint64() + 3,
	})
	addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     keyDef(ownLeaseKey, chain.RoleService, 0, "res:lease@own"),
		Created: nowHLC.Uint64() + 4,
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
		case sync.PathSubmitOp:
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

	netHex := hex.EncodeToString(netID[:])
	peers := []controlplane.AuthorityPeer{{
		URL:     authSrv.URL,
		SignKey: authKey.Public().String(),
		Enabled: true,
	}}
	seal := func(priv meshcrypto.PrivateKey) (string, []byte) {
		pub := priv.Public()
		kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
		sealed, err := controlplane.SealPrivateKey(kek, rand.Reader, netID, kid, priv)
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(kid[:]), sealed
	}

	svcKID, svcSealed := seal(svcKey)
	rootKID, rootSealed := seal(rootKey)
	uwKID, uwSealed := seal(usersWriteKey)
	nlKID, nlSealed := seal(noLeaseKey)
	ownKID, ownSealed := seal(ownLeaseKey)

	// Missing master key fails closed.
	store := &memStore{states: map[string]controlplane.SignerState{
		netHex: {
			NetworkID:           netHex,
			KeyID:               svcKID,
			KeyRole:             "service",
			Incarnation:         1,
			EncryptedPrivateKey: svcSealed,
			AuthorityPeers:      peers,
		},
	}}
	missingRes := signerresolver.New("", store, nil)
	t.Cleanup(missingRes.Close)
	if _, err := missingRes.Resolve(context.Background(), netHex); !errors.Is(err, domain.ErrUnavailable) || !errors.Is(err, signerresolver.ErrMissingMasterKey) {
		t.Fatalf("missing master key: got %v, want ErrUnavailable + ErrMissingMasterKey", err)
	}

	// Reject root key even if stored role claims "service".
	res := signerresolver.New(kekHex, store, nil)
	t.Cleanup(res.Close)

	cases := []struct {
		name    string
		state   controlplane.SignerState
		wantErr error
	}{
		{
			name: "root key disguised as service",
			state: controlplane.SignerState{
				NetworkID: netHex, KeyID: rootKID, KeyRole: "service", Incarnation: 1,
				EncryptedPrivateKey: rootSealed, AuthorityPeers: peers,
			},
			wantErr: signing.ErrForbiddenRole,
		},
		{
			name: "users:write delegated key",
			state: controlplane.SignerState{
				NetworkID: netHex, KeyID: uwKID, KeyRole: "service", Incarnation: 1,
				EncryptedPrivateKey: uwSealed, AuthorityPeers: peers,
			},
			wantErr: signing.ErrForbiddenScope,
		},
		{
			name: "missing res:lease scope",
			state: controlplane.SignerState{
				NetworkID: netHex, KeyID: nlKID, KeyRole: "admin", Incarnation: 1,
				EncryptedPrivateKey: nlSealed, AuthorityPeers: peers,
			},
			wantErr: signing.ErrMissingScope,
		},
		{
			name: "res:lease@own only rejected fail closed",
			state: controlplane.SignerState{
				NetworkID: netHex, KeyID: ownKID, KeyRole: "service", Incarnation: 1,
				EncryptedPrivateKey: ownSealed, AuthorityPeers: peers,
			},
			wantErr: signing.ErrMissingScope,
		},
		{
			name: "stored role mismatch",
			state: controlplane.SignerState{
				NetworkID: netHex, KeyID: svcKID, KeyRole: "admin", Incarnation: 1,
				EncryptedPrivateKey: svcSealed, AuthorityPeers: peers,
			},
			wantErr: signerresolver.ErrRoleMismatch,
		},
		{
			name: "unpinned peer",
			state: controlplane.SignerState{
				NetworkID: netHex, KeyID: svcKID, KeyRole: "service", Incarnation: 1,
				EncryptedPrivateKey: svcSealed,
				AuthorityPeers:      []controlplane.AuthorityPeer{{URL: authSrv.URL, Enabled: true}},
			},
			wantErr: authorityclient.ErrMissingPin,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_ = store.SaveSigner(context.Background(), tc.state)
			_, err := res.Resolve(context.Background(), netHex)
			if !errors.Is(err, domain.ErrUnavailable) || !errors.Is(err, tc.wantErr) {
				t.Fatalf("got %v, want ErrUnavailable + %v", err, tc.wantErr)
			}
		})
	}

	// Valid service res:lease key resolves and caches.
	_ = store.SaveSigner(context.Background(), controlplane.SignerState{
		NetworkID: netHex, KeyID: svcKID, KeyRole: "service", Incarnation: 1,
		EncryptedPrivateKey: svcSealed, AuthorityPeers: peers,
	})
	sub1, err := res.Resolve(context.Background(), netHex)
	if err != nil {
		t.Fatalf("Resolve valid signer: %v", err)
	}
	sub2, err := res.Resolve(context.Background(), netHex)
	if err != nil {
		t.Fatalf("Resolve cached signer: %v", err)
	}
	if sub1 != sub2 {
		t.Fatal("expected cached Submitter instance to be reused")
	}
	// res:lease-only key fails ResolveUsers with ErrMissingScope.
	if _, err := res.ResolveUsers(context.Background(), netHex); !errors.Is(err, domain.ErrUnavailable) || !errors.Is(err, signing.ErrMissingScope) {
		t.Fatalf("ResolveUsers on res:lease-only key: got %v, want ErrUnavailable + ErrMissingScope", err)
	}
}

func TestResolverUsersScopesAndAdminKey(t *testing.T) {
	rootKey := testKey(t, 61)
	webCreateKey := testKey(t, 62)
	combinedWebKey := testKey(t, 63)
	adminUsersKey := testKey(t, 64)
	authKey := testKey(t, 65)
	kek := bytes.Repeat([]byte{0x99}, 32)
	kekHex := hex.EncodeToString(kek)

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
	keyDef := func(k meshcrypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}
	}

	netID := addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     keyDef(rootKey, chain.RoleRoot, 100, chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "users-resolver-net", ChainThreshold: 100},
		Created: nowHLC.Uint64(),
	})
	addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     keyDef(webCreateKey, chain.RoleService, 0, "users:create"),
		Created: nowHLC.Uint64() + 1,
	})
	addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     keyDef(combinedWebKey, chain.RoleService, 0, "res:lease", "users:create"),
		Created: nowHLC.Uint64() + 2,
	})
	addAUM(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     keyDef(adminUsersKey, chain.RoleAdmin, 10, "users:write"),
		Created: nowHLC.Uint64() + 3,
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
	seal := func(priv meshcrypto.PrivateKey) (string, []byte) {
		pub := priv.Public()
		kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
		sealed, err := controlplane.SealPrivateKey(kek, rand.Reader, netID, kid, priv)
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(kid[:]), sealed
	}

	store := &memStore{states: make(map[string]controlplane.SignerState)}
	res := signerresolver.New(kekHex, store, nil)
	t.Cleanup(res.Close)
	ctx := context.Background()

	// 1. users:create-only service key resolves for users, fails closed for seats.
	wcKID, wcSealed := seal(webCreateKey)
	_ = store.SaveSigner(ctx, controlplane.SignerState{
		NetworkID: netHex, KeyID: wcKID, KeyRole: "service", Incarnation: 1,
		EncryptedPrivateKey: wcSealed, AuthorityPeers: peers,
	})
	if _, err := res.ResolveUsers(ctx, netHex); err != nil {
		t.Fatalf("ResolveUsers on users:create key: %v", err)
	}
	if _, err := res.Resolve(ctx, netHex); !errors.Is(err, domain.ErrUnavailable) || !errors.Is(err, signing.ErrMissingScope) {
		t.Fatalf("Resolve seats on users:create-only key: got %v, want ErrUnavailable + ErrMissingScope", err)
	}

	// 2. Combined res:lease + users:create service key resolves for both and shares one Submitter.
	cwKID, cwSealed := seal(combinedWebKey)
	_ = store.SaveSigner(ctx, controlplane.SignerState{
		NetworkID: netHex, KeyID: cwKID, KeyRole: "service", Incarnation: 1,
		EncryptedPrivateKey: cwSealed, AuthorityPeers: peers,
	})
	seatSub, err := res.Resolve(ctx, netHex)
	if err != nil {
		t.Fatalf("Resolve seats on combined key: %v", err)
	}
	userSub, err := res.ResolveUsers(ctx, netHex)
	if err != nil {
		t.Fatalf("ResolveUsers on combined key: %v", err)
	}
	if seatSub.(*controlplane.Submitter) != userSub.(*controlplane.Submitter) {
		t.Fatal("expected seats and users resolvers to share the same cached Submitter")
	}

	// 3. Delegated RoleAdmin users:write key resolves for users.
	auKID, auSealed := seal(adminUsersKey)
	_ = store.SaveSigner(ctx, controlplane.SignerState{
		NetworkID: netHex, KeyID: auKID, KeyRole: "admin", Incarnation: 1,
		EncryptedPrivateKey: auSealed, AuthorityPeers: peers,
	})
	if _, err := res.ResolveUsers(ctx, netHex); err != nil {
		t.Fatalf("ResolveUsers on admin users:write key: %v", err)
	}
}

type mutableClock struct {
	mu  gosync.Mutex
	now time.Time
}

func (c *mutableClock) NowUTC(context.Context) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *mutableClock) Set(t time.Time) {
	c.mu.Lock()
	c.now = t
	c.mu.Unlock()
}

func TestResolverRevalidatesCachedSubmitter(t *testing.T) {
	rootKey := testKey(t, 11)
	rescopeKey := testKey(t, 12)
	revokeKey := testKey(t, 13)
	expKey := testKey(t, 14)
	authKey := testKey(t, 15)
	kek := bytes.Repeat([]byte{0x88}, 32)
	kekHex := hex.EncodeToString(kek)

	baseTime := time.Now().UTC().Truncate(time.Millisecond)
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
		Params: &chain.Params{NetworkName: "revalidate-net", ChainThreshold: 100},
	})
	appendAUM(&chain.AUM{
		Kind: chain.KindAddKey,
		Key:  keyDef(rescopeKey, chain.RoleService, 0, "res:lease"),
	})
	appendAUM(&chain.AUM{
		Kind: chain.KindAddKey,
		Key:  keyDef(revokeKey, chain.RoleService, 0, "res:lease"),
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
		case sync.PathSubmitOp:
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
	rescopeKID, rescopeKIDHex, rescopeSealed := seal(rescopeKey)
	revokeKID, revokeKIDHex, revokeSealed := seal(revokeKey)
	_, expKIDHex, expSealed := seal(expKey)

	store := &memStore{states: make(map[string]controlplane.SignerState)}
	res := signerresolver.New(kekHex, store, clk)
	t.Cleanup(res.Close)
	ctx := context.Background()

	// 1. Re-scoping a cached key to res:lease@own fails closed.
	_ = store.SaveSigner(ctx, controlplane.SignerState{
		NetworkID: netHex, KeyID: rescopeKIDHex, KeyRole: "service", Incarnation: 1,
		EncryptedPrivateKey: rescopeSealed, AuthorityPeers: peers,
	})
	sub1, err := res.Resolve(ctx, netHex)
	if err != nil {
		t.Fatalf("Resolve rescopeKey initial: %v", err)
	}
	// Benign chain advance keeps key valid and refreshes the cached submitter.
	appendAUM(&chain.AUM{Kind: chain.KindNoOp})
	sub2, err := res.Resolve(ctx, netHex)
	if err != nil {
		t.Fatalf("Resolve rescopeKey after noop: %v", err)
	}
	if sub2 == sub1 {
		t.Fatal("expected refreshed Submitter after chain head advance")
	}
	// Changing stored KeyRole invalidates the cached submitter immediately.
	_ = store.SaveSigner(ctx, controlplane.SignerState{
		NetworkID: netHex, KeyID: rescopeKIDHex, KeyRole: "admin", Incarnation: 1,
		EncryptedPrivateKey: rescopeSealed, AuthorityPeers: peers,
	})
	if _, err := res.Resolve(ctx, netHex); !errors.Is(err, domain.ErrUnavailable) || !errors.Is(err, signerresolver.ErrRoleMismatch) {
		t.Fatalf("Resolve after role change: got %v, want ErrUnavailable + ErrRoleMismatch", err)
	}
	// Restore role and re-cache, then narrow scope to res:lease@own on chain.
	_ = store.SaveSigner(ctx, controlplane.SignerState{
		NetworkID: netHex, KeyID: rescopeKIDHex, KeyRole: "service", Incarnation: 1,
		EncryptedPrivateKey: rescopeSealed, AuthorityPeers: peers,
	})
	if _, err := res.Resolve(ctx, netHex); err != nil {
		t.Fatalf("Resolve rescopeKey restored: %v", err)
	}
	appendAUM(&chain.AUM{
		Kind:   chain.KindUpdateKey,
		KeyID:  rescopeKID[:],
		Update: &chain.KeyUpdate{Weight: 0, Scopes: []string{"res:lease@own"}},
	})
	if _, err := res.Resolve(ctx, netHex); !errors.Is(err, domain.ErrUnavailable) || !errors.Is(err, signing.ErrMissingScope) {
		t.Fatalf("Resolve after re-scope to @own: got %v, want ErrUnavailable + ErrMissingScope", err)
	}
	// Re-scoping to include users:write fails closed with ErrForbiddenScope.
	appendAUM(&chain.AUM{
		Kind:   chain.KindUpdateKey,
		KeyID:  rescopeKID[:],
		Update: &chain.KeyUpdate{Weight: 0, Scopes: []string{"res:lease", "users:write"}},
	})
	if _, err := res.Resolve(ctx, netHex); !errors.Is(err, domain.ErrUnavailable) || !errors.Is(err, signing.ErrForbiddenScope) {
		t.Fatalf("Resolve after re-scope with users:write: got %v, want ErrUnavailable + ErrForbiddenScope", err)
	}

	// 2. Revoking a cached key fails closed with ErrKeyRevoked.
	_ = store.SaveSigner(ctx, controlplane.SignerState{
		NetworkID: netHex, KeyID: revokeKIDHex, KeyRole: "service", Incarnation: 1,
		EncryptedPrivateKey: revokeSealed, AuthorityPeers: peers,
	})
	if _, err := res.Resolve(ctx, netHex); err != nil {
		t.Fatalf("Resolve revokeKey initial: %v", err)
	}
	appendAUM(&chain.AUM{
		Kind:   chain.KindRemoveKey,
		KeyID:  revokeKID[:],
		Revoke: &chain.RevokeSpec{Mode: chain.RevokeForward},
	})
	if _, err := res.Resolve(ctx, netHex); !errors.Is(err, domain.ErrUnavailable) || !errors.Is(err, signing.ErrKeyRevoked) {
		t.Fatalf("Resolve after revoke: got %v, want ErrUnavailable + ErrKeyRevoked", err)
	}

	// 3. Cached key past NotAfter fails closed even without a chain head change.
	_ = store.SaveSigner(ctx, controlplane.SignerState{
		NetworkID: netHex, KeyID: expKIDHex, KeyRole: "service", Incarnation: 1,
		EncryptedPrivateKey: expSealed, AuthorityPeers: peers,
	})
	if _, err := res.Resolve(ctx, netHex); err != nil {
		t.Fatalf("Resolve expKey initial: %v", err)
	}
	clk.Set(baseTime.Add(2 * time.Minute))
	if _, err := res.Resolve(ctx, netHex); !errors.Is(err, domain.ErrUnavailable) || !errors.Is(err, signing.ErrKeyExpired) {
		t.Fatalf("Resolve after expiration: got %v, want ErrUnavailable + ErrKeyExpired", err)
	}

	// 4. Unreachable authority fails closed instead of returning a cached submitter.
	clk.Set(baseTime)
	if _, err := res.Resolve(ctx, netHex); err != nil {
		t.Fatalf("Resolve expKey before shutdown: %v", err)
	}
	authSrv.Close()
	if _, err := res.Resolve(ctx, netHex); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("Resolve after authority shutdown: got %v, want ErrUnavailable", err)
	}
}

type cycleDigestClient struct {
	head      chain.Hash
	netID     chain.Hash
	aumHashes [][]byte
	digCalls  int
	opsCalls  int
	mode      string
}

func (c *cycleDigestClient) SubmitOp(context.Context, *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
	return nil, errors.New("unexpected SubmitOp")
}

func (c *cycleDigestClient) SyncDigest(context.Context, *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
	c.digCalls++
	if c.mode == "digest_cycle" {
		if c.digCalls > 10 {
			return nil, errors.New("digest cycle did not terminate")
		}
		cursor := []byte("cursor-a")
		if c.digCalls%2 == 0 {
			cursor = []byte("cursor-b")
		}
		return &sync.SyncDigestResponse{
			Version:    sync.ProtocolVersion,
			NetworkID:  bytes.Clone(c.netID[:]),
			ChainHead:  bytes.Clone(c.head[:]),
			NextCursor: cursor,
		}, nil
	}
	entries := make([]sync.ChainDigestEntry, len(c.aumHashes))
	for i, h := range c.aumHashes {
		entries[i] = sync.ChainDigestEntry{AUMHash: bytes.Clone(h)}
	}
	return &sync.SyncDigestResponse{
		Version:      sync.ProtocolVersion,
		NetworkID:    bytes.Clone(c.netID[:]),
		ChainHead:    bytes.Clone(c.head[:]),
		ChainEntries: entries,
	}, nil
}

func (c *cycleDigestClient) SyncOps(context.Context, *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
	c.opsCalls++
	if c.opsCalls > 10 && c.mode == "ops_cycle" {
		return nil, errors.New("ops cycle did not terminate")
	}
	if c.mode == "ops_cycle" {
		cursor := []byte("ops-a")
		if c.opsCalls%2 == 0 {
			cursor = []byte("ops-b")
		}
		return &sync.SyncOpsResponse{
			Version:    sync.ProtocolVersion,
			NetworkID:  bytes.Clone(c.netID[:]),
			NextCursor: cursor,
		}, nil
	}
	if c.mode == "ops_flood" {
		if c.opsCalls < 0 || c.opsCalls > 12 {
			return nil, errors.New("ops flood was not bounded")
		}
		aums := make([][]byte, 500)
		for i := range aums {
			aums[i] = []byte{0x01}
		}
		return &sync.SyncOpsResponse{
			Version:    sync.ProtocolVersion,
			NetworkID:  bytes.Clone(c.netID[:]),
			AUMs:       aums,
			NextCursor: []byte{byte(c.opsCalls)},
		}, nil
	}
	return nil, errors.New("unexpected SyncOps")
}

func TestLoadChainStateRejectsCursorCyclesAndExcessAUMs(t *testing.T) {
	var netID, head chain.Hash
	netID[0] = 1
	head[0] = 2
	dummyHash := bytes.Repeat([]byte{3}, 32)

	cases := []struct {
		name string
		mode string
	}{
		{name: "digest cursor cycle", mode: "digest_cycle"},
		{name: "ops cursor cycle", mode: "ops_cycle"},
		{name: "ops flood exceeds maxChainAUMs", mode: "ops_flood"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := &cycleDigestClient{
				head:      head,
				netID:     netID,
				aumHashes: [][]byte{dummyHash},
				mode:      tc.mode,
			}
			_, _, err := signerresolver.LoadChainState(context.Background(), client, netID)
			if !errors.Is(err, signerresolver.ErrChainSyncFailed) {
				t.Fatalf("got err=%v, want ErrChainSyncFailed", err)
			}
			if client.digCalls > 5 || client.opsCalls > 10 {
				t.Fatalf("LoadChainState did not abort promptly: digCalls=%d opsCalls=%d err=%v", client.digCalls, client.opsCalls, err)
			}
		})
	}
}
