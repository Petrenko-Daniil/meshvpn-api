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

	secretBad := "not-a-valid-secret-value-12345"
	if _, err := signerresolver.ParseMasterKey(secretBad); !errors.Is(err, signerresolver.ErrInvalidMasterKey) {
		t.Fatalf("bad ParseMasterKey: got %v, want ErrInvalidMasterKey", err)
	} else if strings.Contains(err.Error(), secretBad) {
		t.Fatalf("ParseMasterKey error leaked raw secret: %v", err)
	}
}

func TestResolverPoliciesAndFailClosed(t *testing.T) {
	rootKey := testKey(t, 1)
	svcKey := testKey(t, 2)
	usersWriteKey := testKey(t, 3)
	noLeaseKey := testKey(t, 4)
	authKey := testKey(t, 5)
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
}
