package controlplane_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"testing"

	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/signing"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	meshcrypto "meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

type fixture struct {
	chain    *chain.Chain
	aums     [][]byte
	netID    chain.Hash
	head     chain.Hash
	state    *chain.State
	root     meshcrypto.PrivateKey
	admin    meshcrypto.PrivateKey
	service  meshcrypto.PrivateKey
	own      meshcrypto.PrivateKey
	noLease  meshcrypto.PrivateKey
	expiring meshcrypto.PrivateKey
	now      hlc.Timestamp
}

type fixedClock int64

func (c fixedClock) Now() int64                        { return int64(c) }
func (c fixedClock) AfterFunc(int64, func()) env.Timer { return noopTimer{} }

type noopTimer struct{}

func (noopTimer) Stop() bool { return false }

type fixedReader byte

func (r fixedReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r)
	}
	return len(p), nil
}

func testKey(t *testing.T, tag byte) meshcrypto.PrivateKey {
	t.Helper()
	k, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{tag}, meshcrypto.SeedSize))
	if err != nil {
		t.Fatalf("new key from seed: %v", err)
	}
	return k
}

func keyDef(k meshcrypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
	pub := k.Public()
	if scopes == nil {
		scopes = []string{}
	}
	return &chain.KeyDef{
		Type:   chain.KeyTypeEd25519,
		Public: pub[:],
		Role:   role,
		Weight: weight,
		Scopes: scopes,
	}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := testKey(t, 1)
	admin := testKey(t, 2)
	service := testKey(t, 3)
	own := testKey(t, 4)
	noLease := testKey(t, 5)
	expiring := testKey(t, 6)
	now := hlc.New(1_700_000_000_000, 0)

	c := chain.New()
	var prev chain.Hash
	var aums [][]byte
	add := func(a *chain.AUM) chain.Hash {
		if prev != (chain.Hash{}) {
			a.Prev = prev[:]
		}
		if err := a.Sign(root); err != nil {
			t.Fatalf("sign AUM: %v", err)
		}
		raw, err := a.Encode()
		if err != nil {
			t.Fatalf("encode AUM: %v", err)
		}
		if out, err := c.Add(raw); err != nil || out != chain.Accepted {
			t.Fatalf("chain add: outcome=%v err=%v", out, err)
		}
		aums = append(aums, raw)
		h, err := a.Hash()
		if err != nil {
			t.Fatalf("hash AUM: %v", err)
		}
		prev = h
		return h
	}

	netID := add(&chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     keyDef(root, chain.RoleRoot, 100, chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "test-net", ChainThreshold: 100},
		Created: 1,
	})
	add(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     keyDef(admin, chain.RoleAdmin, 10, "res:lease"),
		Created: 2,
	})
	add(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     keyDef(service, chain.RoleService, 0, "res:lease"),
		Created: 3,
	})
	add(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     keyDef(own, chain.RoleAdmin, 10, "res:lease@own", "res:write@own"),
		Created: 4,
	})
	add(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     keyDef(noLease, chain.RoleAdmin, 10, "res:write"),
		Created: 5,
	})
	expDef := keyDef(expiring, chain.RoleService, 0, "res:lease")
	expDef.NotAfter = now.Uint64() - 1
	add(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     expDef,
		Created: 6,
	})

	st, ok := c.State(prev)
	if !ok {
		t.Fatal("missing chain state at head")
	}
	return &fixture{
		chain:    c,
		aums:     aums,
		netID:    netID,
		head:     prev,
		state:    st,
		root:     root,
		admin:    admin,
		service:  service,
		own:      own,
		noLease:  noLease,
		expiring: expiring,
		now:      now,
	}
}

func keyIDOf(k meshcrypto.PrivateKey) chain.KeyID {
	pub := k.Public()
	return chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
}

func mustCBOR(t *testing.T, v any) cbor.RawMessage {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatalf("marshal cbor: %v", err)
	}
	return b
}

func uint64Ptr(v uint64) *uint64 { return &v }

func TestSealAndOpenPrivateKey(t *testing.T) {
	kek := bytes.Repeat([]byte{0x42}, 32)
	otherKEK := bytes.Repeat([]byte{0x43}, 32)
	netID := chain.Hash(bytes.Repeat([]byte{0x11}, 32))
	otherNet := chain.Hash(bytes.Repeat([]byte{0x12}, 32))
	priv := testKey(t, 7)
	kid := keyIDOf(priv)
	otherKID := keyIDOf(testKey(t, 8))

	sealed, err := controlplane.SealPrivateKey(kek, fixedReader(0x0a), netID, kid, priv)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if bytes.Contains(sealed, priv.Seed()) {
		t.Fatal("sealed output must not contain plaintext seed")
	}

	got, err := controlplane.OpenPrivateKey(kek, netID, kid, sealed)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(got.Seed(), priv.Seed()) {
		t.Fatal("recovered seed mismatch")
	}
	pub := got.Public()
	if !ed25519.Verify(ed25519.PublicKey(pub[:]), []byte("msg"), ed25519.Sign(ed25519.NewKeyFromSeed(priv.Seed()), []byte("msg"))) {
		t.Fatal("recovered key failed signature check")
	}

	if _, err := controlplane.OpenPrivateKey(otherKEK, netID, kid, sealed); !errors.Is(err, controlplane.ErrInvalidSealedKey) {
		t.Fatalf("wrong KEK: got %v, want ErrInvalidSealedKey", err)
	}
	if _, err := controlplane.OpenPrivateKey(kek, otherNet, kid, sealed); !errors.Is(err, controlplane.ErrInvalidSealedKey) {
		t.Fatalf("wrong network AAD: got %v, want ErrInvalidSealedKey", err)
	}
	if _, err := controlplane.OpenPrivateKey(kek, netID, otherKID, sealed); !errors.Is(err, controlplane.ErrInvalidSealedKey) {
		t.Fatalf("wrong key_id AAD: got %v, want ErrInvalidSealedKey", err)
	}

	tampered := bytes.Clone(sealed)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := controlplane.OpenPrivateKey(kek, netID, kid, tampered); !errors.Is(err, controlplane.ErrInvalidSealedKey) {
		t.Fatalf("tampered ciphertext: got %v, want ErrInvalidSealedKey", err)
	}
	badVer := bytes.Clone(sealed)
	badVer[0] = 2
	if _, err := controlplane.OpenPrivateKey(kek, netID, kid, badVer); !errors.Is(err, controlplane.ErrInvalidSealedKey) {
		t.Fatalf("bad version: got %v, want ErrInvalidSealedKey", err)
	}
	if _, err := controlplane.OpenPrivateKey(kek, netID, kid, sealed[:10]); !errors.Is(err, controlplane.ErrInvalidSealedKey) {
		t.Fatalf("truncated: got %v, want ErrInvalidSealedKey", err)
	}
	if _, err := controlplane.SealPrivateKey([]byte("short"), fixedReader(1), netID, kid, priv); !errors.Is(err, controlplane.ErrInvalidKEK) {
		t.Fatalf("short KEK seal: got %v, want ErrInvalidKEK", err)
	}
	if _, err := controlplane.OpenPrivateKey([]byte("short"), netID, kid, sealed); !errors.Is(err, controlplane.ErrInvalidKEK) {
		t.Fatalf("short KEK open: got %v, want ErrInvalidKEK", err)
	}
	if _, err := controlplane.SealPrivateKey(kek, nil, netID, kid, priv); !errors.Is(err, controlplane.ErrNilRand) {
		t.Fatalf("nil rand: got %v, want ErrNilRand", err)
	}
	if _, err := controlplane.SealPrivateKey(kek, fixedReader(1), netID, kid, meshcrypto.PrivateKey{}); !errors.Is(err, controlplane.ErrInvalidKey) {
		t.Fatalf("zero key: got %v, want ErrInvalidKey", err)
	}
	if _, err := controlplane.SealPrivateKey(kek, fixedReader(1), netID, otherKID, priv); !errors.Is(err, controlplane.ErrKeyIDMismatch) {
		t.Fatalf("key id mismatch: got %v, want ErrKeyIDMismatch", err)
	}
}

func TestNewSignerValidatesArguments(t *testing.T) {
	f := newFixture(t)
	del, err := signing.NewDelegatedSigner(f.state, f.netID, f.head, f.service, 1)
	if err != nil {
		t.Fatal(err)
	}
	nonZero := oplog.Hash(bytes.Repeat([]byte{0xab}, 32))

	if _, err := controlplane.NewSigner(nil, 0, oplog.Hash{}); !errors.Is(err, controlplane.ErrNilSigner) {
		t.Fatalf("nil delegated: got %v, want ErrNilSigner", err)
	}
	if _, err := controlplane.NewSigner(del, 0, nonZero); !errors.Is(err, controlplane.ErrInvalidChainHead) {
		t.Fatalf("seq 0 with prev hash: got %v, want ErrInvalidChainHead", err)
	}
	if _, err := controlplane.NewSigner(del, 1, oplog.Hash{}); !errors.Is(err, controlplane.ErrInvalidChainHead) {
		t.Fatalf("seq 1 with zero prev hash: got %v, want ErrInvalidChainHead", err)
	}
	s, err := controlplane.NewSigner(del, 3, nonZero)
	if err != nil {
		t.Fatalf("valid resume: %v", err)
	}
	if s.LastSeq() != 3 || s.PrevOpHash() != nonZero {
		t.Fatalf("unexpected initial cursor: seq=%d prev=%x", s.LastSeq(), s.PrevOpHash())
	}
}

func TestSignSeatLeasePutTombstoneChainAndAuthority(t *testing.T) {
	f := newFixture(t)
	del, err := signing.NewDelegatedSigner(f.state, f.netID, f.head, f.service, 7)
	if err != nil {
		t.Fatalf("new delegated signer: %v", err)
	}
	s, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}

	resID := bytes.Repeat([]byte{0x21}, 16)
	nodeID := bytes.Repeat([]byte{0x31}, 32)
	beneficiary := bytes.Repeat([]byte{0x41}, 16)
	profile := bytes.Repeat([]byte{0x51}, 48)

	op1, h1, err := s.SignSeatLeasePut(controlplane.SeatLeasePut{
		ResourceID:    resID,
		SeatIdx:       0,
		Epoch:         1,
		HolderKind:    oplog.HolderNode,
		HolderID:      nodeID,
		State:         oplog.SeatActive,
		ProfileSealed: profile,
		SecretGen:     uint64Ptr(0),
		Beneficiary:   beneficiary,
		SourceGen:     uint64Ptr(2),
		NotAfter:      uint64Ptr(1_800_000_000),
		Time:          f.now.Uint64(),
	})
	if err != nil {
		t.Fatalf("sign put 1: %v", err)
	}
	if op1.Seq != 1 || len(op1.PrevByAuthor) != 0 {
		t.Fatalf("op1 chain fields: seq=%d prev=%x", op1.Seq, op1.PrevByAuthor)
	}
	if s.LastSeq() != 1 || s.PrevOpHash() != h1 {
		t.Fatalf("cursor after op1: seq=%d prev=%x", s.LastSeq(), s.PrevOpHash())
	}

	op2, h2, err := s.SignSeatLeasePut(controlplane.SeatLeasePut{
		ResourceID:  resID,
		SeatIdx:     1,
		Epoch:       2,
		HolderKind:  oplog.HolderDevice,
		HolderID:    bytes.Repeat([]byte{0x61}, 16),
		Slot:        3,
		State:       oplog.SeatActive,
		LoanOfEpoch: uint64Ptr(1),
		Time:        f.now.Uint64() + 1,
	})
	if err != nil {
		t.Fatalf("sign put 2: %v", err)
	}
	if op2.Seq != 2 || !bytes.Equal(op2.PrevByAuthor, h1[:]) {
		t.Fatalf("op2 chain fields: seq=%d prev=%x want %x", op2.Seq, op2.PrevByAuthor, h1)
	}

	op3, h3, err := s.SignSeatLeaseTombstone(controlplane.SeatLeaseTombstone{
		ResourceID: resID,
		SeatIdx:    0,
		Epoch:      1,
		Deps:       []oplog.Hash{h1},
		Time:       f.now.Uint64() + 2,
	})
	if err != nil {
		t.Fatalf("sign tombstone: %v", err)
	}
	if op3.Seq != 3 || !bytes.Equal(op3.PrevByAuthor, h2[:]) {
		t.Fatalf("op3 chain fields: seq=%d prev=%x want %x", op3.Seq, op3.PrevByAuthor, h2)
	}
	if s.LastSeq() != 3 || s.PrevOpHash() != h3 {
		t.Fatalf("cursor after op3: seq=%d prev=%x", s.LastSeq(), s.PrevOpHash())
	}

	// Verify locally with core/oplog.Evaluator.
	set := oplog.NewSet()
	raws := make([][]byte, 0, 3)
	for _, op := range []*oplog.Op{op1, op2, op3} {
		raw, err := op.Encode()
		if err != nil {
			t.Fatalf("encode op: %v", err)
		}
		raws = append(raws, raw)
		h, err := set.Add(raw)
		if err != nil {
			t.Fatalf("set.Add: %v", err)
		}
		dec, err := oplog.Decode(raw)
		if err != nil {
			t.Fatalf("decode op: %v", err)
		}
		ev := oplog.NewEvaluator(f.chain, set, hlc.FromUint64(f.now.Uint64()+10))
		if got := ev.Status(dec); got != oplog.StatusOK {
			t.Fatalf("seq %d status = %q, want %q", op.Seq, got, oplog.StatusOK)
		}
		if !ev.Valid(h) {
			t.Fatalf("seq %d reported invalid", op.Seq)
		}
	}

	// Verify acceptance by core/sync.Authority.
	store := sync.NewMemStore()
	if _, err := store.AddAUMsAtomic(f.aums); err != nil {
		t.Fatalf("seed authority chain: %v", err)
	}
	auth := sync.NewAuthority(sync.AuthorityConfig{
		NetworkID:   f.netID,
		AuthorityID: [32]byte{0x01},
		Store:       store,
		Clock:       fixedClock(f.now.Physical()),
	})
	svcKID := keyIDOf(f.service)
	caller := sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(svcKID[:])}
	for i, raw := range raws {
		resp, err := auth.SubmitOp(caller, &sync.SubmitOpRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: f.netID[:],
			Op:        raw,
		})
		if err != nil {
			t.Fatalf("authority SubmitOp %d: %v", i+1, err)
		}
		if resp.Status != sync.SubmitAccepted {
			t.Fatalf("authority SubmitOp %d status=%d reason=%q", i+1, resp.Status, resp.Reason)
		}
	}
	dup, err := auth.SubmitOp(caller, &sync.SubmitOpRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: f.netID[:],
		Op:        raws[0],
	})
	if err != nil {
		t.Fatalf("authority duplicate SubmitOp: %v", err)
	}
	if dup.Status != sync.SubmitDuplicate {
		t.Fatalf("duplicate status=%d, want %d", dup.Status, sync.SubmitDuplicate)
	}
}

func TestSignSeatLeaseOwnScopeWithDeps(t *testing.T) {
	f := newFixture(t)
	del, err := signing.NewDelegatedSigner(f.state, f.netID, f.head, f.own, 1)
	if err != nil {
		t.Fatalf("new own signer: %v", err)
	}
	kid := del.KeyID()
	nonce := bytes.Repeat([]byte{0x09}, 16)
	resID := oplog.CreatorID(oplog.LabelResourceID, kid[:], nonce)

	resOp := oplog.Op{
		Version: 1,
		Seq:     1,
		Time:    f.now.Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityResource, ID: resID},
			Action: oplog.ActionPut,
			Fields: map[uint64]cbor.RawMessage{
				oplog.ResourceLabel:      mustCBOR(t, "owned-sub"),
				oplog.ResourceKind:       mustCBOR(t, uint64(1)),
				oplog.ResourceCreatorKey: mustCBOR(t, kid[:]),
				oplog.ResourceIDNonce:    mustCBOR(t, nonce),
			},
		},
	}
	if err := del.SignOp(&resOp); err != nil {
		t.Fatalf("sign resource op: %v", err)
	}
	resRaw, err := resOp.Encode()
	if err != nil {
		t.Fatal(err)
	}
	resHash, err := resOp.Hash()
	if err != nil {
		t.Fatal(err)
	}

	s, err := controlplane.NewSigner(del, 1, resHash)
	if err != nil {
		t.Fatal(err)
	}
	leaseOp, leaseHash, err := s.SignSeatLeasePut(controlplane.SeatLeasePut{
		ResourceID: resID,
		SeatIdx:    0,
		Epoch:      1,
		HolderKind: oplog.HolderNode,
		HolderID:   bytes.Repeat([]byte{0x33}, 32),
		State:      oplog.SeatActive,
		Deps:       []oplog.Hash{resHash},
		Time:       f.now.Uint64() + 1,
	})
	if err != nil {
		t.Fatalf("sign @own seat lease: %v", err)
	}
	leaseRaw, err := leaseOp.Encode()
	if err != nil {
		t.Fatal(err)
	}

	set := oplog.NewSet()
	if _, err := set.Add(resRaw); err != nil {
		t.Fatal(err)
	}
	if _, err := set.Add(leaseRaw); err != nil {
		t.Fatal(err)
	}
	ev := oplog.NewEvaluator(f.chain, set, hlc.FromUint64(f.now.Uint64()+10))
	if got := ev.Status(leaseOp); got != oplog.StatusOK {
		t.Fatalf("@own lease status = %q, want %q", got, oplog.StatusOK)
	}
	if !ev.Valid(leaseHash) {
		t.Fatal("@own lease invalid")
	}
}

func TestSignSeatLeaseRejectsInvalidAndUnauthorizedWithoutAdvancing(t *testing.T) {
	f := newFixture(t)
	del, err := signing.NewDelegatedSigner(f.state, f.netID, f.head, f.admin, 1)
	if err != nil {
		t.Fatal(err)
	}
	s, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}

	resID := bytes.Repeat([]byte{0x22}, 16)
	nodeID := bytes.Repeat([]byte{0x32}, 32)
	hA := oplog.Hash(bytes.Repeat([]byte{0x01}, 32))
	hB := oplog.Hash(bytes.Repeat([]byte{0x02}, 32))

	cases := []struct {
		name string
		in   controlplane.SeatLeasePut
		want error
	}{
		{
			name: "bad resource id length",
			in:   controlplane.SeatLeasePut{ResourceID: []byte("short"), SeatIdx: 0, Epoch: 1, Time: f.now.Uint64()},
			want: controlplane.ErrInvalidSeatLease,
		},
		{
			name: "seat idx out of range",
			in:   controlplane.SeatLeasePut{ResourceID: resID, SeatIdx: 65535, Epoch: 1, Time: f.now.Uint64()},
			want: controlplane.ErrInvalidSeatLease,
		},
		{
			name: "zero time",
			in:   controlplane.SeatLeasePut{ResourceID: resID, SeatIdx: 0, Epoch: 1},
			want: controlplane.ErrInvalidTime,
		},
		{
			name: "holder id without kind",
			in:   controlplane.SeatLeasePut{ResourceID: resID, SeatIdx: 0, Epoch: 1, HolderID: nodeID, Time: f.now.Uint64()},
			want: controlplane.ErrInvalidSeatLease,
		},
		{
			name: "node holder short id",
			in:   controlplane.SeatLeasePut{ResourceID: resID, SeatIdx: 0, Epoch: 1, HolderKind: oplog.HolderNode, HolderID: []byte("short"), State: oplog.SeatActive, Time: f.now.Uint64()},
			want: controlplane.ErrInvalidSeatLease,
		},
		{
			name: "holder without state",
			in:   controlplane.SeatLeasePut{ResourceID: resID, SeatIdx: 0, Epoch: 1, HolderKind: oplog.HolderNode, HolderID: nodeID, Time: f.now.Uint64()},
			want: controlplane.ErrInvalidSeatLease,
		},
		{
			name: "profile without secret gen",
			in:   controlplane.SeatLeasePut{ResourceID: resID, SeatIdx: 0, Epoch: 1, ProfileSealed: bytes.Repeat([]byte{1}, 40), Time: f.now.Uint64()},
			want: controlplane.ErrInvalidSeatLease,
		},
		{
			name: "profile too short",
			in:   controlplane.SeatLeasePut{ResourceID: resID, SeatIdx: 0, Epoch: 1, ProfileSealed: bytes.Repeat([]byte{1}, 39), SecretGen: uint64Ptr(0), Time: f.now.Uint64()},
			want: controlplane.ErrInvalidSeatLease,
		},
		{
			name: "bad beneficiary length",
			in:   controlplane.SeatLeasePut{ResourceID: resID, SeatIdx: 0, Epoch: 1, Beneficiary: []byte("short"), Time: f.now.Uint64()},
			want: controlplane.ErrInvalidSeatLease,
		},
		{
			name: "loan_of_epoch not less than epoch",
			in:   controlplane.SeatLeasePut{ResourceID: resID, SeatIdx: 0, Epoch: 2, LoanOfEpoch: uint64Ptr(2), Time: f.now.Uint64()},
			want: controlplane.ErrInvalidSeatLease,
		},
		{
			name: "unsorted deps",
			in:   controlplane.SeatLeasePut{ResourceID: resID, SeatIdx: 0, Epoch: 1, Deps: []oplog.Hash{hB, hA}, Time: f.now.Uint64()},
			want: controlplane.ErrInvalidDeps,
		},
		{
			name: "duplicate deps",
			in:   controlplane.SeatLeasePut{ResourceID: resID, SeatIdx: 0, Epoch: 1, Deps: []oplog.Hash{hA, hA}, Time: f.now.Uint64()},
			want: controlplane.ErrInvalidDeps,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := s.SignSeatLeasePut(tc.in); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if s.LastSeq() != 0 || !s.PrevOpHash().IsZero() {
				t.Fatalf("cursor advanced on error: seq=%d prev=%x", s.LastSeq(), s.PrevOpHash())
			}
		})
	}

	// Signer lacking res:lease scope must fail and not advance.
	noLeaseDel, err := signing.NewDelegatedSigner(f.state, f.netID, f.head, f.noLease, 1)
	if err != nil {
		t.Fatal(err)
	}
	noLeaseSigner, err := controlplane.NewSigner(noLeaseDel, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := noLeaseSigner.SignSeatLeasePut(controlplane.SeatLeasePut{
		ResourceID: resID, SeatIdx: 0, Epoch: 1, HolderKind: oplog.HolderNode, HolderID: nodeID, State: oplog.SeatActive, Time: f.now.Uint64(),
	}); !errors.Is(err, signing.ErrMissingScope) {
		t.Fatalf("missing scope: got %v, want signing.ErrMissingScope", err)
	}
	if noLeaseSigner.LastSeq() != 0 {
		t.Fatal("cursor advanced on missing scope")
	}

	// Expired key must fail and not advance.
	expDel, err := signing.NewDelegatedSigner(f.state, f.netID, f.head, f.expiring, 1)
	if err != nil {
		t.Fatal(err)
	}
	expSigner, err := controlplane.NewSigner(expDel, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := expSigner.SignSeatLeasePut(controlplane.SeatLeasePut{
		ResourceID: resID, SeatIdx: 0, Epoch: 1, HolderKind: oplog.HolderNode, HolderID: nodeID, State: oplog.SeatActive, Time: f.now.Uint64(),
	}); !errors.Is(err, signing.ErrKeyExpired) {
		t.Fatalf("expired key: got %v, want signing.ErrKeyExpired", err)
	}
	if expSigner.LastSeq() != 0 {
		t.Fatal("cursor advanced on expired key")
	}
}
