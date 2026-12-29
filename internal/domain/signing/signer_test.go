package signing_test

import (
	"bytes"
	"errors"
	"testing"

	"meshvpn.local/admin-api/internal/domain/signing"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	meshcrypto "meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

type fixture struct {
	chain    *chain.Chain
	netID    chain.Hash
	head     chain.Hash
	state    *chain.State
	root     meshcrypto.PrivateKey
	admin    meshcrypto.PrivateKey
	service  meshcrypto.PrivateKey
	own      meshcrypto.PrivateKey
	expiring meshcrypto.PrivateKey
	revoked  meshcrypto.PrivateKey
	now      hlc.Timestamp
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
	expiring := testKey(t, 5)
	revoked := testKey(t, 6)
	now := hlc.New(1_700_000_000_000, 0)

	c := chain.New()
	var prev chain.Hash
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
		Key:     keyDef(own, chain.RoleAdmin, 10, "res:write@own"),
		Created: 4,
	})
	expDef := keyDef(expiring, chain.RoleAdmin, 10, "res:lease")
	expDef.NotAfter = now.Uint64() - 1
	add(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     expDef,
		Created: 5,
	})
	revDef := keyDef(revoked, chain.RoleService, 0, "res:lease")
	add(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     revDef,
		Created: 6,
	})
	revID := revDef.ID()
	add(&chain.AUM{
		Version: 1,
		Kind:    chain.KindRemoveKey,
		KeyID:   revID[:],
		Revoke:  &chain.RevokeSpec{Mode: chain.RevokeFull},
		Created: 7,
	})

	st, ok := c.State(prev)
	if !ok {
		t.Fatal("missing chain state at head")
	}
	return &fixture{
		chain:    c,
		netID:    netID,
		head:     prev,
		state:    st,
		root:     root,
		admin:    admin,
		service:  service,
		own:      own,
		expiring: expiring,
		revoked:  revoked,
		now:      now,
	}
}

func mustCBOR(t *testing.T, v any) cbor.RawMessage {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatalf("marshal cbor: %v", err)
	}
	return b
}

func verifyOp(t *testing.T, f *fixture, op *oplog.Op) {
	t.Helper()
	raw, err := op.Encode()
	if err != nil {
		t.Fatalf("encode op: %v", err)
	}
	set := oplog.NewSet()
	h, err := set.Add(raw)
	if err != nil {
		t.Fatalf("add op to set: %v", err)
	}
	dec, err := oplog.Decode(raw)
	if err != nil {
		t.Fatalf("decode op: %v", err)
	}
	eval := oplog.NewEvaluator(f.chain, set, f.now)
	if got := eval.Status(dec); got != oplog.StatusOK {
		t.Fatalf("oplog status = %q, want %q", got, oplog.StatusOK)
	}
	if !eval.Valid(h) {
		t.Fatal("oplog evaluator reported op invalid")
	}
}

func TestNewDelegatedSignerRejectsForbiddenKeys(t *testing.T) {
	f := newFixture(t)

	if _, err := signing.NewDelegatedSigner(nil, f.netID, f.head, f.admin, 1); !errors.Is(err, signing.ErrNilState) {
		t.Fatalf("nil state: got %v, want ErrNilState", err)
	}
	if _, err := signing.NewDelegatedSigner(f.state, f.netID, f.head, meshcrypto.PrivateKey{}, 1); !errors.Is(err, signing.ErrInvalidKey) {
		t.Fatalf("zero key: got %v, want ErrInvalidKey", err)
	}
	if _, err := signing.NewDelegatedSigner(f.state, f.netID, f.head, f.root, 1); !errors.Is(err, signing.ErrForbiddenRole) {
		t.Fatalf("root key: got %v, want ErrForbiddenRole", err)
	}
	if _, err := signing.NewDelegatedSigner(f.state, f.netID, f.head, f.revoked, 1); !errors.Is(err, signing.ErrKeyRevoked) {
		t.Fatalf("revoked key: got %v, want ErrKeyRevoked", err)
	}
	unregistered := testKey(t, 99)
	if _, err := signing.NewDelegatedSigner(f.state, f.netID, f.head, unregistered, 1); !errors.Is(err, signing.ErrKeyNotActive) {
		t.Fatalf("unregistered key: got %v, want ErrKeyNotActive", err)
	}

	// Keys with RoleRecovery or any chain:* scope must be rejected.
	// (core/chain rejects unknown role codes outside 1..4 during Decode, and
	// NewDelegatedSigner still defends with an allowlist of RoleAdmin/RoleService.)
	cases := []struct {
		name   string
		tag    byte
		role   uint8
		scopes []string
		want   error
	}{
		{name: "recovery role", tag: 11, role: chain.RoleRecovery, scopes: []string{"res:lease"}, want: signing.ErrForbiddenRole},
		{name: "admin with chain:*", tag: 13, role: chain.RoleAdmin, scopes: []string{chain.ScopeChain, "res:lease"}, want: signing.ErrForbiddenScope},
		{name: "service with chain:*", tag: 14, role: chain.RoleService, scopes: []string{chain.ScopeChain}, want: signing.ErrForbiddenScope},
		{name: "admin with chain sub-scope", tag: 15, role: chain.RoleAdmin, scopes: []string{"chain:write"}, want: signing.ErrForbiddenScope},
		{name: "service with users:write", tag: 17, role: chain.RoleService, scopes: []string{"users:write"}, want: signing.ErrForbiddenScope},
		{name: "service with res:lease and users:write", tag: 18, role: chain.RoleService, scopes: []string{"res:lease", "users:write"}, want: signing.ErrForbiddenScope},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := testKey(t, tc.tag)
			c := chain.New()
			genesis := &chain.AUM{
				Version: 1,
				Kind:    chain.KindGenesis,
				Key:     keyDef(f.root, chain.RoleRoot, 100, chain.ScopeChain),
				Params:  &chain.Params{NetworkName: "test-net", ChainThreshold: 100},
				Created: 1,
			}
			if err := genesis.Sign(f.root); err != nil {
				t.Fatal(err)
			}
			gRaw, _ := genesis.Encode()
			if _, err := c.Add(gRaw); err != nil {
				t.Fatal(err)
			}
			netID, _ := c.NetworkID()
			add := &chain.AUM{
				Version: 1,
				Kind:    chain.KindAddKey,
				Prev:    netID[:],
				Key:     keyDef(k, tc.role, 0, tc.scopes...),
				Created: uint64(max(2+i, 0)),
			}
			if err := add.Sign(f.root); err != nil {
				t.Fatal(err)
			}
			aRaw, _ := add.Encode()
			if _, err := c.Add(aRaw); err != nil {
				t.Fatalf("chain add: %v", err)
			}
			head, _ := c.Head()
			st, _ := c.State(head)
			if _, err := signing.NewDelegatedSigner(st, netID, head, k, 1); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestSignOpAdminAndServiceValid(t *testing.T) {
	f := newFixture(t)

	adminSigner, err := signing.NewDelegatedSigner(f.state, f.netID, f.head, f.admin, 1)
	if err != nil {
		t.Fatalf("new admin signer: %v", err)
	}
	resID := bytes.Repeat([]byte{0x22}, 16)
	adminLeaseID := oplog.SeatLeaseID(resID, 0, 1)
	adminLeaseOp := oplog.Op{
		Version: 1,
		Seq:     1,
		Time:    f.now.Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntitySeatLease, ID: adminLeaseID[:]},
			Action: oplog.ActionPut,
			Fields: map[uint64]cbor.RawMessage{
				oplog.SeatResource: mustCBOR(t, resID),
				oplog.SeatIdx:      mustCBOR(t, uint64(0)),
				oplog.SeatEpoch:    mustCBOR(t, uint64(1)),
				oplog.SeatState:    mustCBOR(t, uint64(oplog.SeatActive)),
			},
		},
	}
	if err := adminSigner.SignOp(&adminLeaseOp); err != nil {
		t.Fatalf("sign admin lease op: %v", err)
	}
	if !bytes.Equal(adminLeaseOp.Network, f.netID[:]) || !bytes.Equal(adminLeaseOp.TrustHead, f.head[:]) {
		t.Fatal("expected SignOp to populate network and trust head")
	}
	kid := adminSigner.KeyID()
	if !bytes.Equal(adminLeaseOp.Author.Key, kid[:]) || adminLeaseOp.Author.Incarnation != 1 {
		t.Fatal("expected SignOp to populate author")
	}
	verifyOp(t, f, &adminLeaseOp)

	svcSigner, err := signing.NewDelegatedSigner(f.state, f.netID, f.head, f.service, 2)
	if err != nil {
		t.Fatalf("new service signer: %v", err)
	}
	leaseID := oplog.SeatLeaseID(resID, 1, 1)
	leaseOp := oplog.Op{
		Version: 1,
		Seq:     1,
		Time:    f.now.Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntitySeatLease, ID: leaseID[:]},
			Action: oplog.ActionPut,
			Fields: map[uint64]cbor.RawMessage{
				oplog.SeatResource: mustCBOR(t, resID),
				oplog.SeatIdx:      mustCBOR(t, uint64(1)),
				oplog.SeatEpoch:    mustCBOR(t, uint64(1)),
				oplog.SeatState:    mustCBOR(t, uint64(oplog.SeatActive)),
			},
		},
	}
	if err := svcSigner.SignOp(&leaseOp); err != nil {
		t.Fatalf("sign lease op: %v", err)
	}
	verifyOp(t, f, &leaseOp)
}

func TestSignOpRejectsUnauthorizedAndInvalid(t *testing.T) {
	f := newFixture(t)

	adminSigner, err := signing.NewDelegatedSigner(f.state, f.netID, f.head, f.admin, 1)
	if err != nil {
		t.Fatalf("new admin signer: %v", err)
	}

	if err := adminSigner.SignOp(nil); !errors.Is(err, signing.ErrNilOp) {
		t.Fatalf("nil op: got %v, want ErrNilOp", err)
	}

	badOps := []struct {
		name string
		op   oplog.Op
		want error
	}{
		{
			name: "missing scope for user put",
			op: oplog.Op{
				Version: 1,
				Seq:     1,
				Time:    f.now.Uint64(),
				Body: oplog.OpBody{
					Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: bytes.Repeat([]byte{0x10}, 16)},
					Action: oplog.ActionPut,
				},
			},
			want: signing.ErrMissingScope,
		},
		{
			name: "missing scope for user tombstone",
			op: oplog.Op{
				Version: 1,
				Seq:     1,
				Time:    f.now.Uint64(),
				Body: oplog.OpBody{
					Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: bytes.Repeat([]byte{0x10}, 16)},
					Action: oplog.ActionTombstone,
				},
			},
			want: signing.ErrMissingScope,
		},
		{
			name: "missing scope for device put",
			op: oplog.Op{
				Version: 1,
				Seq:     1,
				Time:    f.now.Uint64(),
				Body: oplog.OpBody{
					Entity: oplog.EntityRef{Type: oplog.EntityDevice, ID: bytes.Repeat([]byte{0x11}, 16)},
					Action: oplog.ActionPut,
				},
			},
			want: signing.ErrMissingScope,
		},
		{
			name: "missing scope for device revoke",
			op: oplog.Op{
				Version: 1,
				Seq:     1,
				Time:    f.now.Uint64(),
				Body: oplog.OpBody{
					Entity: oplog.EntityRef{Type: oplog.EntityDevice, ID: bytes.Repeat([]byte{0x11}, 16)},
					Action: oplog.ActionRevoke,
				},
			},
			want: signing.ErrMissingScope,
		},
		{
			name: "missing scope for group put",
			op: oplog.Op{
				Version: 1,
				Seq:     1,
				Time:    f.now.Uint64(),
				Body: oplog.OpBody{
					Entity: oplog.EntityRef{Type: oplog.EntityGroup, ID: bytes.Repeat([]byte{0x12}, 16)},
					Action: oplog.ActionPut,
				},
			},
			want: signing.ErrMissingScope,
		},
		{
			name: "missing scope for group tombstone",
			op: oplog.Op{
				Version: 1,
				Seq:     1,
				Time:    f.now.Uint64(),
				Body: oplog.OpBody{
					Entity: oplog.EntityRef{Type: oplog.EntityGroup, ID: bytes.Repeat([]byte{0x12}, 16)},
					Action: oplog.ActionTombstone,
				},
			},
			want: signing.ErrMissingScope,
		},
		{
			name: "missing scope for network",
			op: oplog.Op{
				Version: 1,
				Seq:     1,
				Time:    f.now.Uint64(),
				Body: oplog.OpBody{
					Entity: oplog.EntityRef{Type: oplog.EntityNetwork, ID: f.netID[:]},
					Action: oplog.ActionPut,
				},
			},
			want: signing.ErrMissingScope,
		},
		{
			name: "missing scope for node",
			op: oplog.Op{
				Version: 1,
				Seq:     1,
				Time:    f.now.Uint64(),
				Body: oplog.OpBody{
					Entity: oplog.EntityRef{Type: oplog.EntityNode, ID: []byte("node-1")},
					Action: oplog.ActionPut,
				},
			},
			want: signing.ErrMissingScope,
		},
		{
			name: "unsupported entity",
			op: oplog.Op{
				Version: 1,
				Seq:     1,
				Time:    f.now.Uint64(),
				Body: oplog.OpBody{
					Entity: oplog.EntityRef{Type: 250, ID: []byte("chain-op")},
					Action: oplog.ActionPut,
				},
			},
			want: signing.ErrUnsupportedOp,
		},
		{
			name: "unsupported action",
			op: oplog.Op{
				Version: 1,
				Seq:     1,
				Time:    f.now.Uint64(),
				Body: oplog.OpBody{
					Entity: oplog.EntityRef{Type: oplog.EntityNetwork, ID: f.netID[:]},
					Action: oplog.ActionTombstone,
				},
			},
			want: signing.ErrUnsupportedOp,
		},
		{
			name: "wrong network",
			op: oplog.Op{
				Version: 1,
				Network: bytes.Repeat([]byte{0xff}, 32),
				Seq:     1,
				Time:    f.now.Uint64(),
				Body: oplog.OpBody{
					Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: []byte("u1")},
					Action: oplog.ActionPut,
				},
			},
			want: signing.ErrWrongNetwork,
		},
		{
			name: "wrong trust head",
			op: oplog.Op{
				Version:   1,
				TrustHead: bytes.Repeat([]byte{0xee}, 32),
				Seq:       1,
				Time:      f.now.Uint64(),
				Body: oplog.OpBody{
					Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: []byte("u1")},
					Action: oplog.ActionPut,
				},
			},
			want: signing.ErrInvalidTrustHead,
		},
		{
			name: "wrong author key",
			op: oplog.Op{
				Version: 1,
				Author:  oplog.SignerID{Key: bytes.Repeat([]byte{0xdd}, 32), Incarnation: 1},
				Seq:     1,
				Time:    f.now.Uint64(),
				Body: oplog.OpBody{
					Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: []byte("u1")},
					Action: oplog.ActionPut,
				},
			},
			want: signing.ErrInvalidAuthor,
		},
		{
			name: "wrong author incarnation",
			op: oplog.Op{
				Version: 1,
				Author: func() oplog.SignerID {
					kid := adminSigner.KeyID()
					return oplog.SignerID{Key: kid[:], Incarnation: 99}
				}(),
				Seq:  1,
				Time: f.now.Uint64(),
				Body: oplog.OpBody{
					Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: []byte("u1")},
					Action: oplog.ActionPut,
				},
			},
			want: signing.ErrInvalidAuthor,
		},
		{
			name: "delegation unsupported",
			op: oplog.Op{
				Version:    1,
				Delegation: mustCBOR(t, "delegation"),
				Seq:        1,
				Time:       f.now.Uint64(),
				Body: oplog.OpBody{
					Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: []byte("u1")},
					Action: oplog.ActionPut,
				},
			},
			want: signing.ErrDelegationUnsupported,
		},
	}

	for _, tc := range badOps {
		t.Run(tc.name, func(t *testing.T) {
			op := tc.op
			if err := adminSigner.SignOp(&op); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if len(op.Signatures) != 0 {
				t.Fatal("failed SignOp must not attach signatures")
			}
			if len(tc.op.Network) == 0 && len(op.Network) != 0 {
				t.Fatal("failed SignOp must not populate Network")
			}
		})
	}

	expSigner, err := signing.NewDelegatedSigner(f.state, f.netID, f.head, f.expiring, 1)
	if err != nil {
		t.Fatalf("new expiring signer: %v", err)
	}
	expOp := oplog.Op{
		Version: 1,
		Seq:     1,
		Time:    f.now.Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntitySeatLease, ID: bytes.Repeat([]byte{0x33}, 32)},
			Action: oplog.ActionPut,
		},
	}
	if err := expSigner.SignOp(&expOp); !errors.Is(err, signing.ErrKeyExpired) {
		t.Fatalf("expired key: got %v, want ErrKeyExpired", err)
	}
}

func TestOwnScopeAllowedForResourceOp(t *testing.T) {
	f := newFixture(t)
	ownSigner, err := signing.NewDelegatedSigner(f.state, f.netID, f.head, f.own, 1)
	if err != nil {
		t.Fatalf("new own signer: %v", err)
	}
	kid := ownSigner.KeyID()
	nonce := bytes.Repeat([]byte{0x07}, 16)
	resID := oplog.CreatorID(oplog.LabelResourceID, kid[:], nonce)
	op := oplog.Op{
		Version: 1,
		Seq:     1,
		Time:    f.now.Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityResource, ID: resID},
			Action: oplog.ActionPut,
			Fields: map[uint64]cbor.RawMessage{
				oplog.ResourceLabel:      mustCBOR(t, "example-resource"),
				oplog.ResourceCreatorKey: mustCBOR(t, kid[:]),
				oplog.ResourceIDNonce:    mustCBOR(t, nonce),
			},
		},
	}
	if err := ownSigner.SignOp(&op); err != nil {
		t.Fatalf("sign @own resource op: %v", err)
	}
	verifyOp(t, f, &op)
}

func TestKeyDefReturnsDefensiveCopy(t *testing.T) {
	f := newFixture(t)
	signer, err := signing.NewDelegatedSigner(f.state, f.netID, f.head, f.admin, 1)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	kd := signer.KeyDef()
	kd.Scopes[0] = chain.ScopeChain
	kd.Public[0] ^= 0xff

	got := signer.KeyDef()
	if got.Scopes[0] != "res:lease" {
		t.Fatalf("signer scopes mutated: %v", got.Scopes)
	}
	if bytes.Equal(got.Public, kd.Public) {
		t.Fatal("signer public key mutated")
	}
}

func TestUsersCreateServiceKeyAndUsersWriteAdminKey(t *testing.T) {
	root := testKey(t, 51)
	webSvc := testKey(t, 52)
	usersAdmin := testKey(t, 53)
	now := hlc.New(1_700_000_000_000, 0)

	c := chain.New()
	var prev chain.Hash
	add := func(a *chain.AUM) chain.Hash {
		if prev != (chain.Hash{}) {
			a.Prev = prev[:]
		}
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
		h, err := a.Hash()
		if err != nil {
			t.Fatal(err)
		}
		prev = h
		return h
	}
	netID := add(&chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     keyDef(root, chain.RoleRoot, 100, chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "users-scope-net", ChainThreshold: 100},
		Created: 1,
	})
	add(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     keyDef(webSvc, chain.RoleService, 0, "users:create"),
		Created: 2,
	})
	head := add(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     keyDef(usersAdmin, chain.RoleAdmin, 10, "users:write"),
		Created: 3,
	})
	st, ok := c.State(head)
	if !ok {
		t.Fatal("missing chain state")
	}
	f := &fixture{chain: c, netID: netID, head: head, state: st, now: now}

	// RoleService with users:create can sign self-created User Put and Device Put,
	// and is rejected on User Tombstone, Device Revoke, Device Tombstone, and Group Put.
	webSigner, err := signing.NewDelegatedSigner(st, netID, head, webSvc, 1)
	if err != nil {
		t.Fatalf("new web signer: %v", err)
	}
	wkid := webSigner.KeyID()
	unonce := bytes.Repeat([]byte{0x0a}, 16)
	uid := oplog.CreatorID(oplog.LabelUserID, wkid[:], unonce)
	userPut := oplog.Op{
		Version: 1,
		Seq:     1,
		Time:    now.Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: uid},
			Action: oplog.ActionPut,
			Fields: map[uint64]cbor.RawMessage{
				oplog.UserDisplayName: mustCBOR(t, "alice"),
				oplog.UserStatus:      mustCBOR(t, uint64(1)),
				oplog.UserCreatorKey:  mustCBOR(t, wkid[:]),
				oplog.UserIDNonce:     mustCBOR(t, unonce),
			},
		},
	}
	if err := webSigner.SignOp(&userPut); err != nil {
		t.Fatalf("webSigner User Put: %v", err)
	}
	verifyOp(t, f, &userPut)

	for _, tc := range []struct {
		name   string
		etype  uint8
		action uint8
	}{
		{"user tombstone", oplog.EntityUser, oplog.ActionTombstone},
		{"device tombstone", oplog.EntityDevice, oplog.ActionTombstone},
		{"device revoke", oplog.EntityDevice, oplog.ActionRevoke},
		{"group put", oplog.EntityGroup, oplog.ActionPut},
	} {
		t.Run("users:create rejects "+tc.name, func(t *testing.T) {
			op := oplog.Op{
				Version: 1,
				Seq:     2,
				Time:    now.Uint64() + 1,
				Body: oplog.OpBody{
					Entity: oplog.EntityRef{Type: tc.etype, ID: bytes.Repeat([]byte{0x0b}, 16)},
					Action: tc.action,
				},
			}
			if err := webSigner.SignOp(&op); !errors.Is(err, signing.ErrMissingScope) {
				t.Fatalf("got %v, want ErrMissingScope", err)
			}
		})
	}

	for _, tc := range []struct {
		name  string
		field uint64
		value any
	}{
		{"user groups", oplog.UserGroups, [][]byte{bytes.Repeat([]byte{0x01}, 16)}},
		{"user tags", oplog.UserTags, []string{"vip"}},
		{"clear user groups", oplog.UserGroups, [][]byte{}},
		{"clear user tags", oplog.UserTags, []string{}},
	} {
		t.Run("users:create rejects "+tc.name, func(t *testing.T) {
			op := oplog.Op{
				Version: 1,
				Seq:     2,
				Time:    now.Uint64() + 1,
				Body: oplog.OpBody{
					Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: uid},
					Action: oplog.ActionPut,
					Fields: map[uint64]cbor.RawMessage{
						oplog.UserCreatorKey: mustCBOR(t, wkid[:]),
						oplog.UserIDNonce:    mustCBOR(t, unonce),
						tc.field:             mustCBOR(t, tc.value),
					},
				},
			}
			if err := webSigner.SignOp(&op); !errors.Is(err, signing.ErrMissingScope) {
				t.Fatalf("got %v, want ErrMissingScope", err)
			}
		})
	}

	// Delegated RoleAdmin with users:write (no chain:*) can sign User Tombstone and Device Revoke.
	adminSigner, err := signing.NewDelegatedSigner(st, netID, head, usersAdmin, 1)
	if err != nil {
		t.Fatalf("new users admin signer: %v", err)
	}
	tombOp := oplog.Op{
		Version: 1,
		Seq:     1,
		Time:    now.Uint64() + 2,
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: uid},
			Action: oplog.ActionTombstone,
		},
	}
	if err := adminSigner.SignOp(&tombOp); err != nil {
		t.Fatalf("adminSigner User Tombstone: %v", err)
	}
	verifyOp(t, f, &tombOp)
}
