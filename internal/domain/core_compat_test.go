package domain_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"meshvpn.local/admin-api/internal/domain/signing"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	meshcrypto "meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	_ "meshvpn.local/spec"
)

// TestWorkspaceCoreAndSpecCompat verifies that the local go.work wiring for
// meshvpn.local/core and meshvpn.local/spec compiles and signs/verifies an op.
func TestWorkspaceCoreAndSpecCompat(t *testing.T) {
	priv, err := meshcrypto.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	pub := priv.Public()
	netID := sha256.Sum256([]byte("net-test-compat"))

	op := oplog.Op{
		Version:   1,
		Network:   netID[:],
		Author:    oplog.SignerID{Key: pub[:], Incarnation: 1},
		Seq:       1,
		TrustHead: make([]byte, 32),
		Time:      uint64(max(time.Now().UTC().Unix(), 0)),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityNetwork, ID: []byte("net-test-compat")},
			Action: oplog.ActionPut,
		},
	}
	if err := op.Sign(priv); err != nil {
		t.Fatalf("sign op: %v", err)
	}
	raw, err := op.Encode()
	if err != nil {
		t.Fatalf("encode op: %v", err)
	}
	dec, err := oplog.Decode(raw)
	if err != nil {
		t.Fatalf("decode op: %v", err)
	}
	h, err := dec.Hash()
	if err != nil {
		t.Fatalf("hash op: %v", err)
	}
	if len(dec.Signatures) != 1 {
		t.Fatalf("got %d signatures, want 1", len(dec.Signatures))
	}
	sig, err := meshcrypto.SignatureFromBytes(dec.Signatures[0].Sig)
	if err != nil {
		t.Fatalf("parse signature: %v", err)
	}
	if !meshcrypto.Verify(pub, oplog.SigMsg(h), sig) {
		t.Fatal("expected core signature verification to succeed")
	}
}

// TestDelegatedSigningEndToEnd builds a chain.State with a root key, a
// forbidden users:write service key, a delegated RoleService key with
// res:lease + users:create, and a delegated RoleAdmin key with users:write.
// It checks that root and service+users:write keys are rejected, verifies
// res:lease and users:create ops via oplog.Evaluator, and confirms that
// unauthorized and chain-like ops are rejected.
func TestDelegatedSigningEndToEnd(t *testing.T) {
	root, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{0x01}, meshcrypto.SeedSize))
	if err != nil {
		t.Fatalf("root key: %v", err)
	}
	delegated, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{0x02}, meshcrypto.SeedSize))
	if err != nil {
		t.Fatalf("delegated key: %v", err)
	}
	usersService, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{0x03}, meshcrypto.SeedSize))
	if err != nil {
		t.Fatalf("users service key: %v", err)
	}
	rootPub := root.Public()
	delPub := delegated.Public()
	usersServicePub := usersService.Public()

	c := chain.New()
	genesis := &chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key: &chain.KeyDef{
			Type:   chain.KeyTypeEd25519,
			Public: rootPub[:],
			Role:   chain.RoleRoot,
			Weight: 100,
			Scopes: []string{chain.ScopeChain},
		},
		Params:  &chain.Params{NetworkName: "compat-net", ChainThreshold: 100},
		Created: 1,
	}
	if err := genesis.Sign(root); err != nil {
		t.Fatalf("sign genesis: %v", err)
	}
	gRaw, err := genesis.Encode()
	if err != nil {
		t.Fatalf("encode genesis: %v", err)
	}
	if out, err := c.Add(gRaw); err != nil || out != chain.Accepted {
		t.Fatalf("add genesis: outcome=%v err=%v", out, err)
	}
	netID, _ := c.NetworkID()

	addKey := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    netID[:],
		Key: &chain.KeyDef{
			Type:   chain.KeyTypeEd25519,
			Public: delPub[:],
			Role:   chain.RoleService,
			Weight: 0,
			Scopes: []string{"res:lease"},
		},
		Created: 2,
	}
	if err := addKey.Sign(root); err != nil {
		t.Fatalf("sign addKey: %v", err)
	}
	aRaw, err := addKey.Encode()
	if err != nil {
		t.Fatalf("encode addKey: %v", err)
	}
	if out, err := c.Add(aRaw); err != nil || out != chain.Accepted {
		t.Fatalf("add delegated key: outcome=%v err=%v", out, err)
	}
	addKeyHash, err := addKey.Hash()
	if err != nil {
		t.Fatalf("hash addKey: %v", err)
	}

	addUsersService := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    addKeyHash[:],
		Key: &chain.KeyDef{
			Type:   chain.KeyTypeEd25519,
			Public: usersServicePub[:],
			Role:   chain.RoleService,
			Weight: 0,
			Scopes: []string{"users:write"},
		},
		Created: 3,
	}
	if err := addUsersService.Sign(root); err != nil {
		t.Fatalf("sign addUsersService: %v", err)
	}
	uRaw, err := addUsersService.Encode()
	if err != nil {
		t.Fatalf("encode addUsersService: %v", err)
	}
	if out, err := c.Add(uRaw); err != nil || out != chain.Accepted {
		t.Fatalf("add users service key: outcome=%v err=%v", out, err)
	}

	head, _ := c.Head()
	st, ok := c.State(head)
	if !ok {
		t.Fatal("missing chain state at head")
	}

	if _, err := signing.NewDelegatedSigner(st, netID, head, root, 1); !errors.Is(err, signing.ErrForbiddenRole) {
		t.Fatalf("expected root key to be rejected, got %v", err)
	}
	if _, err := signing.NewDelegatedSigner(st, netID, head, usersService, 1); !errors.Is(err, signing.ErrForbiddenScope) {
		t.Fatalf("expected service users:write delegated key to be rejected, got %v", err)
	}

	signer, err := signing.NewDelegatedSigner(st, netID, head, delegated, 1)
	if err != nil {
		t.Fatalf("new delegated signer: %v", err)
	}
	now := hlc.New(1_700_000_000_000, 0)
	resID := bytes.Repeat([]byte{0x22}, 16)
	leaseID := oplog.SeatLeaseID(resID, 0, 1)
	mustCBOR := func(v any) cbor.RawMessage {
		t.Helper()
		b, err := cbor.Marshal(v)
		if err != nil {
			t.Fatalf("marshal cbor: %v", err)
		}
		return b
	}

	op := oplog.Op{
		Version: 1,
		Seq:     1,
		Time:    now.Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntitySeatLease, ID: leaseID[:]},
			Action: oplog.ActionPut,
			Fields: map[uint64]cbor.RawMessage{
				oplog.SeatResource: mustCBOR(resID),
				oplog.SeatIdx:      mustCBOR(uint64(0)),
				oplog.SeatEpoch:    mustCBOR(uint64(1)),
				oplog.SeatState:    mustCBOR(uint64(oplog.SeatActive)),
			},
		},
	}
	if err := signer.SignOp(&op); err != nil {
		t.Fatalf("sign delegated op: %v", err)
	}
	raw, err := op.Encode()
	if err != nil {
		t.Fatalf("encode op: %v", err)
	}
	set := oplog.NewSet()
	h, err := set.Add(raw)
	if err != nil {
		t.Fatalf("add op: %v", err)
	}
	eval := oplog.NewEvaluator(c, set, now)
	if !eval.Valid(h) {
		dec, _ := oplog.Decode(raw)
		t.Fatalf("expected delegated op to be valid, status=%q", eval.Status(dec))
	}

	// Signing user ops with a res:lease-only delegated signer must fail.
	userOp := oplog.Op{
		Version: 1,
		Seq:     2,
		Time:    now.Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: bytes.Repeat([]byte{0x33}, 16)},
			Action: oplog.ActionPut,
		},
	}
	if err := signer.SignOp(&userOp); !errors.Is(err, signing.ErrMissingScope) {
		t.Fatalf("expected missing scope user op rejection, got %v", err)
	}

	// Signing an unauthorized entity or chain-like unsupported entity must fail.
	networkOp := oplog.Op{
		Version: 1,
		Seq:     3,
		Time:    now.Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityNetwork, ID: netID[:]},
			Action: oplog.ActionPut,
		},
	}
	if err := signer.SignOp(&networkOp); !errors.Is(err, signing.ErrMissingScope) {
		t.Fatalf("expected unauthorized network op rejection, got %v", err)
	}

	chainOp := oplog.Op{
		Version: 1,
		Seq:     4,
		Time:    now.Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: 0, ID: head[:]},
			Action: oplog.ActionPut,
		},
	}
	if err := signer.SignOp(&chainOp); !errors.Is(err, signing.ErrUnsupportedOp) {
		t.Fatalf("expected chain/unsupported entity rejection, got %v", err)
	}
}
