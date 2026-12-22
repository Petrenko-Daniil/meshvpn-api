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
		Time:      uint64(time.Now().UTC().Unix()),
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

// TestDelegatedSigningEndToEnd builds a chain.State with a root key and a
// delegated RoleAdmin key, signs an oplog operation with the delegated key,
// verifies it via oplog.Evaluator, and checks that chain/unauthorized
// operations are rejected.
func TestDelegatedSigningEndToEnd(t *testing.T) {
	root, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{0x01}, meshcrypto.SeedSize))
	if err != nil {
		t.Fatalf("root key: %v", err)
	}
	delegated, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{0x02}, meshcrypto.SeedSize))
	if err != nil {
		t.Fatalf("delegated key: %v", err)
	}
	rootPub := root.Public()
	delPub := delegated.Public()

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
			Role:   chain.RoleAdmin,
			Weight: 10,
			Scopes: []string{"users:write"},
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
	head, _ := c.Head()
	st, ok := c.State(head)
	if !ok {
		t.Fatal("missing chain state at head")
	}

	if _, err := signing.NewDelegatedSigner(st, netID, head, root, 1); !errors.Is(err, signing.ErrForbiddenRole) {
		t.Fatalf("expected root key to be rejected, got %v", err)
	}

	signer, err := signing.NewDelegatedSigner(st, netID, head, delegated, 1)
	if err != nil {
		t.Fatalf("new delegated signer: %v", err)
	}
	now := hlc.New(1_700_000_000_000, 0)
	displayName, err := cbor.Marshal("demo-user")
	if err != nil {
		t.Fatalf("marshal display name: %v", err)
	}

	op := oplog.Op{
		Version: 1,
		Seq:     1,
		Time:    now.Uint64(),
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: bytes.Repeat([]byte{0x33}, 16)},
			Action: oplog.ActionPut,
			Fields: map[uint64]cbor.RawMessage{
				oplog.UserDisplayName: displayName,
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

	// Signing an unauthorized entity or chain-like unsupported entity must fail.
	networkOp := oplog.Op{
		Version: 1,
		Seq:     2,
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
		Seq:     3,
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
