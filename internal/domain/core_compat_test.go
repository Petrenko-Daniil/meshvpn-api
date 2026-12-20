package domain_test

import (
	"crypto/rand"
	"crypto/sha256"
	"testing"
	"time"

	meshcrypto "meshvpn.local/core/crypto"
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
