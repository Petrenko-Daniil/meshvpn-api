package controlplane_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/signing"
	"meshvpn.local/core/chain"
	meshcrypto "meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }

func newUsersChainFixture(t *testing.T) (
	c *chain.Chain,
	aums [][]byte,
	netID, head chain.Hash,
	st *chain.State,
	webKey, adminUsersKey meshcrypto.PrivateKey,
	now hlc.Timestamp,
) {
	t.Helper()
	root := testKey(t, 41)
	webKey = testKey(t, 42)
	adminUsersKey = testKey(t, 43)
	now = hlc.New(1_700_000_000_000, 0)

	c = chain.New()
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
		aums = append(aums, raw)
		h, err := a.Hash()
		if err != nil {
			t.Fatalf("hash AUM: %v", err)
		}
		prev = h
		return h
	}

	netID = add(&chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     keyDef(root, chain.RoleRoot, 100, chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "users-test-net", ChainThreshold: 100},
		Created: 1,
	})
	add(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     keyDef(webKey, chain.RoleService, 0, "res:lease", "users:create"),
		Created: 2,
	})
	head = add(&chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Key:     keyDef(adminUsersKey, chain.RoleAdmin, 10, "users:write"),
		Created: 3,
	})
	var ok bool
	st, ok = c.State(head)
	if !ok {
		t.Fatal("missing chain state")
	}
	return c, aums, netID, head, st, webKey, adminUsersKey, now
}

func TestSignUserAndDeviceWithUsersCreateServiceKey(t *testing.T) {
	c, aums, netID, head, st, webKey, _, now := newUsersChainFixture(t)

	del, err := signing.NewDelegatedSigner(st, netID, head, webKey, 1)
	if err != nil {
		t.Fatalf("NewDelegatedSigner webKey: %v", err)
	}
	s, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	kid := s.KeyID()

	userNonce := bytes.Repeat([]byte{0x11}, 16)
	userID := oplog.CreatorID(oplog.LabelUserID, kid[:], userNonce)
	devNonce := bytes.Repeat([]byte{0x22}, 16)
	devID := oplog.CreatorID(oplog.LabelDeviceID, kid[:], devNonce)

	// 0. A users:create-only key may not set or clear User groups or tags (spec/oplog README §5).
	for _, tc := range []struct {
		name string
		put  controlplane.UserPut
	}{
		{"set groups", controlplane.UserPut{UserID: userID, SetGroups: true, Groups: [][]byte{bytes.Repeat([]byte{0x01}, 16)}, CreatorKey: kid[:], IDNonce: userNonce, Time: now.Uint64()}},
		{"clear groups", controlplane.UserPut{UserID: userID, SetGroups: true, Groups: [][]byte{}, CreatorKey: kid[:], IDNonce: userNonce, Time: now.Uint64()}},
		{"set tags", controlplane.UserPut{UserID: userID, SetTags: true, Tags: []string{"env:prod"}, CreatorKey: kid[:], IDNonce: userNonce, Time: now.Uint64()}},
		{"clear tags", controlplane.UserPut{UserID: userID, SetTags: true, Tags: []string{}, CreatorKey: kid[:], IDNonce: userNonce, Time: now.Uint64()}},
	} {
		t.Run("reject "+tc.name, func(t *testing.T) {
			if _, _, err := s.SignUserPut(tc.put); !errors.Is(err, signing.ErrMissingScope) {
				t.Fatalf("users:create %s: got %v, want ErrMissingScope", tc.name, err)
			}
		})
	}
	if s.LastSeq() != 0 {
		t.Fatalf("cursor advanced after rejected user field ops: seq=%d", s.LastSeq())
	}

	// 1. Create user without groups or tags.
	op1, h1, err := s.SignUserPut(controlplane.UserPut{
		UserID:      userID,
		DisplayName: strPtr("alice"),
		Status:      controlplane.UserStatusActive,
		CredGen:     uint64Ptr(0),
		CreatorKey:  kid[:],
		IDNonce:     userNonce,
		Time:        now.Uint64(),
	})
	if err != nil {
		t.Fatalf("SignUserPut create: %v", err)
	}

	// 2. Suspend self-created user (re-Put repeating creator_key and id_nonce).
	op2, h2, err := s.SignUserPut(controlplane.UserPut{
		UserID:     userID,
		Status:     controlplane.UserStatusSuspended,
		CreatorKey: kid[:],
		IDNonce:    userNonce,
		Deps:       []oplog.Hash{h1},
		Time:       now.Uint64() + 1,
	})
	if err != nil {
		t.Fatalf("SignUserPut suspend: %v", err)
	}

	// 3. Create native device linked via Deps to the user's creation Put.
	op3, h3, err := s.SignDevicePut(controlplane.DevicePut{
		DeviceID:   devID,
		UserID:     userID,
		BoxKey:     bytes.Repeat([]byte{0x55}, 32),
		Kind:       controlplane.DeviceKindLinux,
		Label:      strPtr("laptop"),
		Slot:       uint64Ptr(0),
		SlotGen:    uint64Ptr(0),
		Manual:     boolPtr(false),
		CreatorKey: kid[:],
		IDNonce:    devNonce,
		Deps:       []oplog.Hash{h1},
		Time:       now.Uint64() + 2,
	})
	if err != nil {
		t.Fatalf("SignDevicePut: %v", err)
	}
	if op3.Seq != 3 || !bytes.Equal(op3.PrevByAuthor, h2[:]) || s.PrevOpHash() != h3 {
		t.Fatalf("unexpected chain linkage: seq=%d prev=%x want=%x", op3.Seq, op3.PrevByAuthor, h2)
	}

	// 4. Tombstone/Revoke must fail with signing.ErrMissingScope on users:create key.
	if _, _, err := s.SignUserTombstone(controlplane.UserTombstone{UserID: userID, Time: now.Uint64() + 3}); !errors.Is(err, signing.ErrMissingScope) {
		t.Fatalf("users:create user tombstone: got %v, want ErrMissingScope", err)
	}
	if _, _, err := s.SignDeviceTombstone(controlplane.DeviceTombstone{DeviceID: devID, Time: now.Uint64() + 3}); !errors.Is(err, signing.ErrMissingScope) {
		t.Fatalf("users:create device tombstone: got %v, want ErrMissingScope", err)
	}
	if _, _, err := s.SignDeviceRevoke(controlplane.DeviceRevoke{DeviceID: devID, Time: now.Uint64() + 3}); !errors.Is(err, signing.ErrMissingScope) {
		t.Fatalf("users:create device revoke: got %v, want ErrMissingScope", err)
	}
	if s.LastSeq() != 3 {
		t.Fatalf("cursor advanced after rejected ops: seq=%d", s.LastSeq())
	}

	// Verify acceptance by core/oplog.Evaluator and core/sync.Authority.
	set := oplog.NewSet()
	store := sync.NewMemStore()
	if _, err := store.AddAUMsAtomic(aums); err != nil {
		t.Fatal(err)
	}
	auth := sync.NewAuthority(sync.AuthorityConfig{
		NetworkID:   netID,
		AuthorityID: [32]byte{0x09},
		Store:       store,
		Clock:       fixedClock(now.Physical()),
	})
	caller := sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}
	for _, op := range []*oplog.Op{op1, op2, op3} {
		raw, err := op.Encode()
		if err != nil {
			t.Fatal(err)
		}
		h, err := set.Add(raw)
		if err != nil {
			t.Fatal(err)
		}
		ev := oplog.NewEvaluator(c, set, hlc.FromUint64(now.Uint64()+10))
		if got := ev.Status(op); got != oplog.StatusOK || !ev.Valid(h) {
			t.Fatalf("seq %d oplog status=%q valid=%v", op.Seq, got, ev.Valid(h))
		}
		resp, err := auth.SubmitOp(caller, &sync.SubmitOpRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: netID[:],
			Op:        raw,
		})
		if err != nil || resp.Status != sync.SubmitAccepted {
			t.Fatalf("authority submit seq %d: status=%+v err=%v", op.Seq, resp, err)
		}
	}
}

func TestSignUserAndDeviceRevokeWithDelegatedAdminKey(t *testing.T) {
	c, aums, netID, head, st, _, adminUsersKey, now := newUsersChainFixture(t)

	del, err := signing.NewDelegatedSigner(st, netID, head, adminUsersKey, 1)
	if err != nil {
		t.Fatalf("NewDelegatedSigner adminUsersKey: %v", err)
	}
	s, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	kid := s.KeyID()

	userID := bytes.Repeat([]byte{0x71}, 16)
	dev1 := bytes.Repeat([]byte{0x72}, 16)
	dev2 := bytes.Repeat([]byte{0x73}, 16)

	op1, h1, err := s.SignUserPut(controlplane.UserPut{
		UserID:      userID,
		DisplayName: strPtr("bob"),
		Status:      controlplane.UserStatusActive,
		CredGen:     uint64Ptr(1),
		CredGrace:   uint64Ptr(3600),
		Time:        now.Uint64(),
	})
	if err != nil {
		t.Fatal(err)
	}
	op2, h2, err := s.SignDevicePut(controlplane.DevicePut{
		DeviceID: dev1,
		UserID:   userID,
		Kind:     controlplane.DeviceKindAndroid,
		Label:    strPtr("phone"),
		Slot:     uint64Ptr(0),
		SlotGen:  uint64Ptr(0),
		Manual:   boolPtr(true),
		Time:     now.Uint64() + 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	op3, h3, err := s.SignDevicePut(controlplane.DevicePut{
		DeviceID: dev2,
		UserID:   userID,
		BoxKey:   bytes.Repeat([]byte{0x88}, 32),
		Kind:     controlplane.DeviceKindWindows,
		Label:    strPtr("pc"),
		Slot:     uint64Ptr(1),
		SlotGen:  uint64Ptr(0),
		Time:     now.Uint64() + 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	op4, _, err := s.SignDeviceRevoke(controlplane.DeviceRevoke{
		DeviceID: dev1,
		Deps:     []oplog.Hash{h2},
		Time:     now.Uint64() + 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	op5, _, err := s.SignDeviceTombstone(controlplane.DeviceTombstone{
		DeviceID: dev2,
		Deps:     []oplog.Hash{h3},
		Time:     now.Uint64() + 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	op6, _, err := s.SignUserTombstone(controlplane.UserTombstone{
		UserID: userID,
		Deps:   []oplog.Hash{h1},
		Time:   now.Uint64() + 5,
	})
	if err != nil {
		t.Fatal(err)
	}

	set := oplog.NewSet()
	store := sync.NewMemStore()
	if _, err := store.AddAUMsAtomic(aums); err != nil {
		t.Fatal(err)
	}
	auth := sync.NewAuthority(sync.AuthorityConfig{
		NetworkID:   netID,
		AuthorityID: [32]byte{0x0a},
		Store:       store,
		Clock:       fixedClock(now.Physical()),
	})
	caller := sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}
	for _, op := range []*oplog.Op{op1, op2, op3, op4, op5, op6} {
		raw, err := op.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := set.Add(raw); err != nil {
			t.Fatal(err)
		}
		resp, err := auth.SubmitOp(caller, &sync.SubmitOpRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: netID[:],
			Op:        raw,
		})
		if err != nil || resp.Status != sync.SubmitAccepted {
			t.Fatalf("authority submit seq %d: status=%+v err=%v", op.Seq, resp, err)
		}
	}

	ev := oplog.NewEvaluator(c, set, hlc.FromUint64(now.Uint64()+20))
	oplogState := ev.State()
	if !oplogState.Revoked[oplog.EntityKey{Type: oplog.EntityDevice, ID: string(dev1)}] {
		t.Fatal("expected dev1 to be permanently revoked in oplog state")
	}
	if _, exists := oplogState.Entities[oplog.EntityKey{Type: oplog.EntityDevice, ID: string(dev2)}]; exists {
		t.Fatal("expected dev2 to be tombstoned out of oplog state")
	}
	if _, exists := oplogState.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: string(userID)}]; exists {
		t.Fatal("expected user to be tombstoned out of oplog state")
	}
}

func TestBuildUserAndDeviceValidationErrors(t *testing.T) {
	now := uint64(1000)
	uid := bytes.Repeat([]byte{0x01}, 16)
	did := bytes.Repeat([]byte{0x02}, 16)
	kid := bytes.Repeat([]byte{0x03}, 32)
	nonce := bytes.Repeat([]byte{0x04}, 16)

	if _, err := controlplane.BuildUserPutOp(controlplane.UserPut{UserID: uid, Time: now}); !errors.Is(err, controlplane.ErrInvalidUser) {
		t.Fatalf("empty user put: got %v", err)
	}
	if _, err := controlplane.BuildUserPutOp(controlplane.UserPut{UserID: uid, CredGrace: uint64Ptr(60), Time: now}); !errors.Is(err, controlplane.ErrInvalidUser) {
		t.Fatalf("cred_grace without cred_gen: got %v", err)
	}
	if _, err := controlplane.BuildUserPutOp(controlplane.UserPut{UserID: uid, Status: 3, Time: now}); !errors.Is(err, controlplane.ErrInvalidUser) {
		t.Fatalf("invalid status: got %v", err)
	}
	if _, err := controlplane.BuildUserPutOp(controlplane.UserPut{UserID: uid, SetTags: true, Tags: []string{"UPPER"}, Time: now}); !errors.Is(err, controlplane.ErrInvalidUser) {
		t.Fatalf("invalid tag: got %v", err)
	}
	if _, err := controlplane.BuildUserPutOp(controlplane.UserPut{UserID: uid, DisplayName: strPtr("a"), CreatorKey: kid, IDNonce: nonce, Time: now}); !errors.Is(err, controlplane.ErrInvalidUser) {
		t.Fatalf("mismatched creator_id: got %v", err)
	}

	if _, err := controlplane.BuildDevicePutOp(controlplane.DevicePut{DeviceID: did, Time: now}); !errors.Is(err, controlplane.ErrInvalidDevice) {
		t.Fatalf("empty device put: got %v", err)
	}
	if _, err := controlplane.BuildDevicePutOp(controlplane.DevicePut{DeviceID: did, Manual: boolPtr(true), BoxKey: bytes.Repeat([]byte{1}, 32), Time: now}); !errors.Is(err, controlplane.ErrInvalidDevice) {
		t.Fatalf("manual with box_key: got %v", err)
	}
	if _, err := controlplane.BuildDevicePutOp(controlplane.DevicePut{DeviceID: did, SlotGrace: uint64Ptr(60), Time: now}); !errors.Is(err, controlplane.ErrInvalidDevice) {
		t.Fatalf("slot_grace without slot_gen: got %v", err)
	}
	if _, err := controlplane.BuildDevicePutOp(controlplane.DevicePut{DeviceID: did, Kind: 9, Time: now}); !errors.Is(err, controlplane.ErrInvalidDevice) {
		t.Fatalf("invalid kind: got %v", err)
	}
}
