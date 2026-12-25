package dbstore_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	"meshvpn.local/admin-api/database/migrations"
	"meshvpn.local/admin-api/internal/adapter/dbstore"
	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/signing"
	"meshvpn.local/admin-api/internal/domain/users"
	"meshvpn.local/admin-api/internal/testenv"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	meshcrypto "meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

type fixedSyncClock int64

func (c fixedSyncClock) Now() int64                        { return int64(c) }
func (c fixedSyncClock) AfterFunc(int64, func()) env.Timer { return noopTimer{} }

type noopTimer struct{}

func (noopTimer) Stop() bool { return false }

type dbTestAuthority struct {
	t         *testing.T
	netID     chain.Hash
	netHex    string
	head      chain.Hash
	chain     *chain.Chain
	authority *sync.Authority
	store     *sync.MemStore
	rootKey   meshcrypto.PrivateKey
	rootKID   chain.KeyID
	adminKey  meshcrypto.PrivateKey
	adminDel  *signing.DelegatedSigner
	now       time.Time

	mu      gosync.Mutex
	rootSeq uint64
	prev    oplog.Hash
	set     *oplog.Set
}

func newDBTestAuthority(t *testing.T, now time.Time) *dbTestAuthority {
	t.Helper()
	rootKey, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, meshcrypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	adminKey, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{0x22}, meshcrypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	nowHLC := hlc.New(now.UnixMilli(), 0)
	keyDef := func(k meshcrypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}
	}
	c := chain.New()
	genesis := &chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     keyDef(rootKey, chain.RoleRoot, 100, chain.ScopeChain, "users:write"),
		Params:  &chain.Params{NetworkName: "users-dbstore-net", ChainThreshold: 100},
		Created: nowHLC.Uint64(),
	}
	if err := genesis.Sign(rootKey); err != nil {
		t.Fatal(err)
	}
	gRaw, err := genesis.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Add(gRaw); err != nil {
		t.Fatal(err)
	}
	netID, err := genesis.Hash()
	if err != nil {
		t.Fatal(err)
	}
	addKey := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    netID[:],
		Key:     keyDef(adminKey, chain.RoleAdmin, 10, "users:write"),
		Created: nowHLC.Uint64() + 1,
	}
	if err := addKey.Sign(rootKey); err != nil {
		t.Fatal(err)
	}
	aRaw, err := addKey.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Add(aRaw); err != nil {
		t.Fatal(err)
	}
	head, err := addKey.Hash()
	if err != nil {
		t.Fatal(err)
	}
	st, ok := c.State(head)
	if !ok {
		t.Fatal("missing chain state")
	}
	adminDel, err := signing.NewDelegatedSigner(st, netID, head, adminKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	authStore := sync.NewMemStore()
	if _, err := authStore.AddAUMsAtomic([][]byte{gRaw, aRaw}); err != nil {
		t.Fatal(err)
	}
	authority := sync.NewAuthority(sync.AuthorityConfig{
		NetworkID:   netID,
		AuthorityID: [32]byte{0x07},
		Store:       authStore,
		Clock:       fixedSyncClock(now.UnixMilli() + 60_000),
	})
	rootPub := rootKey.Public()
	return &dbTestAuthority{
		t:         t,
		netID:     netID,
		netHex:    hex.EncodeToString(netID[:]),
		head:      head,
		chain:     c,
		authority: authority,
		store:     authStore,
		rootKey:   rootKey,
		rootKID:   chain.KeyIDOf(chain.KeyTypeEd25519, rootPub[:]),
		adminKey:  adminKey,
		adminDel:  adminDel,
		now:       now,
		set:       oplog.NewSet(),
	}
}

func (a *dbTestAuthority) submitRootOp(op oplog.Op) oplog.Hash {
	a.t.Helper()
	a.mu.Lock()
	a.rootSeq++
	op.Version = 1
	op.Network = bytes.Clone(a.netID[:])
	op.Author = oplog.SignerID{Key: bytes.Clone(a.rootKID[:]), Incarnation: 1}
	op.Seq = a.rootSeq
	if a.rootSeq > 1 {
		op.PrevByAuthor = bytes.Clone(a.prev[:])
	}
	op.TrustHead = bytes.Clone(a.head[:])
	if err := op.Sign(a.rootKey); err != nil {
		a.mu.Unlock()
		a.t.Fatal(err)
	}
	oh, err := op.Hash()
	if err != nil {
		a.mu.Unlock()
		a.t.Fatal(err)
	}
	a.prev = oh
	a.mu.Unlock()
	raw, err := op.Encode()
	if err != nil {
		a.t.Fatal(err)
	}
	if _, _, err := a.store.PutOp(raw); err != nil {
		a.t.Fatal(err)
	}
	return oh
}

func (a *dbTestAuthority) snapshot() *controlplane.OplogSnapshot {
	a.t.Helper()
	set := oplog.NewSet()
	for _, oh := range a.store.OpHashes() {
		copies, ok := a.store.GetOps(oh)
		if !ok {
			continue
		}
		for _, raw := range copies {
			if _, err := set.Add(raw); err != nil {
				a.t.Fatal(err)
			}
		}
	}
	dig, err := a.store.OpsDigest()
	if err != nil {
		a.t.Fatal(err)
	}
	frontiers, err := a.store.AuthorFrontiers()
	if err != nil {
		a.t.Fatal(err)
	}
	return &controlplane.OplogSnapshot{
		NetworkID: a.netID,
		Chain:     a.chain,
		ChainHead: a.head,
		OpsDigest: bytes.Clone(dig[:]),
		OpCount:   a.store.OpCount(),
		Authors:   frontiers,
		Set:       set,
	}
}

func (a *dbTestAuthority) eval(t *testing.T, evalNow time.Time) (*oplog.State, *compile.State) {
	t.Helper()
	snap := a.snapshot()
	ev := oplog.NewEvaluator(snap.Chain, snap.Set, hlc.New(evalNow.UnixMilli(), 0))
	ost := ev.State()
	cst, err := compile.FromOplog(ost, compile.MetaFromOplog(ost))
	if err != nil {
		t.Fatalf("compile.FromOplog: %v", err)
	}
	return ost, cst
}

type dbAuthClient struct {
	auth   *dbTestAuthority
	caller sync.Caller
}

func (c *dbAuthClient) SubmitOp(_ context.Context, req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
	return c.auth.authority.SubmitOp(c.caller, req)
}
func (c *dbAuthClient) SyncDigest(_ context.Context, req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
	return c.auth.authority.SyncDigest(c.caller, req)
}
func (c *dbAuthClient) SyncOps(_ context.Context, req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
	return c.auth.authority.SyncOps(c.caller, req)
}

func (a *dbTestAuthority) makeSubmitter(ctx context.Context, t *testing.T) *controlplane.Submitter {
	t.Helper()
	kid := a.adminDel.KeyID()
	st, err := (dbstore.SignerStore{}).GetSigner(ctx, a.netHex)
	if errors.Is(err, domain.ErrNotFound) {
		st = controlplane.SignerState{
			NetworkID:           a.netHex,
			KeyID:               hex.EncodeToString(kid[:]),
			KeyRole:             "admin",
			Incarnation:         1,
			EncryptedPrivateKey: make([]byte, 61),
		}
		if err := (dbstore.SignerStore{}).SaveSigner(ctx, st); err != nil {
			t.Fatal(err)
		}
	} else if err != nil {
		t.Fatal(err)
	}
	var prev oplog.Hash
	if st.LastSeq > 0 {
		b, err := hex.DecodeString(st.PrevOpHash)
		if err != nil {
			t.Fatal(err)
		}
		copy(prev[:], b)
	}
	signer, err := controlplane.NewSigner(a.adminDel, st.LastSeq, prev)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := controlplane.NewSubmitter(signer, dbstore.SignerStore{}, &dbAuthClient{
		auth:   a,
		caller: sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])},
	}, fixedDomainClock(a.now))
	if err != nil {
		t.Fatal(err)
	}
	return sub
}

func seedUsersNetwork(ctx context.Context, t *testing.T, netID string, now time.Time) {
	t.Helper()
	if err := db.Table("networks").Insert(ctx, db.Values{
		"id":             netID,
		"name":           "users-shared-net",
		"authority_node": "192.0.2.10:8443",
		"peers_count":    1,
		"region":         "eu-central",
		"created_at":     now,
		"updated_at":     now,
	}); err != nil {
		t.Fatal(err)
	}
}

type deterministicSeqReader struct {
	mu gosync.Mutex
	b  byte
}

func (r *deterministicSeqReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.b++
	for i := range p {
		p[i] = r.b
	}
	return len(p), nil
}

func TestUsersStoreApplyProjectionIdempotentAndSlotReservations(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{
		Drivers:    testenv.Drivers(),
		Migrations: migrations.All,
	}, laraveltest.Env(testenv.AppEnv(nil)), laraveltest.RefreshDatabase)

	ctx := client.Context()
	now := time.Unix(1_700_000_000, 0).UTC()
	auth := newDBTestAuthority(t, now)
	seedUsersNetwork(ctx, t, auth.netHex, now)

	store := dbstore.UsersStore{}

	// Build two users and two devices via out-of-band root ops.
	u1 := bytes.Repeat([]byte{0x11}, 16)
	u2 := bytes.Repeat([]byte{0x22}, 16)
	u1Hex := hex.EncodeToString(u1)
	u2Hex := hex.EncodeToString(u2)
	aliceName := "alice"
	bobName := "bob"
	putU1, _ := controlplane.BuildUserPutOp(controlplane.UserPut{
		UserID:      u1,
		DisplayName: &aliceName,
		Status:      controlplane.UserStatusActive,
		SetTags:     true,
		Tags:        []string{"team:core"},
		Time:        hlc.New(now.UnixMilli()+10, 0).Uint64(),
	})
	putU2, _ := controlplane.BuildUserPutOp(controlplane.UserPut{
		UserID:      u2,
		DisplayName: &bobName,
		Status:      controlplane.UserStatusSuspended,
		Time:        hlc.New(now.UnixMilli()+11, 0).Uint64(),
	})
	auth.submitRootOp(putU1)
	auth.submitRootOp(putU2)

	d0 := bytes.Repeat([]byte{0xd0}, 16)
	d1 := bytes.Repeat([]byte{0xd1}, 16)
	d0Hex := hex.EncodeToString(d0)
	d1Hex := hex.EncodeToString(d1)
	bk := bytes.Repeat([]byte{0xbb}, 32)
	label0 := "laptop"
	label1 := "phone"
	s0, s1, sg := uint64(0), uint64(1), uint64(0)
	manTrue, manFalse := true, false
	putD0, _ := controlplane.BuildDevicePutOp(controlplane.DevicePut{
		DeviceID: d0, UserID: u1, BoxKey: bk, Kind: controlplane.DeviceKindLinux, Label: &label0, Slot: &s0, SlotGen: &sg, Manual: &manFalse,
		Time: hlc.New(now.UnixMilli()+20, 0).Uint64(),
	})
	putD1, _ := controlplane.BuildDevicePutOp(controlplane.DevicePut{
		DeviceID: d1, UserID: u1, Kind: controlplane.DeviceKindAndroid, Label: &label1, Slot: &s1, SlotGen: &sg, Manual: &manTrue,
		Time: hlc.New(now.UnixMilli()+21, 0).Uint64(),
	})
	auth.submitRootOp(putD0)
	auth.submitRootOp(putD1)

	proj, err := users.EvaluateProjection(auth.snapshot(), now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ApplyProjection(ctx, auth.netHex, proj); err != nil {
		t.Fatalf("first ApplyProjection: %v", err)
	}
	// Idempotent second apply.
	if err := store.ApplyProjection(ctx, auth.netHex, proj); err != nil {
		t.Fatalf("second ApplyProjection: %v", err)
	}

	allUsers, err := store.ListUsers(ctx, auth.netHex, "")
	if err != nil || len(allUsers) != 2 {
		t.Fatalf("ListUsers: len=%d err=%v", len(allUsers), err)
	}
	suspended, err := store.ListUsers(ctx, auth.netHex, users.UserStatusSuspended)
	if err != nil || len(suspended) != 1 || suspended[0].ID != u2Hex {
		t.Fatalf("ListUsers suspended: %+v err=%v", suspended, err)
	}
	devs, err := store.ListDevices(ctx, auth.netHex, u1Hex)
	if err != nil || len(devs) != 2 || devs[0].Slot != 0 || devs[1].Slot != 1 {
		t.Fatalf("ListDevices: %+v err=%v", devs, err)
	}

	// Swap slots of d0 and d1 in the oplog; ApplyProjection handles UNIQUE(network_id, user_id, slot) cleanly.
	swapD0, _ := controlplane.BuildDevicePutOp(controlplane.DevicePut{
		DeviceID: d0, Slot: &s1, Time: hlc.New(now.UnixMilli()+30, 0).Uint64(),
	})
	swapD1, _ := controlplane.BuildDevicePutOp(controlplane.DevicePut{
		DeviceID: d1, Slot: &s0, Time: hlc.New(now.UnixMilli()+31, 0).Uint64(),
	})
	auth.submitRootOp(swapD0)
	auth.submitRootOp(swapD1)
	projSwap, err := users.EvaluateProjection(auth.snapshot(), now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ApplyProjection(ctx, auth.netHex, projSwap); err != nil {
		t.Fatalf("ApplyProjection after slot swap: %v", err)
	}
	gotD0, _ := store.GetDevice(ctx, auth.netHex, d0Hex)
	gotD1, _ := store.GetDevice(ctx, auth.netHex, d1Hex)
	if gotD0.Slot != 1 || gotD1.Slot != 0 {
		t.Fatalf("expected swapped slots d0=1 d1=0, got d0=%d d1=%d", gotD0.Slot, gotD1.Slot)
	}

	// Reserve slot 2 on u1 (for pending device d2) and slot 0 on u2 (for pending device d3).
	r2, err := store.ReserveDeviceSlot(ctx, auth.netHex, u1Hex, "d2222222222222222222222222222222", now.UnixMilli()+40)
	if err != nil || r2.Slot != 2 {
		t.Fatalf("ReserveDeviceSlot u1: %+v err=%v", r2, err)
	}
	r3, err := store.ReserveDeviceSlot(ctx, auth.netHex, u2Hex, "d3333333333333333333333333333333", now.UnixMilli()+41)
	if err != nil || r3.Slot != 0 {
		t.Fatalf("ReserveDeviceSlot u2: %+v err=%v", r3, err)
	}

	// Revoking u2 clears u2's reservation while leaving u1's unrelated in-flight reservation intact.
	tombU2, _ := controlplane.BuildUserTombstoneOp(controlplane.UserTombstone{
		UserID: u2, Time: hlc.New(now.UnixMilli()+50, 0).Uint64(),
	})
	auth.submitRootOp(tombU2)
	projRev, err := users.EvaluateProjection(auth.snapshot(), now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ApplyProjection(ctx, auth.netHex, projRev); err != nil {
		t.Fatalf("ApplyProjection after u2 revoke: %v", err)
	}
	if _, err := store.ReserveDeviceSlot(ctx, auth.netHex, u2Hex, "d4444444444444444444444444444444", now.UnixMilli()+51); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("ReserveDeviceSlot on revoked user: got %v, want ErrConflict", err)
	}
	// Next reservation on u1 must still skip r2's slot 2 and allocate slot 3.
	rNext, err := store.ReserveDeviceSlot(ctx, auth.netHex, u1Hex, "d5555555555555555555555555555555", now.UnixMilli()+52)
	if err != nil || rNext.Slot != 3 {
		t.Fatalf("expected u1 reservation at slot 2 still preserved so next is 3, got %+v err=%v", rNext, err)
	}
}

func TestUsersEndToEndSharedSQLiteConvergenceAndClockSkew(t *testing.T) {
	dbURL, _ := testenv.NewIsolatedDB(t, "users_proj")
	ctxA, _ := openSharedDBInstance(t, dbURL, true)
	ctxB, _ := openSharedDBInstance(t, dbURL, false)

	now := time.Unix(1_700_000_000, 0).UTC()
	auth := newDBTestAuthority(t, now)
	seedUsersNetwork(ctxA, t, auth.netHex, now)

	subA := auth.makeSubmitter(ctxA, t)
	subB := auth.makeSubmitter(ctxB, t)

	policy := authz.NewDefaultPolicy()
	owner := &authz.Subject{
		OperatorID:   1,
		Handle:       "owner",
		GlobalRole:   authz.RoleOwner,
		NetworkRoles: map[string]authz.Role{auth.netHex: authz.RoleOwner},
	}

	svcA := users.NewService(dbstore.UsersStore{}, nil, func(context.Context, string) (users.Submitter, error) { return subA, nil }, policy, fixedDomainClock(now), &deterministicSeqReader{b: 1})
	// svcB starts after a restart with a wall clock skewed 60s behind.
	svcB := users.NewService(dbstore.UsersStore{}, nil, func(context.Context, string) (users.Submitter, error) { return subB, nil }, policy, fixedDomainClock(now.Add(-60*time.Second)), &deterministicSeqReader{b: 50})

	// Create alice via svcA, then update via svcB (clock skewed backward!).
	// Monotonic HLC advancement from the projected oplog ensures svcB wins LWW.
	alice, err := svcA.CreateUser(ctxA, owner, auth.netHex, users.CreateUserInput{DisplayName: "alice"}, "192.0.2.1")
	if err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}
	renamed := "alice-after-skewed-restart"
	updated, err := svcB.UpdateUser(ctxB, owner, auth.netHex, alice.ID, users.UpdateUserInput{DisplayName: &renamed}, "192.0.2.2")
	if err != nil {
		t.Fatalf("UpdateUser across skewed restart: %v", err)
	}
	if updated.DisplayName != renamed || updated.OpTime <= alice.OpTime {
		t.Fatalf("expected skewed-restart update to win with higher op_time: alice=%+v updated=%+v", alice, updated)
	}

	// Revoke via svcB (still skewed backward), verify oplog & DB agree.
	if err := svcB.RevokeUser(ctxB, owner, auth.netHex, alice.ID, "192.0.2.2"); err != nil {
		t.Fatalf("RevokeUser across skewed restart: %v", err)
	}
	storedAlice, err := (dbstore.UsersStore{}).GetUser(ctxA, auth.netHex, alice.ID)
	if err != nil || !storedAlice.Revoked {
		t.Fatalf("expected alice revoked in shared DB: %+v err=%v", storedAlice, err)
	}
	_, cst := auth.eval(t, now.Add(5*time.Second))
	if len(cst.Users) != 0 {
		t.Fatalf("expected 0 compiled users after revoke, got %+v", cst.Users)
	}
}

func TestUsersStoreApplyProjectionRejectsReverseOrderAndUnrevoke(t *testing.T) {
	dbURL, _ := testenv.NewIsolatedDB(t, "users_wm")
	ctxA, _ := openSharedDBInstance(t, dbURL, true)
	ctxB, _ := openSharedDBInstance(t, dbURL, false)

	now := time.Unix(1_700_000_000, 0).UTC()
	auth := newDBTestAuthority(t, now)
	seedUsersNetwork(ctxA, t, auth.netHex, now)

	store := dbstore.UsersStore{}

	u1 := bytes.Repeat([]byte{0x41}, 16)
	u1Hex := hex.EncodeToString(u1)
	d1 := bytes.Repeat([]byte{0x42}, 16)
	d1Hex := hex.EncodeToString(d1)
	aliceName := "alice"
	devLabel := "laptop"
	bk := bytes.Repeat([]byte{0xab}, 32)
	s0, sg := uint64(0), uint64(0)
	manFalse := false

	putU1, err := controlplane.BuildUserPutOp(controlplane.UserPut{
		UserID:      u1,
		DisplayName: &aliceName,
		Status:      controlplane.UserStatusActive,
		Time:        hlc.New(now.UnixMilli()+10, 0).Uint64(),
	})
	if err != nil {
		t.Fatal(err)
	}
	auth.submitRootOp(putU1)

	putD1, err := controlplane.BuildDevicePutOp(controlplane.DevicePut{
		DeviceID: d1,
		UserID:   u1,
		BoxKey:   bk,
		Kind:     controlplane.DeviceKindLinux,
		Label:    &devLabel,
		Slot:     &s0,
		SlotGen:  &sg,
		Manual:   &manFalse,
		Time:     hlc.New(now.UnixMilli()+11, 0).Uint64(),
	})
	if err != nil {
		t.Fatal(err)
	}
	auth.submitRootOp(putD1)

	// Capture stale snapshot A while user and device are active.
	projActive, err := users.EvaluateProjection(auth.snapshot(), now.Add(time.Second))
	if err != nil {
		t.Fatalf("EvaluateProjection active: %v", err)
	}

	// Revoke device and tombstone user to produce newer snapshot B.
	revD1, err := controlplane.BuildDeviceRevokeOp(controlplane.DeviceRevoke{
		DeviceID: d1,
		Time:     hlc.New(now.UnixMilli()+20, 0).Uint64(),
	})
	if err != nil {
		t.Fatal(err)
	}
	auth.submitRootOp(revD1)

	tombU1, err := controlplane.BuildUserTombstoneOp(controlplane.UserTombstone{
		UserID: u1,
		Time:   hlc.New(now.UnixMilli()+21, 0).Uint64(),
	})
	if err != nil {
		t.Fatal(err)
	}
	auth.submitRootOp(tombU1)

	projRevoked, err := users.EvaluateProjection(auth.snapshot(), now.Add(2*time.Second))
	if err != nil {
		t.Fatalf("EvaluateProjection revoked: %v", err)
	}

	// Apply newer snapshot B on instance B, then apply stale snapshot A on instance A.
	if err := store.ApplyProjection(ctxB, auth.netHex, projRevoked); err != nil {
		t.Fatalf("ApplyProjection newer revoked snapshot: %v", err)
	}
	wmAfterRevoke, err := store.GetProjectionWatermark(ctxA, auth.netHex)
	if err != nil || wmAfterRevoke == nil {
		t.Fatalf("GetProjectionWatermark: wm=%v err=%v", wmAfterRevoke, err)
	}
	if wmAfterRevoke.OpCount != 4 {
		t.Fatalf("expected watermark op_count=4, got %d", wmAfterRevoke.OpCount)
	}

	err = store.ApplyProjection(ctxA, auth.netHex, projActive)
	if !errors.Is(err, users.ErrStaleProjection) || !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("reverse-order ApplyProjection: got %v, want ErrStaleProjection/ErrConflict", err)
	}

	gotU, err := store.GetUser(ctxA, auth.netHex, u1Hex)
	if err != nil || !gotU.Revoked {
		t.Fatalf("user must remain revoked after stale apply: %+v err=%v", gotU, err)
	}
	gotD, err := store.GetDevice(ctxA, auth.netHex, d1Hex)
	if err != nil || !gotD.Revoked {
		t.Fatalf("device must remain revoked after stale apply: %+v err=%v", gotD, err)
	}
	wmStill, err := store.GetProjectionWatermark(ctxA, auth.netHex)
	if err != nil || wmStill.OpCount != 4 || !bytes.Equal(wmStill.OpsDigest, wmAfterRevoke.OpsDigest) {
		t.Fatalf("watermark must not regress: got %+v want %+v err=%v", wmStill, wmAfterRevoke, err)
	}

	// Applying the newer projection again remains idempotent.
	if err := store.ApplyProjection(ctxA, auth.netHex, projRevoked); err != nil {
		t.Fatalf("idempotent re-apply of revoked projection: %v", err)
	}

	// Even a strict superset watermark that adds a higher-HLC Put after a
	// tombstone MUST NOT turn a revoked user row back to active.
	resurrectName := "alice-resurrected"
	resurrectPut, err := controlplane.BuildUserPutOp(controlplane.UserPut{
		UserID:      u1,
		DisplayName: &resurrectName,
		Status:      controlplane.UserStatusActive,
		Time:        hlc.New(now.UnixMilli()+30, 0).Uint64(),
	})
	if err != nil {
		t.Fatal(err)
	}
	auth.submitRootOp(resurrectPut)
	projResurrect, err := users.EvaluateProjection(auth.snapshot(), now.Add(3*time.Second))
	if err != nil {
		t.Fatalf("EvaluateProjection resurrect: %v", err)
	}
	if _, ok := projResurrect.ActiveUser(u1Hex); !ok {
		t.Fatal("expected evaluator to produce active user for post-tombstone Put fixture")
	}
	err = store.ApplyProjection(ctxB, auth.netHex, projResurrect)
	if !errors.Is(err, users.ErrStaleProjection) {
		t.Fatalf("unrevoke ApplyProjection: got %v, want ErrStaleProjection", err)
	}
	gotU, err = store.GetUser(ctxA, auth.netHex, u1Hex)
	if err != nil || !gotU.Revoked {
		t.Fatalf("revoked user must never turn back to active: %+v err=%v", gotU, err)
	}

	// A missing/zero watermark must fail closed.
	zeroProj := *projRevoked
	zeroProj.Watermark = controlplane.ProjectionWatermark{}
	if err := store.ApplyProjection(ctxA, auth.netHex, &zeroProj); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("empty watermark ApplyProjection: got %v, want ErrInvalidInput", err)
	}

	// A divergent backup-restore authority that lost ops from the watermark and
	// added new ops (even with higher OpCount and MaxSeq) must be rejected.
	altAuth := newDBTestAuthority(t, now)
	for i := range 6 {
		uid := bytes.Repeat([]byte{byte(0x80 + i)}, 16)
		name := "alt"
		op, err := controlplane.BuildUserPutOp(controlplane.UserPut{
			UserID:      uid,
			DisplayName: &name,
			Status:      controlplane.UserStatusActive,
			Time:        hlc.New(now.UnixMilli()+100+int64(i), 0).Uint64(),
		})
		if err != nil {
			t.Fatal(err)
		}
		altAuth.submitRootOp(op)
	}
	projAlt, err := users.EvaluateProjection(altAuth.snapshot(), now.Add(4*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	projAlt.NetworkID = auth.netHex
	err = store.ApplyProjection(ctxA, auth.netHex, projAlt)
	if !errors.Is(err, users.ErrStaleProjection) {
		t.Fatalf("divergent backup-restore ApplyProjection: got %v, want ErrStaleProjection", err)
	}
	gotU, err = store.GetUser(ctxA, auth.netHex, u1Hex)
	if err != nil || !gotU.Revoked {
		t.Fatalf("revoked user must remain after rejected divergent snapshot: %+v err=%v", gotU, err)
	}
}

func TestUsersStoreConcurrentReserveDeviceSlotAcrossInstances(t *testing.T) {
	dbURL, _ := testenv.NewIsolatedDB(t, "users_slot_conc")
	ctxA, _ := openSharedDBInstance(t, dbURL, true)
	ctxB, _ := openSharedDBInstance(t, dbURL, false)

	now := time.Unix(1_700_000_000, 0).UTC()
	auth := newDBTestAuthority(t, now)
	seedUsersNetwork(ctxA, t, auth.netHex, now)
	store := dbstore.UsersStore{}

	u1 := bytes.Repeat([]byte{0x51}, 16)
	u1Hex := hex.EncodeToString(u1)
	alice := "alice-conc"
	putU1, err := controlplane.BuildUserPutOp(controlplane.UserPut{
		UserID: u1, DisplayName: &alice, Status: controlplane.UserStatusActive,
		Time: hlc.New(now.UnixMilli()+10, 0).Uint64(),
	})
	if err != nil {
		t.Fatal(err)
	}
	auth.submitRootOp(putU1)
	proj1, err := users.EvaluateProjection(auth.snapshot(), now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ApplyProjection(ctxA, auth.netHex, proj1); err != nil {
		t.Fatal(err)
	}

	// Race 6 ReserveDeviceSlot calls across both DB pools concurrently.
	const workers = 6
	start := make(chan struct{})
	var wg gosync.WaitGroup
	slotsCh := make(chan uint64, workers)
	errsCh := make(chan error, workers)
	for i := range workers {
		wg.Add(1)
		ctx := ctxA
		if i%2 == 1 {
			ctx = ctxB
		}
		devID := fmt.Sprintf("dd%030x", i+1)
		go func() {
			defer wg.Done()
			<-start
			resv, err := store.ReserveDeviceSlot(ctx, auth.netHex, u1Hex, devID, now.UnixMilli()+int64(i))
			if err != nil {
				errsCh <- err
				return
			}
			slotsCh <- resv.Slot
		}()
	}
	close(start)
	wg.Wait()
	close(slotsCh)
	close(errsCh)
	for err := range errsCh {
		t.Fatalf("concurrent ReserveDeviceSlot failed: %v", err)
	}
	seen := make(map[uint64]bool, workers)
	for s := range slotsCh {
		if seen[s] {
			t.Fatalf("duplicate slot allocated: %d", s)
		}
		seen[s] = true
	}
	for want := range uint64(workers) {
		if !seen[want] {
			t.Fatalf("missing contiguous slot %d in %v", want, seen)
		}
	}

	// Race ReserveDeviceSlot against ApplyProjection (active user update) across
	// separate DB pools: ReserveDeviceSlot must never observe a transient
	// ErrNotFound from DELETE+INSERT replacement on PostgreSQL READ COMMITTED.
	aliceRenamed := "alice-conc-v2"
	updU1, err := controlplane.BuildUserPutOp(controlplane.UserPut{
		UserID: u1, DisplayName: &aliceRenamed, Status: controlplane.UserStatusActive,
		Time: hlc.New(now.UnixMilli()+20, 0).Uint64(),
	})
	if err != nil {
		t.Fatal(err)
	}
	auth.submitRootOp(updU1)
	proj2, err := users.EvaluateProjection(auth.snapshot(), now.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}

	raceStart := make(chan struct{})
	var raceWG gosync.WaitGroup
	raceErrs := make(chan error, 4)
	raceWG.Add(4)
	go func() {
		defer raceWG.Done()
		<-raceStart
		if err := store.ApplyProjection(ctxA, auth.netHex, proj2); err != nil {
			raceErrs <- fmt.Errorf("ApplyProjection: %w", err)
		}
	}()
	for i := range 3 {
		ctx := ctxB
		if i%2 == 1 {
			ctx = ctxA
		}
		devID := fmt.Sprintf("ee%030x", i+1)
		go func() {
			defer raceWG.Done()
			<-raceStart
			resv, err := store.ReserveDeviceSlot(ctx, auth.netHex, u1Hex, devID, now.UnixMilli()+100+int64(i))
			if err != nil {
				raceErrs <- fmt.Errorf("ReserveDeviceSlot(%s): %w", devID, err)
				return
			}
			if resv.Slot < uint64(workers) {
				raceErrs <- fmt.Errorf("slot %d collided with existing reservations", resv.Slot)
			}
		}()
	}
	close(raceStart)
	raceWG.Wait()
	close(raceErrs)
	for err := range raceErrs {
		t.Fatal(err)
	}
}

func TestUsersStoreConcurrentMutationsAcrossInstances(t *testing.T) {
	dbURL, _ := testenv.NewIsolatedDB(t, "users_mut_conc")
	ctxA, _ := openSharedDBInstance(t, dbURL, true)
	ctxB, _ := openSharedDBInstance(t, dbURL, false)

	now := time.Unix(1_700_000_000, 0).UTC()
	auth := newDBTestAuthority(t, now)
	seedUsersNetwork(ctxA, t, auth.netHex, now)

	subA := auth.makeSubmitter(ctxA, t)
	subB := auth.makeSubmitter(ctxB, t)
	policy := authz.NewDefaultPolicy()
	owner := &authz.Subject{
		OperatorID: 1, Handle: "owner", GlobalRole: authz.RoleOwner,
		NetworkRoles: map[string]authz.Role{auth.netHex: authz.RoleOwner},
	}

	svcA := users.NewService(dbstore.UsersStore{}, nil, func(context.Context, string) (users.Submitter, error) { return subA, nil }, policy, fixedDomainClock(now), &deterministicSeqReader{b: 1})
	svcB := users.NewService(dbstore.UsersStore{}, nil, func(context.Context, string) (users.Submitter, error) { return subB, nil }, policy, fixedDomainClock(now), &deterministicSeqReader{b: 100})

	alice, err := svcA.CreateUser(ctxA, owner, auth.netHex, users.CreateUserInput{DisplayName: "alice"}, "192.0.2.1")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	const workers = 4
	start := make(chan struct{})
	var wg gosync.WaitGroup
	var wins, conflicts atomic.Int64
	errs := make(chan error, workers)
	slots := make(chan uint64, workers)

	for i := range workers {
		wg.Add(1)
		svc := svcA
		ctx := ctxA
		if i%2 == 1 {
			svc = svcB
			ctx = ctxB
		}
		label := fmt.Sprintf("dev-%d", i)
		go func() {
			defer wg.Done()
			<-start
			dev, err := svc.CreateDevice(ctx, owner, auth.netHex, alice.ID, users.CreateDeviceInput{
				Kind: users.DeviceKindLinux, Label: label, Manual: true,
			}, "192.0.2.10")
			if err == nil {
				wins.Add(1)
				slots <- dev.Slot
				return
			}
			if errors.Is(err, domain.ErrConflict) {
				conflicts.Add(1)
				return
			}
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	close(slots)
	for err := range errs {
		t.Fatalf("unexpected concurrent CreateDevice error: %v", err)
	}
	if wins.Load() < 1 || wins.Load()+conflicts.Load() != workers {
		t.Fatalf("wins=%d conflicts=%d, want wins>=1 and total=%d", wins.Load(), conflicts.Load(), workers)
	}
	seenSlots := make(map[uint64]bool)
	for s := range slots {
		if seenSlots[s] {
			t.Fatalf("duplicate device slot %d across concurrent CreateDevice calls", s)
		}
		seenSlots[s] = true
	}

	// Verify DB devices match compiled oplog state with zero slot collisions.
	devs, err := (dbstore.UsersStore{}).ListDevices(ctxA, auth.netHex, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(devs)) != wins.Load() {
		t.Fatalf("projected devices count=%d, want %d", len(devs), wins.Load())
	}
	_, cst := auth.eval(t, now.Add(5*time.Second))
	if len(cst.Users) != 1 || hex.EncodeToString(cst.Users[0].ID) != alice.ID || int64(len(cst.Devices)) != wins.Load() {
		t.Fatalf("compiled users=%d devices=%d, want 1 user (%s) and %d devices", len(cst.Users), len(cst.Devices), alice.ID, wins.Load())
	}
}

type barrierDBAuthClient struct {
	*dbAuthClient
	mu             gosync.Mutex
	afterSubmitFn  func(req *sync.SubmitOpRequest, resp *sync.SubmitOpResponse)
	rejectSubmitFn func(req *sync.SubmitOpRequest) (bool, oplog.Hash)
}

func (c *barrierDBAuthClient) SubmitOp(ctx context.Context, req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
	c.mu.Lock()
	rejFn := c.rejectSubmitFn
	afterFn := c.afterSubmitFn
	c.afterSubmitFn = nil
	c.mu.Unlock()

	if rejFn != nil {
		if reject, oh := rejFn(req); reject {
			resp := &sync.SubmitOpResponse{
				Version: sync.ProtocolVersion,
				Status:  sync.SubmitRejected,
				OpHash:  oh[:],
				Reason:  "deterministic_test_reject",
			}
			if afterFn != nil {
				afterFn(req, resp)
			}
			return resp, nil
		}
	}

	resp, err := c.dbAuthClient.SubmitOp(ctx, req)
	if err != nil {
		return nil, err
	}
	if afterFn != nil {
		afterFn(req, resp)
	}
	return resp, nil
}

func (a *dbTestAuthority) makeSubmitterWithClient(ctx context.Context, t *testing.T, client controlplane.AuthorityClient) *controlplane.Submitter {
	t.Helper()
	kid := a.adminDel.KeyID()
	st, err := (dbstore.SignerStore{}).GetSigner(ctx, a.netHex)
	if errors.Is(err, domain.ErrNotFound) {
		st = controlplane.SignerState{
			NetworkID:           a.netHex,
			KeyID:               hex.EncodeToString(kid[:]),
			KeyRole:             "admin",
			Incarnation:         1,
			EncryptedPrivateKey: make([]byte, 61),
		}
		if err := (dbstore.SignerStore{}).SaveSigner(ctx, st); err != nil {
			t.Fatal(err)
		}
	} else if err != nil {
		t.Fatal(err)
	}
	var prev oplog.Hash
	if st.LastSeq > 0 {
		b, err := hex.DecodeString(st.PrevOpHash)
		if err != nil {
			t.Fatal(err)
		}
		copy(prev[:], b)
	}
	signer, err := controlplane.NewSigner(a.adminDel, st.LastSeq, prev)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := controlplane.NewSubmitter(signer, dbstore.SignerStore{}, client, fixedDomainClock(a.now))
	if err != nil {
		t.Fatal(err)
	}
	return sub
}

func TestUsersStoreDeterministicCrossInstanceCommitAndProjectionRaces(t *testing.T) {
	dbURL, _ := testenv.NewIsolatedDB(t, "users_det_race")
	ctxA, _ := openSharedDBInstance(t, dbURL, true)
	ctxB, _ := openSharedDBInstance(t, dbURL, false)

	now := time.Unix(1_700_000_000, 0).UTC()
	auth := newDBTestAuthority(t, now)
	seedUsersNetwork(ctxA, t, auth.netHex, now)

	kid := auth.adminDel.KeyID()
	caller := sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}
	clientA := &barrierDBAuthClient{dbAuthClient: &dbAuthClient{auth: auth, caller: caller}}
	clientB := &barrierDBAuthClient{dbAuthClient: &dbAuthClient{auth: auth, caller: caller}}

	subA := auth.makeSubmitterWithClient(ctxA, t, clientA)
	subB := auth.makeSubmitterWithClient(ctxB, t, clientB)

	policy := authz.NewDefaultPolicy()
	owner := &authz.Subject{
		OperatorID: 1, Handle: "owner", GlobalRole: authz.RoleOwner,
		NetworkRoles: map[string]authz.Role{auth.netHex: authz.RoleOwner},
	}

	svcA := users.NewService(dbstore.UsersStore{}, nil, func(context.Context, string) (users.Submitter, error) { return subA, nil }, policy, fixedDomainClock(now), &deterministicSeqReader{b: 1})
	svcB := users.NewService(dbstore.UsersStore{}, nil, func(context.Context, string) (users.Submitter, error) { return subB, nil }, policy, fixedDomainClock(now), &deterministicSeqReader{b: 100})

	pauseSvcAAndRunB := func(runA func() error, runB func() error) error {
		entered := make(chan struct{})
		release := make(chan struct{})
		clientA.mu.Lock()
		clientA.afterSubmitFn = func(*sync.SubmitOpRequest, *sync.SubmitOpResponse) {
			close(entered)
			<-release
		}
		clientA.mu.Unlock()

		errACh := make(chan error, 1)
		go func() {
			errACh <- runA()
		}()
		<-entered

		if err := runB(); err != nil {
			close(release)
			if errA := <-errACh; errA != nil {
				return fmt.Errorf("concurrent B failed: %w (A: %w)", err, errA)
			}
			return fmt.Errorf("concurrent B failed: %w", err)
		}
		close(release)
		return <-errACh
	}

	// 1. CreateUser race: svcA creates alice and pauses post-SubmitOp; svcB resolves & commits
	// alice's pending op, creates bob, and projects both into the shared DB.
	var alice, bob users.User
	if err := pauseSvcAAndRunB(
		func() error {
			var err error
			alice, err = svcA.CreateUser(ctxA, owner, auth.netHex, users.CreateUserInput{DisplayName: "alice"}, "192.0.2.1")
			return err
		},
		func() error {
			var err error
			bob, err = svcB.CreateUser(ctxB, owner, auth.netHex, users.CreateUserInput{DisplayName: "bob"}, "192.0.2.2")
			return err
		},
	); err != nil {
		t.Fatalf("CreateUser deterministic cross-instance race: %v", err)
	}
	if alice.ID == "" || bob.ID == "" || alice.ID == bob.ID {
		t.Fatalf("unexpected users after CreateUser race: alice=%+v bob=%+v", alice, bob)
	}

	// 2. CreateDevice race: svcA creates devA on alice and pauses post-SubmitOp; svcB
	// resolves & commits devA's pending op, creates devB on alice, and advances projection.
	var devA, devB users.Device
	if err := pauseSvcAAndRunB(
		func() error {
			var err error
			devA, err = svcA.CreateDevice(ctxA, owner, auth.netHex, alice.ID, users.CreateDeviceInput{
				Kind: users.DeviceKindLinux, Label: "dev-a", Manual: true,
			}, "192.0.2.1")
			return err
		},
		func() error {
			var err error
			devB, err = svcB.CreateDevice(ctxB, owner, auth.netHex, alice.ID, users.CreateDeviceInput{
				Kind: users.DeviceKindAndroid, Label: "dev-b", Manual: true,
			}, "192.0.2.2")
			return err
		},
	); err != nil {
		t.Fatalf("CreateDevice deterministic cross-instance race: %v", err)
	}
	if devA.ID == devB.ID || devA.Slot == devB.Slot || devA.Slot > 1 || devB.Slot > 1 {
		t.Fatalf("unexpected devices/slots after CreateDevice race: devA=%+v devB=%+v", devA, devB)
	}

	// 3. UpdateUser race: svcA updates alice's displayName and pauses post-SubmitOp;
	// svcB commits alice's update and updates bob, advancing projection.
	var aliceUpd users.User
	if err := pauseSvcAAndRunB(
		func() error {
			var err error
			newName := "alice-renamed"
			aliceUpd, err = svcA.UpdateUser(ctxA, owner, auth.netHex, alice.ID, users.UpdateUserInput{DisplayName: &newName}, "192.0.2.1")
			return err
		},
		func() error {
			newName := "bob-renamed"
			_, err := svcB.UpdateUser(ctxB, owner, auth.netHex, bob.ID, users.UpdateUserInput{DisplayName: &newName}, "192.0.2.2")
			return err
		},
	); err != nil {
		t.Fatalf("UpdateUser deterministic cross-instance race: %v", err)
	}
	if aliceUpd.DisplayName != "alice-renamed" {
		t.Fatalf("expected alice-renamed, got %+v", aliceUpd)
	}

	// 4. RevokeDevice race: svcA revokes devA and pauses post-SubmitOp;
	// svcB commits devA's revocation and revokes devB, advancing projection.
	if err := pauseSvcAAndRunB(
		func() error {
			return svcA.RevokeDevice(ctxA, owner, auth.netHex, devA.ID, users.RevokeDeviceInput{Mode: users.RevokeModeRevoke}, "192.0.2.1")
		},
		func() error {
			return svcB.RevokeDevice(ctxB, owner, auth.netHex, devB.ID, users.RevokeDeviceInput{Mode: users.RevokeModeTombstone}, "192.0.2.2")
		},
	); err != nil {
		t.Fatalf("RevokeDevice deterministic cross-instance race: %v", err)
	}

	// 5. RevokeUser race: svcA revokes alice and pauses post-SubmitOp;
	// svcB commits alice's revocation and revokes bob, advancing projection.
	if err := pauseSvcAAndRunB(
		func() error {
			return svcA.RevokeUser(ctxA, owner, auth.netHex, alice.ID, "192.0.2.1")
		},
		func() error {
			return svcB.RevokeUser(ctxB, owner, auth.netHex, bob.ID, "192.0.2.2")
		},
	); err != nil {
		t.Fatalf("RevokeUser deterministic cross-instance race: %v", err)
	}

	// 6. Rejected CreateDevice ClearPendingOp race: ensure rejected pending op cleared
	// by svcB releases svcA's slot reservation without ErrChainConflict masking rejection.
	carol, err := svcA.CreateUser(ctxA, owner, auth.netHex, users.CreateUserInput{DisplayName: "carol"}, "192.0.2.1")
	if err != nil {
		t.Fatalf("CreateUser carol: %v", err)
	}
	var rejHash oplog.Hash
	rejEntered := make(chan struct{})
	rejRelease := make(chan struct{})
	clientA.mu.Lock()
	clientA.rejectSubmitFn = func(req *sync.SubmitOpRequest) (bool, oplog.Hash) {
		op, decErr := oplog.Decode(req.Op)
		if decErr != nil {
			return false, oplog.Hash{}
		}
		oh, _ := op.Hash()
		rejHash = oh
		return true, oh
	}
	clientA.afterSubmitFn = func(*sync.SubmitOpRequest, *sync.SubmitOpResponse) {
		close(rejEntered)
		<-rejRelease
	}
	clientA.mu.Unlock()

	errRejCh := make(chan error, 1)
	go func() {
		_, err := svcA.CreateDevice(ctxA, owner, auth.netHex, carol.ID, users.CreateDeviceInput{
			Kind: users.DeviceKindLinux, Label: "rejected-dev", Manual: true,
		}, "192.0.2.1")
		errRejCh <- err
	}()
	<-rejEntered
	clientA.mu.Lock()
	clientA.rejectSubmitFn = nil
	clientA.mu.Unlock()

	clientB.mu.Lock()
	clientB.rejectSubmitFn = func(req *sync.SubmitOpRequest) (bool, oplog.Hash) {
		op, decErr := oplog.Decode(req.Op)
		if decErr != nil {
			return false, oplog.Hash{}
		}
		oh, _ := op.Hash()
		if oh == rejHash {
			return true, oh
		}
		return false, oplog.Hash{}
	}
	clientB.mu.Unlock()

	carolDev, err := svcB.CreateDevice(ctxB, owner, auth.netHex, carol.ID, users.CreateDeviceInput{
		Kind: users.DeviceKindLinux, Label: "carol-dev", Manual: true,
	}, "192.0.2.2")
	if err != nil {
		close(rejRelease)
		t.Fatalf("svcB CreateDevice after clearing rejected pending op: %v", err)
	}
	clientB.mu.Lock()
	clientB.rejectSubmitFn = nil
	clientB.mu.Unlock()

	close(rejRelease)
	if rejErr := <-errRejCh; !errors.Is(rejErr, domain.ErrConflict) {
		t.Fatalf("rejected CreateDevice err=%v, want ErrConflict", rejErr)
	}

	// Verify carol's rejected slot reservation was released (next device takes contiguous slot).
	carolDev2, err := svcA.CreateDevice(ctxA, owner, auth.netHex, carol.ID, users.CreateDeviceInput{
		Kind: users.DeviceKindAndroid, Label: "carol-dev2", Manual: true,
	}, "192.0.2.1")
	if err != nil {
		t.Fatalf("carol second CreateDevice: %v", err)
	}
	if carolDev.Slot == carolDev2.Slot {
		t.Fatalf("duplicate slot %d on carol", carolDev.Slot)
	}

	// Final verification: DB matches compiled oplog state.
	aliceGot, err := (dbstore.UsersStore{}).GetUser(ctxA, auth.netHex, alice.ID)
	if err != nil || !aliceGot.Revoked {
		t.Fatalf("alice must be revoked in DB: %+v err=%v", aliceGot, err)
	}
	bobGot, err := (dbstore.UsersStore{}).GetUser(ctxA, auth.netHex, bob.ID)
	if err != nil || !bobGot.Revoked {
		t.Fatalf("bob must be revoked in DB: %+v err=%v", bobGot, err)
	}
	carolDevs, err := (dbstore.UsersStore{}).ListDevices(ctxA, auth.netHex, carol.ID)
	if err != nil || len(carolDevs) != 2 {
		t.Fatalf("carol devices count=%d err=%v, want 2", len(carolDevs), err)
	}

	// 7. Ambiguous CreateDevice op later rejected by another instance must release
	// the original device_slot_reservations row via ClearPendingOp so the slot is not leaked.
	errClientA := &ambiguousOnceAuthClient{dbAuthClient: clientA.dbAuthClient}
	subAAmbig := auth.makeSubmitterWithClient(ctxA, t, errClientA)
	svcAAmbig := users.NewService(dbstore.UsersStore{}, nil, func(context.Context, string) (users.Submitter, error) { return subAAmbig, nil }, policy, fixedDomainClock(now), &deterministicSeqReader{b: 200})

	dave, err := svcAAmbig.CreateUser(ctxA, owner, auth.netHex, users.CreateUserInput{DisplayName: "dave"}, "192.0.2.1")
	if err != nil {
		t.Fatalf("CreateUser dave: %v", err)
	}
	errClientA.failNext = true
	_, err = svcAAmbig.CreateDevice(ctxA, owner, auth.netHex, dave.ID, users.CreateDeviceInput{
		Kind: users.DeviceKindLinux, Label: "ambig-rejected-dev", Manual: true,
	}, "192.0.2.1")
	if !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("ambiguous CreateDevice err=%v, want ErrUnavailable", err)
	}

	// Verify slot 0 is reserved in device_slot_reservations while pending op exists.
	var resvCount int64
	type cntRow struct {
		C int64 `db:"c"`
	}
	rowCnt, err := db.SelectOne[cntRow](ctxA, "select count(*) as c from device_slot_reservations where network_id = ? and user_id = ?", auth.netHex, dave.ID)
	if err != nil {
		t.Fatal(err)
	}
	resvCount = rowCnt.C
	if resvCount != 1 {
		t.Fatalf("expected 1 device_slot_reservations row before cross-instance reject, got %d", resvCount)
	}

	// Instance B runs another mutation; it resolves svcA's pending op, receives SubmitRejected,
	// and ClearPendingOp must free dave's slot 0 reservation.
	stDavePending, err := (dbstore.SignerStore{}).GetSigner(ctxB, auth.netHex)
	if err != nil || stDavePending.PendingOp == nil {
		t.Fatalf("expected pending op from svcA: %+v err=%v", stDavePending, err)
	}
	var daveRejHash oplog.Hash
	bDaveRej, _ := hex.DecodeString(stDavePending.PendingOp.OpHash)
	copy(daveRejHash[:], bDaveRej)
	clientB.mu.Lock()
	clientB.rejectSubmitFn = func(req *sync.SubmitOpRequest) (bool, oplog.Hash) {
		op, decErr := oplog.Decode(req.Op)
		if decErr != nil {
			return false, oplog.Hash{}
		}
		oh, _ := op.Hash()
		if oh == daveRejHash {
			return true, oh
		}
		return false, oplog.Hash{}
	}
	clientB.mu.Unlock()

	if _, err := svcB.CreateUser(ctxB, owner, auth.netHex, users.CreateUserInput{DisplayName: "erin"}, "192.0.2.2"); err != nil {
		t.Fatalf("svcB CreateUser resolving rejected device pending op: %v", err)
	}
	clientB.mu.Lock()
	clientB.rejectSubmitFn = nil
	clientB.mu.Unlock()

	rowCntAfter, err := db.SelectOne[cntRow](ctxA, "select count(*) as c from device_slot_reservations where network_id = ? and user_id = ?", auth.netHex, dave.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rowCntAfter.C != 0 {
		t.Fatalf("expected device_slot_reservations freed after cross-instance ClearPendingOp, got %d", rowCntAfter.C)
	}
	daveDev, err := svcA.CreateDevice(ctxA, owner, auth.netHex, dave.ID, users.CreateDeviceInput{
		Kind: users.DeviceKindLinux, Label: "dave-slot0", Manual: true,
	}, "192.0.2.1")
	if err != nil || daveDev.Slot != 0 {
		t.Fatalf("expected dave's next device to reuse freed slot 0: dev=%+v err=%v", daveDev, err)
	}

	_, cst := auth.eval(t, now.Add(5*time.Second))
	if len(cst.Users) != 3 || len(cst.Devices) != 3 {
		t.Fatalf("compiled users=%d devices=%d, want 3 users and 3 devices", len(cst.Users), len(cst.Devices))
	}
}

type ambiguousOnceAuthClient struct {
	*dbAuthClient
	failNext bool
}

func (c *ambiguousOnceAuthClient) SubmitOp(ctx context.Context, req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
	if c.failNext {
		c.failNext = false
		return nil, fmt.Errorf("%w: connection reset after dispatch", controlplane.ErrAmbiguousSubmit)
	}
	return c.dbAuthClient.SubmitOp(ctx, req)
}
