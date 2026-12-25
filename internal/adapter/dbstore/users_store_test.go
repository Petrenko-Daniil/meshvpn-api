package dbstore_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	gosync "sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"

	"meshvpn.local/admin-api/database/migrations"
	"meshvpn.local/admin-api/internal/adapter/dbstore"
	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/signing"
	"meshvpn.local/admin-api/internal/domain/users"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	meshcrypto "meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

func TestUsersStoreLifecycleAndSlotReservation(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{
		Drivers:    []db.Driver{sqlite.Driver},
		Migrations: migrations.All,
	}, laraveltest.Env(map[string]string{
		"APP_ENV":              "testing",
		"DATABASE_URL":         "sqlite::memory:",
		"CACHE_STORE":          "memory",
		"QUEUE_CONNECTION":     "sync",
		"BROADCAST_CONNECTION": "discard",
		"OTEL_SDK_DISABLED":    "true",
	}), laraveltest.RefreshDatabase)

	ctx := client.Context()
	now := time.Now().UTC()
	netID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if _, err := db.Table("networks").InsertGetID(ctx, db.Values{
		"id":             netID,
		"name":           "users-store-net",
		"authority_node": "192.0.2.10:8443",
		"peers_count":    1,
		"region":         "eu-central",
		"created_at":     now,
		"updated_at":     now,
	}); err != nil {
		t.Fatal(err)
	}

	store := dbstore.UsersStore{}
	h0 := strings.Repeat("10", 32)
	h1 := strings.Repeat("11", 32)
	h2 := strings.Repeat("12", 32)
	u1 := users.User{
		ID:          "11111111111111111111111111111111",
		DisplayName: "alice",
		Status:      users.UserStatusActive,
		CredGen:     0,
		Groups:      []string{},
		Tags:        []string{"team:core"},
		OpHash:      h0,
		OpTime:      100,
		UpdatedAt:   now.UnixMilli(),
	}
	u2 := users.User{
		ID:          "22222222222222222222222222222222",
		DisplayName: "bob",
		Status:      users.UserStatusSuspended,
		CredGen:     1,
		Groups:      []string{},
		Tags:        []string{},
		OpHash:      h0,
		OpTime:      100,
		UpdatedAt:   now.UnixMilli() + 10,
	}
	if err := store.SaveUser(ctx, netID, u1); err != nil {
		t.Fatalf("SaveUser u1: %v", err)
	}
	if err := store.SaveUser(ctx, netID, u2); err != nil {
		t.Fatalf("SaveUser u2: %v", err)
	}
	// Duplicate user fails with ErrConflict.
	if err := store.SaveUser(ctx, netID, u1); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("duplicate SaveUser: got %v, want ErrConflict", err)
	}

	// Direct CAS on UpdateUser: newer update (h0 -> h2, opTime 200) succeeds,
	// then out-of-order older update (h0 -> h1, opTime 150) MUST fail with
	// ErrConflict and leave DB holding h2.
	u1Newer := u1
	u1Newer.DisplayName = "alice-newer"
	u1Newer.OpHash = h2
	u1Newer.OpTime = 200
	if err := store.UpdateUser(ctx, netID, h0, u1Newer); err != nil {
		t.Fatalf("UpdateUser newer CAS: %v", err)
	}
	u1Older := u1
	u1Older.DisplayName = "alice-older"
	u1Older.OpHash = h1
	u1Older.OpTime = 150
	if err := store.UpdateUser(ctx, netID, h0, u1Older); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("out-of-order UpdateUser stale expectedOpHash: got %v, want ErrConflict", err)
	}
	// Even with matching expectedOpHash (h2), regressing op_time (150 < 200) must conflict.
	if err := store.UpdateUser(ctx, netID, h2, u1Older); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("UpdateUser regressed op_time: got %v, want ErrConflict", err)
	}
	gotU1, err := store.GetUser(ctx, netID, u1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotU1.DisplayName != "alice-newer" || gotU1.OpHash != h2 || gotU1.OpTime != 200 {
		t.Fatalf("expected DB to retain newer state, got %+v", gotU1)
	}

	// Direct UpdateUser / MarkUserRevoked must refuse to bypass an active mutation reservation.
	uResv, err := store.ReserveUserMutation(ctx, netID, u1.ID, users.MutationActionUpdate, now.UnixMilli()+1)
	if err != nil {
		t.Fatalf("ReserveUserMutation: %v", err)
	}
	u1Bypass := gotU1
	u1Bypass.DisplayName = "bypass"
	u1Bypass.OpHash = strings.Repeat("13", 32)
	u1Bypass.OpTime = 250
	if err := store.UpdateUser(ctx, netID, h2, u1Bypass); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("UpdateUser bypassing reservation: got %v, want ErrConflict", err)
	}
	if err := store.MarkUserRevoked(ctx, netID, u1.ID, h2, strings.Repeat("14", 32), 250, now.UnixMilli()+2); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("MarkUserRevoked bypassing reservation: got %v, want ErrConflict", err)
	}
	if err := store.ReleaseUserMutationReservation(ctx, netID, u1.ID, uResv.ID); err != nil {
		t.Fatalf("ReleaseUserMutationReservation: %v", err)
	}

	all, err := store.ListUsers(ctx, netID, "")
	if err != nil || len(all) != 2 {
		t.Fatalf("ListUsers all: len=%d err=%v", len(all), err)
	}
	suspended, err := store.ListUsers(ctx, netID, users.UserStatusSuspended)
	if err != nil || len(suspended) != 1 || suspended[0].ID != u2.ID {
		t.Fatalf("ListUsers suspended: %+v err=%v", suspended, err)
	}

	// Reserve two slots concurrently/sequentially -> slot 0, then slot 1.
	r0, err := store.ReserveDeviceSlot(ctx, netID, u1.ID, "d1111111111111111111111111111111", now.UnixMilli())
	if err != nil || r0.Slot != 0 {
		t.Fatalf("ReserveDeviceSlot 0: %+v err=%v", r0, err)
	}
	r1, err := store.ReserveDeviceSlot(ctx, netID, u1.ID, "d2222222222222222222222222222222", now.UnixMilli()+1)
	if err != nil || r1.Slot != 1 {
		t.Fatalf("ReserveDeviceSlot 1: %+v err=%v", r1, err)
	}
	// Release r1 and confirm next reservation reuses slot 1.
	if err := store.ReleaseDeviceSlotReservation(ctx, netID, r1.DeviceID); err != nil {
		t.Fatalf("ReleaseDeviceSlotReservation: %v", err)
	}
	boxKey := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	devOpHash := strings.Repeat("d0", 32)
	if err := store.CommitDeviceSlot(ctx, netID, users.Device{
		ID:        r0.DeviceID,
		UserID:    u1.ID,
		Kind:      users.DeviceKindLinux,
		Label:     "laptop",
		BoxKey:    &boxKey,
		Slot:      r0.Slot,
		SlotGen:   0,
		Manual:    false,
		OpHash:    devOpHash,
		OpTime:    300,
		UpdatedAt: now.UnixMilli() + 2,
	}); err != nil {
		t.Fatalf("CommitDeviceSlot 0: %v", err)
	}
	r1Again, err := store.ReserveDeviceSlot(ctx, netID, u1.ID, "d3333333333333333333333333333333", now.UnixMilli()+3)
	if err != nil || r1Again.Slot != 1 {
		t.Fatalf("ReserveDeviceSlot 1 again: %+v err=%v", r1Again, err)
	}
	if err := store.CommitDeviceSlot(ctx, netID, users.Device{
		ID:        r1Again.DeviceID,
		UserID:    u1.ID,
		Kind:      users.DeviceKindAndroid,
		Label:     "manual-phone",
		Slot:      r1Again.Slot,
		SlotGen:   0,
		Manual:    true,
		OpHash:    devOpHash,
		OpTime:    301,
		UpdatedAt: now.UnixMilli() + 4,
	}); err != nil {
		t.Fatalf("CommitDeviceSlot 1: %v", err)
	}

	devs, err := store.ListDevices(ctx, netID, u1.ID)
	if err != nil || len(devs) != 2 || devs[0].Slot != 0 || devs[1].Slot != 1 {
		t.Fatalf("ListDevices: %+v err=%v", devs, err)
	}

	// Revoke device checks expectedOpHash CAS; stale hash fails, matching hash succeeds, second time conflicts.
	opHash := "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	if err := store.MarkDeviceRevoked(ctx, netID, r0.DeviceID, strings.Repeat("99", 32), opHash, 400, now.UnixMilli()+5); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("MarkDeviceRevoked stale expectedOpHash: got %v, want ErrConflict", err)
	}
	if err := store.MarkDeviceRevoked(ctx, netID, r0.DeviceID, devOpHash, opHash, 400, now.UnixMilli()+5); err != nil {
		t.Fatalf("MarkDeviceRevoked: %v", err)
	}
	if err := store.MarkDeviceRevoked(ctx, netID, r0.DeviceID, opHash, opHash, 401, now.UnixMilli()+6); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("second MarkDeviceRevoked: got %v, want ErrConflict", err)
	}

	// Revoke user checks expectedOpHash CAS and prevents further updates and slot reservations.
	if err := store.MarkUserRevoked(ctx, netID, u1.ID, h0, opHash, 500, now.UnixMilli()+7); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("MarkUserRevoked stale expectedOpHash: got %v, want ErrConflict", err)
	}
	if err := store.MarkUserRevoked(ctx, netID, u1.ID, h2, opHash, 500, now.UnixMilli()+7); err != nil {
		t.Fatalf("MarkUserRevoked: %v", err)
	}
	if err := store.UpdateUser(ctx, netID, opHash, u1Newer); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("UpdateUser after revoke: got %v, want ErrConflict", err)
	}
	if _, err := store.ReserveDeviceSlot(ctx, netID, u1.ID, "d4444444444444444444444444444444", now.UnixMilli()+8); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("ReserveDeviceSlot on revoked user: got %v, want ErrConflict", err)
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

// recordingUsersSubmitter signs real core/oplog ops into an in-memory oplog.Set
// so tests can deterministically pause any op kind in flight and verify exact
// convergence with oplog.Evaluator and compile.FromOplog.
type recordingUsersSubmitter struct {
	mu     gosync.Mutex
	chain  *chain.Chain
	signer *controlplane.Signer
	set    *oplog.Set
	ops    []*oplog.Op

	pauseKind string // "user_put", "user_tombstone", "device_put", "device_tombstone", "device_revoke"
	entered   chan struct{}
	release   chan struct{}
	pauseOnce gosync.Once
}

func newRecordingUsersSubmitter(t *testing.T, now time.Time) (*recordingUsersSubmitter, string) {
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

	c := chain.New()
	keyDef := func(k meshcrypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}
	}
	genesis := &chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     keyDef(rootKey, chain.RoleRoot, 100, chain.ScopeChain, "users:write"),
		Params:  &chain.Params{NetworkName: "users-interleaving-net", ChainThreshold: 100},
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
	del, err := signing.NewDelegatedSigner(st, netID, head, adminKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	return &recordingUsersSubmitter{
		chain:  c,
		signer: signer,
		set:    oplog.NewSet(),
	}, hex.EncodeToString(netID[:])
}

func (r *recordingUsersSubmitter) armPause(kind string) (entered <-chan struct{}, release chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ent := make(chan struct{})
	rel := make(chan struct{})
	r.pauseKind = kind
	r.entered = ent
	r.release = rel
	r.pauseOnce = gosync.Once{}
	return ent, rel
}

func (r *recordingUsersSubmitter) clearPause() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pauseKind = ""
	r.entered = nil
	r.release = nil
}

func (r *recordingUsersSubmitter) maybePause(kind string) {
	r.mu.Lock()
	shouldPause := r.pauseKind == kind
	ent := r.entered
	rel := r.release
	r.mu.Unlock()
	if !shouldPause {
		return
	}
	if ent != nil {
		r.pauseOnce.Do(func() { close(ent) })
	}
	if rel != nil {
		<-rel
	}
}

func (r *recordingUsersSubmitter) record(kind string, signFn func() (*oplog.Op, oplog.Hash, error)) (*sync.SubmitOpResponse, oplog.Hash, error) {
	r.maybePause(kind)
	r.mu.Lock()
	defer r.mu.Unlock()
	op, h, err := signFn()
	if err != nil {
		return nil, oplog.Hash{}, err
	}
	raw, err := op.Encode()
	if err != nil {
		return nil, oplog.Hash{}, err
	}
	if _, err := r.set.Add(raw); err != nil {
		return nil, oplog.Hash{}, err
	}
	r.ops = append(r.ops, op)
	return &sync.SubmitOpResponse{
		Version: sync.ProtocolVersion,
		Status:  sync.SubmitAccepted,
		OpHash:  h[:],
	}, h, nil
}

func (r *recordingUsersSubmitter) KeyID() chain.KeyID   { return r.signer.KeyID() }
func (r *recordingUsersSubmitter) KeyDef() chain.KeyDef { return r.signer.KeyDef() }

func (r *recordingUsersSubmitter) SubmitUserPut(_ context.Context, in controlplane.UserPut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	return r.record("user_put", func() (*oplog.Op, oplog.Hash, error) { return r.signer.SignUserPut(in) })
}
func (r *recordingUsersSubmitter) SubmitUserTombstone(_ context.Context, in controlplane.UserTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
	return r.record("user_tombstone", func() (*oplog.Op, oplog.Hash, error) { return r.signer.SignUserTombstone(in) })
}
func (r *recordingUsersSubmitter) SubmitDevicePut(_ context.Context, in controlplane.DevicePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	return r.record("device_put", func() (*oplog.Op, oplog.Hash, error) { return r.signer.SignDevicePut(in) })
}
func (r *recordingUsersSubmitter) SubmitDeviceTombstone(_ context.Context, in controlplane.DeviceTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
	return r.record("device_tombstone", func() (*oplog.Op, oplog.Hash, error) { return r.signer.SignDeviceTombstone(in) })
}
func (r *recordingUsersSubmitter) SubmitDeviceRevoke(_ context.Context, in controlplane.DeviceRevoke) (*sync.SubmitOpResponse, oplog.Hash, error) {
	return r.record("device_revoke", func() (*oplog.Op, oplog.Hash, error) { return r.signer.SignDeviceRevoke(in) })
}

func (r *recordingUsersSubmitter) opCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.ops)
}

func (r *recordingUsersSubmitter) eval(t *testing.T, evalNow time.Time) (*oplog.State, *compile.State) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	ev := oplog.NewEvaluator(r.chain, r.set, hlc.New(evalNow.UnixMilli(), 0))
	ost := ev.State()
	cst, err := compile.FromOplog(ost, compile.MetaFromOplog(ost))
	if err != nil {
		t.Fatalf("compile.FromOplog: %v", err)
	}
	return ost, cst
}

func seedUsersNetwork(t *testing.T, ctx context.Context, netID string, now time.Time) {
	t.Helper()
	if _, err := db.Table("networks").InsertGetID(ctx, db.Values{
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

func TestUsersConcurrentUpdateInterleavingAndOplogConsistency(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "users-interleave.sqlite")
	ctxA, _ := openSharedSQLiteInstance(t, dbPath, true)
	ctxB, _ := openSharedSQLiteInstance(t, dbPath, false)

	now := time.Unix(1_700_000_000, 0).UTC()
	sub, netID := newRecordingUsersSubmitter(t, now)
	seedUsersNetwork(t, ctxA, netID, now)

	policy := authz.NewDefaultPolicy()
	owner := &authz.Subject{
		OperatorID:   1,
		Handle:       "owner",
		GlobalRole:   authz.RoleOwner,
		NetworkRoles: map[string]authz.Role{netID: authz.RoleOwner},
	}
	resolver := func(context.Context, string) (users.Submitter, error) { return sub, nil }
	svcA := users.NewService(dbstore.UsersStore{}, nil, resolver, policy, fixedDomainClock(now), &deterministicSeqReader{b: 1})
	svcB := users.NewService(dbstore.UsersStore{}, nil, resolver, policy, fixedDomainClock(now.Add(time.Second)), &deterministicSeqReader{b: 50})

	// 1. Create alice.
	alice, err := svcA.CreateUser(ctxA, owner, netID, users.CreateUserInput{DisplayName: "alice"}, "192.0.2.1")
	if err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}

	// 2. Deterministic interleaving: pause svcA.UpdateUser (suspend) inside
	// SubmitUserPut. While in flight, svcB attempts UpdateUser (rename+credGen),
	// RevokeUser, and CreateDevice on alice; all MUST conflict before signing.
	entered, release := sub.armPause("user_put")
	type updateRes struct {
		u   users.User
		err error
	}
	resA := make(chan updateRes, 1)
	suspended := users.UserStatusSuspended
	go func() {
		u, err := svcA.UpdateUser(ctxA, owner, netID, alice.ID, users.UpdateUserInput{Status: &suspended}, "192.0.2.1")
		resA <- updateRes{u: u, err: err}
	}()
	<-entered

	opsBefore := sub.opCount()
	newName := "alice-concurrent"
	bump := true
	if _, err := svcB.UpdateUser(ctxB, owner, netID, alice.ID, users.UpdateUserInput{
		DisplayName: &newName,
		BumpCredGen: &bump,
	}, "192.0.2.2"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("concurrent UpdateUser while suspend in flight: got %v, want ErrConflict", err)
	}
	if err := svcB.RevokeUser(ctxB, owner, netID, alice.ID, "192.0.2.2"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("concurrent RevokeUser while suspend in flight: got %v, want ErrConflict", err)
	}
	if _, err := svcB.CreateDevice(ctxB, owner, netID, alice.ID, users.CreateDeviceInput{
		Kind: users.DeviceKindLinux, Label: "blocked", Manual: true,
	}, "192.0.2.2"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("concurrent CreateDevice while suspend in flight: got %v, want ErrConflict", err)
	}
	if sub.opCount() != opsBefore {
		t.Fatalf("conflicting calls must not submit ops: got %d, want %d", sub.opCount(), opsBefore)
	}

	close(release)
	outA := <-resA
	sub.clearPause()
	if outA.err != nil {
		t.Fatalf("svcA suspend failed: %v", outA.err)
	}
	if outA.u.Status != users.UserStatusSuspended || outA.u.DisplayName != "alice" || outA.u.CredGen != 0 {
		t.Fatalf("unexpected alice after suspend: %+v", outA.u)
	}

	// Verify DB and oplog agree on alice's state.
	storedAlice, err := (dbstore.UsersStore{}).GetUser(ctxA, netID, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, cst := sub.eval(t, now.Add(5*time.Second))
	if len(cst.Users) != 1 || cst.Users[0].Status != compile.UserSuspended || cst.Users[0].CredGen != 0 {
		t.Fatalf("oplog state diverged from DB: compiled=%+v db=%+v", cst.Users, storedAlice)
	}
	if storedAlice.Status != users.UserStatusSuspended || storedAlice.OpHash != outA.u.OpHash {
		t.Fatalf("DB user mismatch: %+v", storedAlice)
	}

	// 3. Deterministic interleaving: pause svcA.RevokeUser inside SubmitUserTombstone.
	// Concurrent UpdateUser (which could resurrect the tombstoned user in oplog),
	// RevokeUser, and CreateDevice must all conflict before signing.
	entered, release = sub.armPause("user_tombstone")
	errRevA := make(chan error, 1)
	go func() {
		errRevA <- svcA.RevokeUser(ctxA, owner, netID, alice.ID, "192.0.2.1")
	}()
	<-entered

	opsBefore = sub.opCount()
	active := users.UserStatusActive
	if _, err := svcB.UpdateUser(ctxB, owner, netID, alice.ID, users.UpdateUserInput{Status: &active}, "192.0.2.2"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("concurrent UpdateUser during RevokeUser: got %v, want ErrConflict", err)
	}
	if err := svcB.RevokeUser(ctxB, owner, netID, alice.ID, "192.0.2.2"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("concurrent RevokeUser during RevokeUser: got %v, want ErrConflict", err)
	}
	if _, err := svcB.CreateDevice(ctxB, owner, netID, alice.ID, users.CreateDeviceInput{
		Kind: users.DeviceKindLinux, Label: "blocked", Manual: true,
	}, "192.0.2.2"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("concurrent CreateDevice during RevokeUser: got %v, want ErrConflict", err)
	}
	if sub.opCount() != opsBefore {
		t.Fatalf("conflicting calls during RevokeUser submitted ops: %d != %d", sub.opCount(), opsBefore)
	}

	close(release)
	if err := <-errRevA; err != nil {
		t.Fatalf("svcA RevokeUser failed: %v", err)
	}
	sub.clearPause()

	storedAlice, err = (dbstore.UsersStore{}).GetUser(ctxA, netID, alice.ID)
	if err != nil || !storedAlice.Revoked {
		t.Fatalf("expected alice revoked in DB, got %+v err=%v", storedAlice, err)
	}
	_, cst = sub.eval(t, now.Add(5*time.Second))
	if len(cst.Users) != 0 {
		t.Fatalf("expected 0 compiled users after alice tombstone, got %+v", cst.Users)
	}

	// 4. Concurrent CreateDevice vs RevokeUser: pause CreateDevice in SubmitDevicePut
	// (slot reserved); RevokeUser on bob must conflict until CreateDevice commits.
	bob, err := svcA.CreateUser(ctxA, owner, netID, users.CreateUserInput{DisplayName: "bob"}, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	entered, release = sub.armPause("device_put")
	type devRes struct {
		d   users.Device
		err error
	}
	devResCh := make(chan devRes, 1)
	go func() {
		d, err := svcA.CreateDevice(ctxA, owner, netID, bob.ID, users.CreateDeviceInput{
			Kind: users.DeviceKindLinux, Label: "laptop", Manual: true,
		}, "192.0.2.1")
		devResCh <- devRes{d: d, err: err}
	}()
	<-entered

	opsBefore = sub.opCount()
	if err := svcB.RevokeUser(ctxB, owner, netID, bob.ID, "192.0.2.2"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("RevokeUser while CreateDevice slot reserved: got %v, want ErrConflict", err)
	}
	if sub.opCount() != opsBefore {
		t.Fatalf("RevokeUser submitted tombstone while CreateDevice in flight")
	}
	close(release)
	d0Out := <-devResCh
	sub.clearPause()
	if d0Out.err != nil {
		t.Fatalf("CreateDevice d0 failed: %v", d0Out.err)
	}

	d1, err := svcA.CreateDevice(ctxA, owner, netID, bob.ID, users.CreateDeviceInput{
		Kind: users.DeviceKindAndroid, Label: "phone", Manual: true,
	}, "192.0.2.1")
	if err != nil {
		t.Fatalf("CreateDevice d1: %v", err)
	}

	// 5. Concurrent RevokeDevice (tombstone vs revoke, and revoke vs tombstone):
	// strictly one op is submitted per device and DB matches oplog.
	entered, release = sub.armPause("device_tombstone")
	errDevA := make(chan error, 1)
	go func() {
		errDevA <- svcA.RevokeDevice(ctxA, owner, netID, d0Out.d.ID, users.RevokeDeviceInput{Mode: users.RevokeModeTombstone}, "192.0.2.1")
	}()
	<-entered

	opsBefore = sub.opCount()
	if err := svcB.RevokeDevice(ctxB, owner, netID, d0Out.d.ID, users.RevokeDeviceInput{Mode: users.RevokeModeRevoke}, "192.0.2.2"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("concurrent RevokeDevice(revoke) while tombstone in flight: got %v, want ErrConflict", err)
	}
	if sub.opCount() != opsBefore {
		t.Fatalf("conflicting RevokeDevice submitted extra op")
	}
	close(release)
	if err := <-errDevA; err != nil {
		t.Fatalf("RevokeDevice(tombstone) d0 failed: %v", err)
	}
	sub.clearPause()

	entered, release = sub.armPause("device_revoke")
	errDevB := make(chan error, 1)
	go func() {
		errDevB <- svcA.RevokeDevice(ctxA, owner, netID, d1.ID, users.RevokeDeviceInput{Mode: users.RevokeModeRevoke}, "192.0.2.1")
	}()
	<-entered

	opsBefore = sub.opCount()
	if err := svcB.RevokeDevice(ctxB, owner, netID, d1.ID, users.RevokeDeviceInput{Mode: users.RevokeModeTombstone}, "192.0.2.2"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("concurrent RevokeDevice(tombstone) while revoke in flight: got %v, want ErrConflict", err)
	}
	if sub.opCount() != opsBefore {
		t.Fatalf("conflicting RevokeDevice(tombstone) submitted extra op")
	}
	close(release)
	if err := <-errDevB; err != nil {
		t.Fatalf("RevokeDevice(revoke) d1 failed: %v", err)
	}
	sub.clearPause()

	ost, cst := sub.eval(t, now.Add(5*time.Second))
	d0Raw, _ := hex.DecodeString(d0Out.d.ID)
	d1Raw, _ := hex.DecodeString(d1.ID)
	if ost.Revoked[oplog.EntityKey{Type: oplog.EntityDevice, ID: string(d0Raw)}] {
		t.Fatal("d0 should be tombstoned, not permanently revoked")
	}
	if !ost.Revoked[oplog.EntityKey{Type: oplog.EntityDevice, ID: string(d1Raw)}] {
		t.Fatal("d1 should be permanently revoked in oplog state")
	}
	if len(cst.Devices) != 0 {
		t.Fatalf("expected 0 active compiled devices, got %+v", cst.Devices)
	}
}

type crashCommitStore struct {
	dbstore.UsersStore
	failUserUpdate   bool
	failUserRevoke   bool
	failDeviceRevoke bool
}

func (c *crashCommitStore) CommitUserUpdate(ctx context.Context, networkID string, resv users.UserMutationReservation, user users.User) error {
	if c.failUserUpdate {
		return errors.New("simulated crash between SubmitUserPut and CommitUserUpdate")
	}
	return c.UsersStore.CommitUserUpdate(ctx, networkID, resv, user)
}

func (c *crashCommitStore) CommitUserRevoke(ctx context.Context, networkID string, resv users.UserMutationReservation, opHash string, opTime uint64, updatedAt int64) error {
	if c.failUserRevoke {
		return errors.New("simulated crash between SubmitUserTombstone and CommitUserRevoke")
	}
	return c.UsersStore.CommitUserRevoke(ctx, networkID, resv, opHash, opTime, updatedAt)
}

func (c *crashCommitStore) CommitDeviceRevoke(ctx context.Context, networkID string, resv users.DeviceMutationReservation, opHash string, opTime uint64, updatedAt int64) error {
	if c.failDeviceRevoke {
		return errors.New("simulated crash between SubmitDevice* and CommitDeviceRevoke")
	}
	return c.UsersStore.CommitDeviceRevoke(ctx, networkID, resv, opHash, opTime, updatedAt)
}

func TestUsersCrashWindowBetweenSubmitAndPersistAcrossRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "users-crash.sqlite")
	ctx, _ := openSharedSQLiteInstance(t, dbPath, true)
	ctxRestart, _ := openSharedSQLiteInstance(t, dbPath, false)

	now := time.Unix(1_700_000_000, 0).UTC()
	sub, netID := newRecordingUsersSubmitter(t, now)
	seedUsersNetwork(t, ctx, netID, now)

	policy := authz.NewDefaultPolicy()
	owner := &authz.Subject{
		OperatorID:   1,
		Handle:       "owner",
		GlobalRole:   authz.RoleOwner,
		NetworkRoles: map[string]authz.Role{netID: authz.RoleOwner},
	}
	resolver := func(context.Context, string) (users.Submitter, error) { return sub, nil }

	crashStore := &crashCommitStore{}
	svcCrash := users.NewService(crashStore, nil, resolver, policy, fixedDomainClock(now), &deterministicSeqReader{b: 1})

	alice, err := svcCrash.CreateUser(ctx, owner, netID, users.CreateUserInput{DisplayName: "alice"}, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := svcCrash.CreateUser(ctx, owner, netID, users.CreateUserInput{DisplayName: "bob"}, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	carol, err := svcCrash.CreateUser(ctx, owner, netID, users.CreateUserInput{DisplayName: "carol"}, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	devA, err := svcCrash.CreateDevice(ctx, owner, netID, carol.ID, users.CreateDeviceInput{
		Kind: users.DeviceKindLinux, Label: "devA", Manual: true,
	}, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	devB, err := svcCrash.CreateDevice(ctx, owner, netID, carol.ID, users.CreateDeviceInput{
		Kind: users.DeviceKindWindows, Label: "devB", Manual: true,
	}, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Crash right after SubmitUserPut succeeds on alice (before CommitUserUpdate).
	crashStore.failUserUpdate = true
	suspended := users.UserStatusSuspended
	if _, err := svcCrash.UpdateUser(ctx, owner, netID, alice.ID, users.UpdateUserInput{Status: &suspended}, "192.0.2.1"); err == nil {
		t.Fatal("expected simulated crash error on alice UpdateUser")
	}

	// 2. Crash right after SubmitUserTombstone succeeds on bob (before CommitUserRevoke).
	crashStore.failUserRevoke = true
	if err := svcCrash.RevokeUser(ctx, owner, netID, bob.ID, "192.0.2.1"); err == nil {
		t.Fatal("expected simulated crash error on bob RevokeUser")
	}

	// 3. Crash right after SubmitDeviceRevoke / SubmitDeviceTombstone on devA / devB.
	crashStore.failDeviceRevoke = true
	if err := svcCrash.RevokeDevice(ctx, owner, netID, devA.ID, users.RevokeDeviceInput{Mode: users.RevokeModeRevoke}, "192.0.2.1"); err == nil {
		t.Fatal("expected simulated crash error on devA RevokeDevice(revoke)")
	}
	if err := svcCrash.RevokeDevice(ctx, owner, netID, devB.ID, users.RevokeDeviceInput{Mode: users.RevokeModeTombstone}, "192.0.2.1"); err == nil {
		t.Fatal("expected simulated crash error on devB RevokeDevice(tombstone)")
	}

	// Simulate full process restart with a brand-new Service and DB connection pool.
	svcRestart := users.NewService(dbstore.UsersStore{}, nil, resolver, policy, fixedDomainClock(now.Add(10*time.Second)), &deterministicSeqReader{b: 99})
	opsBefore := sub.opCount()

	// Alice (crashed after SubmitUserPut): all mutations fail closed with ErrConflict
	// instead of reading stale H0 and overwriting/losing the submitted suspend op.
	renamed := "alice-stale-overwrite"
	if _, err := svcRestart.UpdateUser(ctxRestart, owner, netID, alice.ID, users.UpdateUserInput{DisplayName: &renamed}, "192.0.2.2"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("post-restart UpdateUser on crashed alice: got %v, want ErrConflict", err)
	}
	if err := svcRestart.RevokeUser(ctxRestart, owner, netID, alice.ID, "192.0.2.2"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("post-restart RevokeUser on crashed alice: got %v, want ErrConflict", err)
	}
	if _, err := svcRestart.CreateDevice(ctxRestart, owner, netID, alice.ID, users.CreateDeviceInput{
		Kind: users.DeviceKindLinux, Label: "blocked", Manual: true,
	}, "192.0.2.2"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("post-restart CreateDevice on crashed alice: got %v, want ErrConflict", err)
	}

	// Bob (crashed after SubmitUserTombstone): post-restart UpdateUser must NOT
	// submit a UserPut that would resurrect bob in the oplog.
	active := users.UserStatusActive
	if _, err := svcRestart.UpdateUser(ctxRestart, owner, netID, bob.ID, users.UpdateUserInput{Status: &active}, "192.0.2.2"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("post-restart UpdateUser on crashed-revoke bob: got %v, want ErrConflict", err)
	}
	if err := svcRestart.RevokeUser(ctxRestart, owner, netID, bob.ID, "192.0.2.2"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("post-restart RevokeUser on crashed-revoke bob: got %v, want ErrConflict", err)
	}

	// devA and devB (crashed after SubmitDeviceRevoke/Tombstone): fail closed across restart.
	if err := svcRestart.RevokeDevice(ctxRestart, owner, netID, devA.ID, users.RevokeDeviceInput{Mode: users.RevokeModeTombstone}, "192.0.2.2"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("post-restart RevokeDevice on crashed devA: got %v, want ErrConflict", err)
	}
	if err := svcRestart.RevokeDevice(ctxRestart, owner, netID, devB.ID, users.RevokeDeviceInput{Mode: users.RevokeModeRevoke}, "192.0.2.2"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("post-restart RevokeDevice on crashed devB: got %v, want ErrConflict", err)
	}

	if sub.opCount() != opsBefore {
		t.Fatalf("post-restart blocked calls must not submit any ops: got %d, want %d", sub.opCount(), opsBefore)
	}

	// Unrelated user carol is unaffected and still updates cleanly after restart.
	carolName := "carol-updated"
	updatedCarol, err := svcRestart.UpdateUser(ctxRestart, owner, netID, carol.ID, users.UpdateUserInput{DisplayName: &carolName}, "192.0.2.2")
	if err != nil || updatedCarol.DisplayName != carolName {
		t.Fatalf("unrelated user carol update after restart: u=%+v err=%v", updatedCarol, err)
	}
}

func TestUsersMonotonicOpTimeAcrossRestartWithClockSkew(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "users-clockskew.sqlite")
	ctxA, _ := openSharedSQLiteInstance(t, dbPath, true)
	ctxB, _ := openSharedSQLiteInstance(t, dbPath, false)

	now := time.Unix(1_700_000_000, 0).UTC()
	sub, netID := newRecordingUsersSubmitter(t, now)
	seedUsersNetwork(t, ctxA, netID, now)

	policy := authz.NewDefaultPolicy()
	owner := &authz.Subject{
		OperatorID:   1,
		Handle:       "owner",
		GlobalRole:   authz.RoleOwner,
		NetworkRoles: map[string]authz.Role{netID: authz.RoleOwner},
	}
	resolver := func(context.Context, string) (users.Submitter, error) { return sub, nil }

	svcA := users.NewService(dbstore.UsersStore{}, nil, resolver, policy, fixedDomainClock(now), &deterministicSeqReader{b: 1})
	alice, err := svcA.CreateUser(ctxA, owner, netID, users.CreateUserInput{DisplayName: "alice"}, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	suspended := users.UserStatusSuspended
	aliceSusp, err := svcA.UpdateUser(ctxA, owner, netID, alice.ID, users.UpdateUserInput{Status: &suspended}, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	dev, err := svcA.CreateDevice(ctxA, owner, netID, alice.ID, users.CreateDeviceInput{
		Kind: users.DeviceKindLinux, Label: "laptop", Manual: true,
	}, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}

	// Simulate restart with a brand-new Service whose wall clock is 10 seconds
	// BEHIND Instance A. Persisted op_time must keep every subsequent HLC
	// strictly monotonic so LWW updates and tombstones win in core/oplog.
	svcB := users.NewService(dbstore.UsersStore{}, nil, resolver, policy, fixedDomainClock(now.Add(-10*time.Second)), &deterministicSeqReader{b: 40})
	active := users.UserStatusActive
	aliceAct, err := svcB.UpdateUser(ctxB, owner, netID, alice.ID, users.UpdateUserInput{Status: &active}, "192.0.2.2")
	if err != nil {
		t.Fatalf("post-restart activate with skewed clock: %v", err)
	}
	if aliceAct.OpTime <= aliceSusp.OpTime {
		t.Fatalf("expected monotonic op_time across restart: %d <= %d", aliceAct.OpTime, aliceSusp.OpTime)
	}
	_, cst := sub.eval(t, now.Add(5*time.Second))
	if len(cst.Users) != 1 || cst.Users[0].Status != compile.UserActive {
		t.Fatalf("expected oplog user active after skewed-clock activate, got %+v", cst.Users)
	}

	// Tombstone device and user under skewed clock must still beat prior puts in oplog.
	if err := svcB.RevokeDevice(ctxB, owner, netID, dev.ID, users.RevokeDeviceInput{Mode: users.RevokeModeTombstone}, "192.0.2.2"); err != nil {
		t.Fatalf("skewed-clock device tombstone: %v", err)
	}
	if err := svcB.RevokeUser(ctxB, owner, netID, alice.ID, "192.0.2.2"); err != nil {
		t.Fatalf("skewed-clock user tombstone: %v", err)
	}
	_, cst = sub.eval(t, now.Add(5*time.Second))
	if len(cst.Users) != 0 || len(cst.Devices) != 0 {
		t.Fatalf("expected 0 users and 0 devices after skewed-clock tombstones, got users=%+v devices=%+v", cst.Users, cst.Devices)
	}
}
