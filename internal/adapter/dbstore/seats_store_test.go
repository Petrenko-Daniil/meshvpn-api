package dbstore_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"strings"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/console"
	"go.laravel.com/db"
	"meshvpn.local/admin-api/commands"

	"meshvpn.local/admin-api/database/migrations"
	"meshvpn.local/admin-api/internal/adapter/dbstore"
	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/seats"
	"meshvpn.local/admin-api/internal/domain/signing"
	"meshvpn.local/admin-api/internal/testenv"
	"meshvpn.local/core/chain"
	meshcrypto "meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

type fixedDomainClock time.Time

func (c fixedDomainClock) NowUTC(context.Context) time.Time { return time.Time(c).UTC() }

func openSharedDBInstance(t *testing.T, dbURL string, migrate bool) (context.Context, *db.DB) {
	t.Helper()
	conn := testenv.OpenDB(t, dbURL)
	ctx := conn.Context(context.Background())
	if migrate {
		if _, err := (db.Migrator{DB: conn, Migrations: migrations.All}).Migrate(ctx); err != nil {
			t.Fatalf("migrate %s: %v", dbURL, err)
		}
	}
	return ctx, conn
}

type blockingSubmitter struct {
	mu      gosync.Mutex
	calls   []controlplane.SeatLeasePut
	entered chan struct{}
	release chan struct{}
	once    gosync.Once
	nextTag byte
}

func (b *blockingSubmitter) SubmitSeatLeasePut(_ context.Context, in controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	b.mu.Lock()
	b.calls = append(b.calls, in)
	b.nextTag++
	tag := b.nextTag
	b.mu.Unlock()

	if b.entered != nil {
		b.once.Do(func() { close(b.entered) })
	}
	if b.release != nil {
		<-b.release
	}
	h := oplog.Hash(bytes.Repeat([]byte{tag}, 32))
	return &sync.SubmitOpResponse{Version: sync.ProtocolVersion, Status: sync.SubmitAccepted, OpHash: h[:]}, h, nil
}

func (b *blockingSubmitter) SubmitSeatLeaseTombstone(context.Context, controlplane.SeatLeaseTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
	h := oplog.Hash(bytes.Repeat([]byte{0xee}, 32))
	return &sync.SubmitOpResponse{Version: sync.ProtocolVersion, Status: sync.SubmitAccepted, OpHash: h[:]}, h, nil
}

func TestSeatsStoreConcurrentIssueAcrossInstances(t *testing.T) {
	dbURL, _ := testenv.NewIsolatedDB(t, "seats_issue")
	ctxA, _ := openSharedDBInstance(t, dbURL, true)
	ctxB, _ := openSharedDBInstance(t, dbURL, false)

	now := time.Unix(1_700_000_000, 0).UTC()
	netID := strings.Repeat("11", 32)
	resID := strings.Repeat("22", 16)
	holderA := strings.Repeat("aa", 32)
	holderB := strings.Repeat("bb", 32)

	if err := db.Table("networks").Insert(ctxA, db.Values{
		"id":             netID,
		"name":           "shared-net",
		"authority_node": "192.0.2.10:8443",
		"peers_count":    1,
		"region":         "eu-central",
		"created_at":     now,
		"updated_at":     now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("resources").InsertGetID(ctxA, db.Values{
		"network_id":    netID,
		"resource_id":   resID,
		"label":         "pool-1",
		"kind":          "ext_sub",
		"delivery":      "gateway",
		"capacity_mode": "fixed",
		"capacity":      4,
		"source_gen":    1,
		"status":        "active",
		"tags_json":     "[]",
		"updated_at_ms": now.UnixMilli(),
		"created_at":    now,
		"updated_at":    now,
	}); err != nil {
		t.Fatal(err)
	}

	sub := &blockingSubmitter{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	policy := authz.NewDefaultPolicy()
	owner := &authz.Subject{
		OperatorID:   1,
		Handle:       "op-owner",
		GlobalRole:   authz.RoleOwner,
		NetworkRoles: map[string]authz.Role{netID: authz.RoleOwner},
	}
	resolver := func(context.Context, string) (seats.Submitter, error) { return sub, nil }
	svcA := seats.NewService(dbstore.SeatsStore{}, nil, resolver, policy, fixedDomainClock(now))
	svcB := seats.NewService(dbstore.SeatsStore{}, nil, resolver, policy, fixedDomainClock(now))

	type result struct {
		lease seats.SeatLease
		err   error
	}
	resA := make(chan result, 1)
	resB := make(chan result, 1)

	// Start instance A first and pause it inside SubmitSeatLeasePut (after DB
	// reservation, before CommitSeatReservation). Instance B uses a separate DB
	// pool and must conflict without signing or submitting a second lease.
	go func() {
		lease, err := svcA.IssueSeat(ctxA, owner, netID, resID, seats.CreateSeatLeaseInput{
			SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: holderA,
		}, "192.0.2.1")
		resA <- result{lease: lease, err: err}
	}()
	<-sub.entered

	go func() {
		lease, err := svcB.IssueSeat(ctxB, owner, netID, resID, seats.CreateSeatLeaseInput{
			SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: holderB,
		}, "192.0.2.2")
		resB <- result{lease: lease, err: err}
	}()

	bOut := <-resB
	if !errors.Is(bOut.err, domain.ErrConflict) {
		t.Fatalf("instance B while A reserved: got err=%v lease=%+v, want ErrConflict", bOut.err, bOut.lease)
	}

	close(sub.release)
	aOut := <-resA
	if aOut.err != nil {
		t.Fatalf("instance A failed: %v", aOut.err)
	}
	if aOut.lease.LeaseEpoch != 1 {
		t.Fatalf("instance A epoch = %d, want 1", aOut.lease.LeaseEpoch)
	}
	sub.mu.Lock()
	if len(sub.calls) != 1 {
		t.Fatalf("expected strictly 1 SubmitSeatLeasePut call, got %d", len(sub.calls))
	}
	sub.mu.Unlock()

	// Revoke seat 0 (epoch 1), then fire 6 concurrent creations across both
	// instances: strictly one must win with epoch 2 and only one Put is signed.
	if err := svcA.RevokeSeat(ctxA, owner, netID, resID, aOut.lease.ID, "192.0.2.1"); err != nil {
		t.Fatalf("RevokeSeat: %v", err)
	}
	sub2 := &blockingSubmitter{}
	resolver2 := func(context.Context, string) (seats.Submitter, error) { return sub2, nil }
	svcA2 := seats.NewService(dbstore.SeatsStore{}, nil, resolver2, policy, fixedDomainClock(now.Add(time.Second)))
	svcB2 := seats.NewService(dbstore.SeatsStore{}, nil, resolver2, policy, fixedDomainClock(now.Add(time.Second)))

	const workers = 6
	var wg gosync.WaitGroup
	var wins, conflicts atomic.Int64
	start := make(chan struct{})
	winEpochs := make(chan uint64, workers)
	errs := make(chan error, workers)

	for i := range workers {
		wg.Add(1)
		svc := svcA2
		ctx := ctxA
		holder := holderA
		if i%2 == 1 {
			svc = svcB2
			ctx = ctxB
			holder = holderB
		}
		go func() {
			defer wg.Done()
			<-start
			lease, err := svc.IssueSeat(ctx, owner, netID, resID, seats.CreateSeatLeaseInput{
				SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: holder,
			}, "192.0.2.9")
			if err == nil {
				wins.Add(1)
				winEpochs <- lease.LeaseEpoch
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
	close(winEpochs)
	close(errs)

	for err := range errs {
		t.Fatalf("unexpected concurrent IssueSeat error: %v", err)
	}
	if wins.Load() != 1 || conflicts.Load() != workers-1 {
		t.Fatalf("wins=%d conflicts=%d, want wins=1 conflicts=%d", wins.Load(), conflicts.Load(), workers-1)
	}
	gotEpoch := <-winEpochs
	if gotEpoch != 2 {
		t.Fatalf("winner epoch = %d, want 2", gotEpoch)
	}
	sub2.mu.Lock()
	if len(sub2.calls) != 1 || sub2.calls[0].Epoch != 2 {
		t.Fatalf("expected 1 SubmitSeatLeasePut with epoch 2, got %+v", sub2.calls)
	}
	sub2.mu.Unlock()
}

type memSignerStore struct {
	reserveErr error
	mu         gosync.Mutex
	states     map[string]controlplane.SignerState
}

func (m *memSignerStore) GetSigner(_ context.Context, networkID string) (controlplane.SignerState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[networkID]
	if !ok {
		return controlplane.SignerState{}, controlplane.ErrChainConflict
	}
	if st.PendingOp != nil {
		p := *st.PendingOp
		p.Op = bytes.Clone(st.PendingOp.Op)
		st.PendingOp = &p
	}
	return st, nil
}

func (m *memSignerStore) SaveSigner(_ context.Context, st controlplane.SignerState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.states[st.NetworkID] = st
	return nil
}

func (m *memSignerStore) ReservePendingOp(_ context.Context, networkID string, incarnation, expectedLastSeq uint64, pending controlplane.PendingOp) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.reserveErr != nil {
		return m.reserveErr
	}
	st, ok := m.states[networkID]
	if !ok {
		return controlplane.ErrChainConflict
	}
	if st.PendingOp != nil {
		return controlplane.ErrPendingOpExists
	}
	if st.Incarnation != incarnation || st.LastSeq != expectedLastSeq {
		return controlplane.ErrChainConflict
	}
	p := pending
	p.Op = bytes.Clone(pending.Op)
	st.PendingOp = &p
	m.states[networkID] = st
	return nil
}

func (m *memSignerStore) CommitPendingOp(_ context.Context, networkID string, incarnation, seq uint64, opHash string, updatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[networkID]
	if !ok || st.PendingOp == nil || st.PendingOp.Incarnation != incarnation || st.PendingOp.Seq != seq || st.PendingOp.OpHash != opHash {
		return controlplane.ErrChainConflict
	}
	st.LastSeq = seq
	st.PrevOpHash = opHash
	st.PendingOp = nil
	st.UpdatedAt = updatedAt
	m.states[networkID] = st
	return nil
}

func (m *memSignerStore) ClearPendingOp(_ context.Context, networkID string, incarnation, seq uint64, opHash string, updatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[networkID]
	if !ok || st.PendingOp == nil || st.PendingOp.Incarnation != incarnation || st.PendingOp.Seq != seq || st.PendingOp.OpHash != opHash {
		return controlplane.ErrChainConflict
	}
	st.PendingOp = nil
	st.UpdatedAt = updatedAt
	m.states[networkID] = st
	return nil
}

func (m *memSignerStore) UpdateChainHead(_ context.Context, networkID string, _, _, newSeq uint64, prevOpHash string, updatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.states[networkID]
	st.LastSeq = newSeq
	st.PrevOpHash = prevOpHash
	st.UpdatedAt = updatedAt
	m.states[networkID] = st
	return nil
}

func (m *memSignerStore) StartNewIncarnation(_ context.Context, networkID string, incarnation uint64, updatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.states[networkID]
	st.Incarnation = incarnation
	st.LastSeq = 0
	st.PrevOpHash = ""
	st.PendingOp = nil
	st.UpdatedAt = updatedAt
	m.states[networkID] = st
	return nil
}

type flakyAuthorityClient struct {
	mu       gosync.Mutex
	dropNext bool
	calls    [][]byte
	auth     *sync.Authority
	caller   sync.Caller
}

func (c *flakyAuthorityClient) SubmitOp(_ context.Context, req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
	c.mu.Lock()
	c.calls = append(c.calls, bytes.Clone(req.Op))
	drop := c.dropNext
	c.dropNext = false
	c.mu.Unlock()
	resp, err := c.auth.SubmitOp(c.caller, req)
	if err != nil {
		return nil, err
	}
	if drop {
		return nil, fmt.Errorf("%w: connection reset", controlplane.ErrAmbiguousSubmit)
	}
	return resp, nil
}

func (c *flakyAuthorityClient) SyncDigest(_ context.Context, req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
	return c.auth.SyncDigest(c.caller, req)
}

func (c *flakyAuthorityClient) SyncOps(_ context.Context, req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
	return c.auth.SyncOps(c.caller, req)
}

func TestSeatReservationDoesNotBreakPendingOpRetry(t *testing.T) {
	rootKey, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{1}, meshcrypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	svcKey, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{2}, meshcrypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	nowHLC := hlc.New(now.UnixMilli(), 0)

	c := chain.New()
	keyDef := func(k meshcrypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}
	}
	genesis := &chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     keyDef(rootKey, chain.RoleRoot, 100, chain.ScopeChain, "res:write"),
		Params:  &chain.Params{NetworkName: "retry-net", ChainThreshold: 100},
		Created: nowHLC.Uint64(),
	}
	if err := genesis.Sign(rootKey); err != nil {
		t.Fatal(err)
	}
	gRaw, _ := genesis.Encode()
	if _, err := c.Add(gRaw); err != nil {
		t.Fatal(err)
	}
	netID, _ := genesis.Hash()

	addKey := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    netID[:],
		Key:     keyDef(svcKey, chain.RoleService, 0, "res:lease"),
		Created: nowHLC.Uint64() + 1,
	}
	if err := addKey.Sign(rootKey); err != nil {
		t.Fatal(err)
	}
	aRaw, _ := addKey.Encode()
	if _, err := c.Add(aRaw); err != nil {
		t.Fatal(err)
	}
	head, _ := addKey.Hash()
	st, ok := c.State(head)
	if !ok {
		t.Fatal("missing chain state")
	}

	del, err := signing.NewDelegatedSigner(st, netID, head, svcKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	netHex := hex.EncodeToString(netID[:])
	svcKID := del.KeyID()
	signerStore := &memSignerStore{
		states: map[string]controlplane.SignerState{
			netHex: {
				NetworkID:   netHex,
				KeyID:       hex.EncodeToString(svcKID[:]),
				KeyRole:     "service",
				Incarnation: 1,
			},
		},
	}
	authStore := sync.NewMemStore()
	if _, err := authStore.AddAUMsAtomic([][]byte{gRaw, aRaw}); err != nil {
		t.Fatal(err)
	}
	authority := sync.NewAuthority(sync.AuthorityConfig{
		NetworkID:   netID,
		AuthorityID: [32]byte{0x01},
		Store:       authStore,
		HLC:         hlc.NewClock(func() int64 { return now.UnixMilli() }),
	})
	authClient := &flakyAuthorityClient{
		dropNext: true,
		auth:     authority,
		caller:   sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(svcKID[:])},
	}
	submitter, err := controlplane.NewSubmitter(signer, signerStore, authClient, fixedDomainClock(now))
	if err != nil {
		t.Fatal(err)
	}

	dbURL, _ := testenv.NewIsolatedDB(t, "seats_retry")
	ctx, _ := openSharedDBInstance(t, dbURL, true)
	resID := strings.Repeat("aa", 16)
	nodeA := strings.Repeat("bb", 32)
	nodeB := strings.Repeat("cc", 32)

	if err := db.Table("networks").Insert(ctx, db.Values{
		"id":             netHex,
		"name":           "retry-net",
		"authority_node": "192.0.2.10:8443",
		"peers_count":    1,
		"region":         "eu-central",
		"created_at":     now,
		"updated_at":     now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("resources").InsertGetID(ctx, db.Values{
		"network_id":    netHex,
		"resource_id":   resID,
		"label":         "pool-retry",
		"kind":          "ext_sub",
		"delivery":      "gateway",
		"capacity_mode": "unlimited",
		"source_gen":    1,
		"status":        "active",
		"tags_json":     "[]",
		"updated_at_ms": now.UnixMilli(),
		"created_at":    now,
		"updated_at":    now,
	}); err != nil {
		t.Fatal(err)
	}

	owner := &authz.Subject{
		OperatorID:   1,
		Handle:       "op-owner",
		GlobalRole:   authz.RoleOwner,
		NetworkRoles: map[string]authz.Role{netHex: authz.RoleOwner},
	}
	svc := seats.NewService(dbstore.SeatsStore{}, nil, func(context.Context, string) (seats.Submitter, error) {
		return submitter, nil
	}, authz.NewDefaultPolicy(), fixedDomainClock(now))

	// First IssueSeat on seat 0 fails ambiguously after reserving PendingOp.
	if _, err := svc.IssueSeat(ctx, owner, netHex, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: nodeA,
	}, "192.0.2.1"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("first IssueSeat: got %v, want ErrUnavailable", err)
	}

	// Issuing seat 1 first resends the stored seat-0 op with identical bytes
	// (authority answers duplicate/accepted), and only then signs seat 1.
	lease1, err := svc.IssueSeat(ctx, owner, netHex, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 1, HolderKind: seats.HolderKindNode, HolderID: nodeB,
	}, "192.0.2.1")
	if err != nil {
		t.Fatalf("seat 1 while pending: %v", err)
	}
	if lease1.LeaseEpoch != 1 {
		t.Fatalf("seat 1 epoch = %d, want 1", lease1.LeaseEpoch)
	}
	if len(authClient.calls) != 3 || !bytes.Equal(authClient.calls[0], authClient.calls[1]) {
		t.Fatalf("expected pending op resent before new op, got %d calls", len(authClient.calls))
	}

	// Seat 0's reservation is not resolved by the seats layer yet (follow-up to MESH-184), so a conflicting put stays blocked.
	if _, err := svc.IssueSeat(ctx, owner, netHex, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: nodeB,
	}, "192.0.2.1"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("seat 0 after RetryPending: got %v, want ErrConflict", err)
	}
}

type blockingRevokeSubmitter struct {
	mu      gosync.Mutex
	calls   []controlplane.SeatLeaseTombstone
	entered chan struct{}
	release chan struct{}
	once    gosync.Once
}

func (b *blockingRevokeSubmitter) SubmitSeatLeasePut(context.Context, controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	h := oplog.Hash(bytes.Repeat([]byte{0x11}, 32))
	return &sync.SubmitOpResponse{Version: sync.ProtocolVersion, Status: sync.SubmitAccepted, OpHash: h[:]}, h, nil
}

func (b *blockingRevokeSubmitter) SubmitSeatLeaseTombstone(_ context.Context, in controlplane.SeatLeaseTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
	b.mu.Lock()
	b.calls = append(b.calls, in)
	b.mu.Unlock()
	if b.entered != nil {
		b.once.Do(func() { close(b.entered) })
	}
	if b.release != nil {
		<-b.release
	}
	h := oplog.Hash(bytes.Repeat([]byte{0xee}, 32))
	return &sync.SubmitOpResponse{Version: sync.ProtocolVersion, Status: sync.SubmitAccepted, OpHash: h[:]}, h, nil
}

func TestSeatsStoreConcurrentRevokeAndNegativeCapacity(t *testing.T) {
	dbURL, _ := testenv.NewIsolatedDB(t, "seats_revoke")
	ctxA, _ := openSharedDBInstance(t, dbURL, true)
	ctxB, _ := openSharedDBInstance(t, dbURL, false)

	now := time.Unix(1_700_000_000, 0).UTC()
	netID := strings.Repeat("33", 32)
	resID := strings.Repeat("44", 16)
	negResID := strings.Repeat("55", 16)
	holder := strings.Repeat("aa", 32)

	if err := db.Table("networks").Insert(ctxA, db.Values{
		"id":             netID,
		"name":           "revoke-net",
		"authority_node": "192.0.2.10:8443",
		"peers_count":    1,
		"region":         "eu-central",
		"created_at":     now,
		"updated_at":     now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("resources").InsertGetID(ctxA, db.Values{
		"network_id":    netID,
		"resource_id":   resID,
		"label":         "pool-revoke",
		"kind":          "ext_sub",
		"delivery":      "gateway",
		"capacity_mode": "fixed",
		"capacity":      2,
		"source_gen":    1,
		"status":        "active",
		"tags_json":     "[]",
		"updated_at_ms": now.UnixMilli(),
		"created_at":    now,
		"updated_at":    now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("resources").InsertGetID(ctxA, db.Values{
		"network_id":    netID,
		"resource_id":   negResID,
		"label":         "pool-neg",
		"kind":          "ext_sub",
		"delivery":      "gateway",
		"capacity_mode": "fixed",
		"capacity":      -1,
		"source_gen":    1,
		"status":        "active",
		"tags_json":     "[]",
		"updated_at_ms": now.UnixMilli(),
		"created_at":    now,
		"updated_at":    now,
	}); err != nil {
		t.Fatal(err)
	}

	sub := &blockingRevokeSubmitter{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	policy := authz.NewDefaultPolicy()
	owner := &authz.Subject{
		OperatorID:   1,
		Handle:       "op-owner",
		GlobalRole:   authz.RoleOwner,
		NetworkRoles: map[string]authz.Role{netID: authz.RoleOwner},
	}
	resolver := func(context.Context, string) (seats.Submitter, error) { return sub, nil }
	svcA := seats.NewService(dbstore.SeatsStore{}, nil, resolver, policy, fixedDomainClock(now))
	svcB := seats.NewService(dbstore.SeatsStore{}, nil, resolver, policy, fixedDomainClock(now))

	// Negative fixed capacity must fail validation instead of wrapping to MaxUint64.
	if _, err := svcA.IssueSeat(ctxA, owner, netID, negResID, seats.CreateSeatLeaseInput{
		SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: holder,
	}, "192.0.2.1"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("negative fixed capacity: got err=%v, want ErrInvalidInput", err)
	}

	lease, err := svcA.IssueSeat(ctxA, owner, netID, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: holder,
	}, "192.0.2.1")
	if err != nil {
		t.Fatalf("IssueSeat: %v", err)
	}

	errA := make(chan error, 1)
	errB := make(chan error, 1)
	go func() {
		errA <- svcA.RevokeSeat(ctxA, owner, netID, resID, lease.ID, "192.0.2.1")
	}()
	<-sub.entered
	go func() {
		errB <- svcB.RevokeSeat(ctxB, owner, netID, resID, lease.ID, "192.0.2.2")
	}()

	bErr := <-errB
	if !errors.Is(bErr, domain.ErrConflict) {
		t.Fatalf("concurrent RevokeSeat B while A in flight: got %v, want ErrConflict", bErr)
	}
	close(sub.release)
	if aErr := <-errA; aErr != nil {
		t.Fatalf("RevokeSeat A failed: %v", aErr)
	}
	sub.mu.Lock()
	if len(sub.calls) != 1 {
		t.Fatalf("expected strictly 1 SubmitSeatLeaseTombstone call, got %d", len(sub.calls))
	}
	sub.mu.Unlock()

	// Calling MarkSeatReleased directly on an already-released seat must return ErrConflict.
	if err := (dbstore.SeatsStore{}).MarkSeatReleased(ctxA, netID, resID, lease.ID, now.Add(time.Second).UnixMilli()); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("MarkSeatReleased on released seat: got %v, want ErrConflict", err)
	}
}

type raceSyncMissingClient struct {
	entered chan struct{}
	release chan struct{}
}

func (c *raceSyncMissingClient) SubmitOp(_ context.Context, req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
	op, err := oplog.Decode(req.Op)
	if err != nil {
		return nil, err
	}
	h, err := op.Hash()
	if err != nil {
		return nil, err
	}
	close(c.entered)
	<-c.release
	return &sync.SubmitOpResponse{Version: sync.ProtocolVersion, Status: sync.SubmitAccepted, OpHash: h[:]}, nil
}

func (c *raceSyncMissingClient) SyncDigest(_ context.Context, req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
	dig, _ := sync.OpsDigest(nil)
	return &sync.SyncDigestResponse{
		Version:   sync.ProtocolVersion,
		NetworkID: bytes.Clone(req.NetworkID),
		ChainHead: bytes.Repeat([]byte{0x01}, 32),
		OpsDigest: bytes.Clone(dig[:]),
		OpCount:   0,
	}, nil
}

func (c *raceSyncMissingClient) SyncOps(_ context.Context, req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
	return &sync.SyncOpsResponse{
		Version:    sync.ProtocolVersion,
		NetworkID:  bytes.Clone(req.NetworkID),
		MissingIDs: req.OpIDs,
	}, nil
}

func TestIssueSeatDoesNotFalseConfirmWhenLastSeqAdvancesWithoutAuthorityOp(t *testing.T) {
	rootKey, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{7}, meshcrypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	svcKey, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{8}, meshcrypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	nowHLC := hlc.New(now.UnixMilli(), 0)

	c := chain.New()
	keyDef := func(k meshcrypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}
	}
	genesis := &chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     keyDef(rootKey, chain.RoleRoot, 100, chain.ScopeChain, "res:write"),
		Params:  &chain.Params{NetworkName: "seats-hash-net", ChainThreshold: 100},
		Created: nowHLC.Uint64(),
	}
	if err := genesis.Sign(rootKey); err != nil {
		t.Fatal(err)
	}
	gRaw, _ := genesis.Encode()
	if _, err := c.Add(gRaw); err != nil {
		t.Fatal(err)
	}
	netID, _ := genesis.Hash()
	addKey := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    netID[:],
		Key:     keyDef(svcKey, chain.RoleService, 0, "res:lease"),
		Created: nowHLC.Uint64() + 1,
	}
	if err := addKey.Sign(rootKey); err != nil {
		t.Fatal(err)
	}
	aRaw, _ := addKey.Encode()
	if _, err := c.Add(aRaw); err != nil {
		t.Fatal(err)
	}
	head, _ := addKey.Hash()
	st, ok := c.State(head)
	if !ok {
		t.Fatal("missing chain state")
	}

	del, err := signing.NewDelegatedSigner(st, netID, head, svcKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	netHex := hex.EncodeToString(netID[:])
	svcKID := del.KeyID()
	signerStore := &memSignerStore{
		states: map[string]controlplane.SignerState{
			netHex: {
				NetworkID:   netHex,
				KeyID:       hex.EncodeToString(svcKID[:]),
				KeyRole:     "service",
				Incarnation: 1,
			},
		},
	}
	authClient := &raceSyncMissingClient{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	submitter, err := controlplane.NewSubmitter(signer, signerStore, authClient, fixedDomainClock(now))
	if err != nil {
		t.Fatal(err)
	}

	dbURL, _ := testenv.NewIsolatedDB(t, "seats_lastseq_hash")
	ctx, _ := openSharedDBInstance(t, dbURL, true)
	resID := strings.Repeat("aa", 16)
	nodeA := strings.Repeat("bb", 32)
	if err := db.Table("networks").Insert(ctx, db.Values{
		"id": netHex, "name": "seats-hash-net", "authority_node": "192.0.2.10:8443",
		"peers_count": 1, "region": "eu-central", "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("resources").InsertGetID(ctx, db.Values{
		"network_id": netHex, "resource_id": resID, "label": "pool", "kind": "ext_sub",
		"delivery": "gateway", "capacity_mode": "unlimited", "source_gen": 1,
		"status": "active", "tags_json": "[]", "updated_at_ms": now.UnixMilli(),
		"created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}

	owner := &authz.Subject{
		OperatorID: 1, Handle: "op-owner", GlobalRole: authz.RoleOwner,
		NetworkRoles: map[string]authz.Role{netHex: authz.RoleOwner},
	}
	svc := seats.NewService(dbstore.SeatsStore{}, nil, func(context.Context, string) (seats.Submitter, error) {
		return submitter, nil
	}, authz.NewDefaultPolicy(), fixedDomainClock(now))

	errCh := make(chan error, 1)
	go func() {
		_, err := svc.IssueSeat(ctx, owner, netHex, resID, seats.CreateSeatLeaseInput{
			SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: nodeA,
		}, "192.0.2.1")
		errCh <- err
	}()
	<-authClient.entered

	// Clear pending op and advance LastSeq=2 with another hash while op is absent from authority.
	cur, err := signerStore.GetSigner(ctx, netHex)
	if err != nil || cur.PendingOp == nil {
		t.Fatalf("expected pending op: %+v err=%v", cur, err)
	}
	if err := signerStore.ClearPendingOp(ctx, netHex, 1, 1, cur.PendingOp.OpHash, now); err != nil {
		t.Fatal(err)
	}
	if err := signerStore.UpdateChainHead(ctx, netHex, 1, 0, 2, strings.Repeat("ff", 32), now); err != nil {
		t.Fatal(err)
	}
	close(authClient.release)

	gotErr := <-errCh
	if !errors.Is(gotErr, domain.ErrUnavailable) {
		t.Fatalf("IssueSeat when LastSeq > pending.Seq and op missing in authority: got %v, want ErrUnavailable", gotErr)
	}
	leases, err := (dbstore.SeatsStore{}).ListSeats(ctx, netHex, resID)
	if err != nil || len(leases) != 0 {
		t.Fatalf("must not commit unconfirmed seat lease, got %+v err=%v", leases, err)
	}
	// Seat reservation must be retained so another caller cannot re-issue the same epoch.
	if _, err := svc.IssueSeat(ctx, owner, netHex, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: nodeA,
	}, "192.0.2.1"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected seat 0 reservation retained (ErrConflict), got %v", err)
	}
}

func (*blockingSubmitter) ReconcileSeat(context.Context, oplog.Hash, string, uint8) (bool, error) {
	return true, nil
}
func (*blockingRevokeSubmitter) ReconcileSeat(context.Context, oplog.Hash, string, uint8) (bool, error) {
	return true, nil
}

type reconcilableAuthorityClient struct {
	auth   *sync.Authority
	caller sync.Caller
	mode   string
}

func (c *reconcilableAuthorityClient) SubmitOp(_ context.Context, req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
	switch c.mode {
	case "timeout-not-applied":
		return nil, controlplane.ErrAmbiguousSubmit
	case "reject":
		return &sync.SubmitOpResponse{Status: sync.SubmitRejected}, nil
	}
	res, err := c.auth.SubmitOp(c.caller, req)
	if c.mode == "timeout-applied" && err == nil {
		return nil, controlplane.ErrAmbiguousSubmit
	}
	return res, err
}
func (c *reconcilableAuthorityClient) SyncDigest(_ context.Context, req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
	return c.auth.SyncDigest(c.caller, req)
}
func (c *reconcilableAuthorityClient) SyncOps(_ context.Context, req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
	return c.auth.SyncOps(c.caller, req)
}

func newTestDelegatedSubmitter(t *testing.T, authClient *reconcilableAuthorityClient, now time.Time) (string, *controlplane.Submitter, *memSignerStore) {
	t.Helper()
	rootKey, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{11}, meshcrypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	svcKey, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{12}, meshcrypto.SeedSize))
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
		Key:     keyDef(rootKey, chain.RoleRoot, 100, chain.ScopeChain, "res:write"),
		Params:  &chain.Params{NetworkName: "reconcile-net", ChainThreshold: 100},
		Created: nowHLC.Uint64(),
	}
	if err := genesis.Sign(rootKey); err != nil {
		t.Fatal(err)
	}
	gRaw, _ := genesis.Encode()
	if _, err := c.Add(gRaw); err != nil {
		t.Fatal(err)
	}
	netID, _ := genesis.Hash()
	addKey := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    netID[:],
		Key:     keyDef(svcKey, chain.RoleService, 0, "res:lease"),
		Created: nowHLC.Uint64() + 1,
	}
	if err := addKey.Sign(rootKey); err != nil {
		t.Fatal(err)
	}
	aRaw, _ := addKey.Encode()
	if _, err := c.Add(aRaw); err != nil {
		t.Fatal(err)
	}
	head, _ := addKey.Hash()
	st, ok := c.State(head)
	if !ok {
		t.Fatal("missing chain state")
	}
	del, err := signing.NewDelegatedSigner(st, netID, head, svcKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	netHex := hex.EncodeToString(netID[:])
	svcKID := del.KeyID()
	signerStore := &memSignerStore{
		states: map[string]controlplane.SignerState{
			netHex: {
				NetworkID:   netHex,
				KeyID:       hex.EncodeToString(svcKID[:]),
				KeyRole:     "service",
				Incarnation: 1,
			},
		},
	}
	store := sync.NewMemStore()
	if _, err := store.AddAUMsAtomic([][]byte{gRaw, aRaw}); err != nil {
		t.Fatal(err)
	}
	authClient.auth = sync.NewAuthority(sync.AuthorityConfig{NetworkID: netID, AuthorityID: [32]byte{1}, Store: store, Clock: fixedSyncClock(now.UnixMilli())})
	authClient.caller = sync.Caller{Role: sync.CallerAdmin, ID: "test"}
	submitter, err := controlplane.NewSubmitter(signer, signerStore, authClient, fixedDomainClock(now))
	if err != nil {
		t.Fatal(err)
	}
	return netHex, submitter, signerStore
}

func TestSeatStoreReconcileTimeoutAppliedAndUnknown(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	authClient := &reconcilableAuthorityClient{

		mode: "timeout-applied",
	}
	netHex, submitter, signerStore := newTestDelegatedSubmitter(t, authClient, now)

	dbURL, _ := testenv.NewIsolatedDB(t, "seats_reconcile")
	ctx, _ := openSharedDBInstance(t, dbURL, true)
	resID := strings.Repeat("aa", 16)
	nodeA := strings.Repeat("bb", 32)
	nodeB := strings.Repeat("cc", 32)

	if err := db.Table("networks").Insert(ctx, db.Values{
		"id": netHex, "name": "reconcile-net", "authority_node": "192.0.2.10:8443",
		"peers_count": 1, "region": "eu-central", "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("resources").InsertGetID(ctx, db.Values{
		"network_id": netHex, "resource_id": resID, "label": "pool-rec", "kind": "ext_sub",
		"delivery": "gateway", "capacity_mode": "unlimited", "source_gen": 1,
		"status": "active", "tags_json": "[]", "updated_at_ms": now.UnixMilli(),
		"created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}

	owner := &authz.Subject{
		OperatorID: 1, Handle: "op-owner", GlobalRole: authz.RoleOwner,
		NetworkRoles: map[string]authz.Role{netHex: authz.RoleOwner},
	}
	svc := seats.NewService(dbstore.SeatsStore{}, nil, func(context.Context, string) (seats.Submitter, error) {
		return submitter, nil
	}, authz.NewDefaultPolicy(), fixedDomainClock(now))

	// A failed reserve with an unchanged, empty signer slot must allow retry.
	signerStore.reserveErr = errors.New("temporary database failure")
	if _, err := svc.IssueSeat(ctx, owner, netHex, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: nodeB,
	}, ""); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("reserve error: %v", err)
	}
	if rows, err := (dbstore.SeatsStore{}).ListSeatReservations(ctx, netHex); err != nil || len(rows) != 0 {
		t.Fatalf("stranded reservation: %v, %v", rows, err)
	}
	signerStore.reserveErr = nil

	// 1. Timeout-but-applied on seat 0.
	if _, err := svc.IssueSeat(ctx, owner, netHex, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 0, HolderKind: seats.HolderKindNode, HolderID: nodeA,
	}, "192.0.2.1"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("seat 0 timeout-applied: got %v, want ErrUnavailable", err)
	}

	// Reservation persisted as ambiguous with op hash and metadata.
	amb, err := (dbstore.SeatsStore{}).ListSeatReservations(ctx, netHex)
	if err != nil || len(amb) != 1 || amb[0].PendingOpHash == "" || amb[0].ReservationID < 1 {
		t.Fatalf("expected 1 ambiguous reservation for seat 0, got %+v err=%v", amb, err)
	}

	// Authority recovers and answers SubmitDuplicate -> ReconcileReservations commits seat 0!
	authClient.mode = "accept"
	rep, err := svc.ReconcileReservations(ctx, netHex)
	if err != nil || rep.Committed != 1 || rep.Pending != 0 {
		t.Fatalf("reconcile timeout-applied: rep=%+v err=%v", rep, err)
	}
	leases, err := (dbstore.SeatsStore{}).ListSeats(ctx, netHex, resID)
	if err != nil || len(leases) != 1 || leases[0].HolderID != nodeA || leases[0].SeatIdx != 0 {
		t.Fatalf("expected committed seat 0 for nodeA, got %+v err=%v", leases, err)
	}

	// 2. Timeout-not-applied on seat 1.
	authClient.mode = "timeout-not-applied"
	if _, err := svc.IssueSeat(ctx, owner, netHex, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 1, HolderKind: seats.HolderKindNode, HolderID: nodeA,
	}, "192.0.2.1"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("seat 1 timeout-not-applied: got %v, want ErrUnavailable", err)
	}

	// While authority still times out, reservation is NEVER released.
	rep, err = svc.ReconcileReservations(ctx, netHex)
	if err != nil || rep.Pending != 1 || rep.Committed != 0 {
		t.Fatalf("reconcile while still timing out: rep=%+v err=%v", rep, err)
	}

	// A single rejecting peer cannot prove that no other peer received the operation.
	authClient.mode = "reject"
	rep, err = svc.ReconcileReservations(ctx, netHex)
	if err != nil || rep.Pending != 1 {
		t.Fatalf("rejected retry: %+v %v", rep, err)
	}
	if _, err := svc.IssueSeat(ctx, owner, netHex, resID, seats.CreateSeatLeaseInput{SeatIdx: 1, HolderKind: seats.HolderKindNode, HolderID: nodeB}, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("duplicate issue: %v", err)
	}
	authClient.mode = "accept"
	rep, err = svc.ReconcileReservations(ctx, netHex)
	if err != nil || rep.Committed != 1 {
		t.Fatalf("subsequent acceptance: %+v %v", rep, err)
	}

	// 3. Peer lagging / missing op after LastSeq moved past seq MUST stay ambiguous (never release).
	authClient.mode = "timeout-not-applied"
	if _, err := svc.IssueSeat(ctx, owner, netHex, resID, seats.CreateSeatLeaseInput{
		SeatIdx: 2, HolderKind: seats.HolderKindNode, HolderID: nodeA,
	}, "192.0.2.1"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("seat 2 timeout: got %v, want ErrUnavailable", err)
	}
	cur, err := signerStore.GetSigner(ctx, netHex)
	if err != nil || cur.PendingOp == nil {
		t.Fatalf("expected pending op on seat 2: %+v err=%v", cur, err)
	}
	if err := signerStore.ClearPendingOp(ctx, netHex, cur.PendingOp.Incarnation, cur.PendingOp.Seq, cur.PendingOp.OpHash, now); err != nil {
		t.Fatal(err)
	}
	if err := signerStore.UpdateChainHead(ctx, netHex, cur.PendingOp.Incarnation, cur.LastSeq, cur.PendingOp.Seq+1, strings.Repeat("ee", 32), now); err != nil {
		t.Fatal(err)
	}
	rep, err = svc.ReconcileReservations(ctx, netHex)
	if err != nil || rep.Pending != 1 || rep.Committed != 0 {
		t.Fatalf("peer-lag missing op must stay pending: rep=%+v err=%v", rep, err)
	}
	amb, err = (dbstore.SeatsStore{}).ListSeatReservations(ctx, netHex)
	if err != nil || len(amb) != 1 || amb[0].SeatIdx != 2 {
		t.Fatalf("expected seat 2 reservation retained on peer lag: %+v err=%v", amb, err)
	}
}

func TestClearPendingOpCannotReleaseSeatReservation(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	dbURL, _ := testenv.NewIsolatedDB(t, "signer_clear_seat")
	ctx, _ := openSharedDBInstance(t, dbURL, true)

	rootKey, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{21}, meshcrypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	svcKey, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{22}, meshcrypto.SeedSize))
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
		Version: 1, Kind: chain.KindGenesis,
		Key:     keyDef(rootKey, chain.RoleRoot, 100, chain.ScopeChain, "res:write"),
		Params:  &chain.Params{NetworkName: "clear-seat-net", ChainThreshold: 100},
		Created: nowHLC.Uint64(),
	}
	_ = genesis.Sign(rootKey)
	gRaw, _ := genesis.Encode()
	_, _ = c.Add(gRaw)
	netID, _ := genesis.Hash()
	addKey := &chain.AUM{
		Version: 1, Kind: chain.KindAddKey, Prev: netID[:],
		Key:     keyDef(svcKey, chain.RoleService, 0, "res:lease"),
		Created: nowHLC.Uint64() + 1,
	}
	_ = addKey.Sign(rootKey)
	aRaw, _ := addKey.Encode()
	_, _ = c.Add(aRaw)
	head, _ := addKey.Hash()
	chainState, _ := c.State(head)

	del, err := signing.NewDelegatedSigner(chainState, netID, head, svcKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	resBytes := bytes.Repeat([]byte{0xaa}, 16)
	nodeBytes := bytes.Repeat([]byte{0xbb}, 32)
	_, h, raw, err := signer.SignSeatLeasePutAt(controlplane.SeatLeasePut{
		ResourceID: resBytes,
		SeatIdx:    0,
		Epoch:      1,
		HolderKind: oplog.HolderNode,
		HolderID:   nodeBytes,
		State:      oplog.SeatActive,
		Time:       nowHLC.Uint64() + 2,
	}, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	netHex := hex.EncodeToString(netID[:])
	resHex := hex.EncodeToString(resBytes)
	seatIDBytes := oplog.SeatLeaseID(resBytes, 0, 1)
	seatIDHex := hex.EncodeToString(seatIDBytes[:])
	opHashHex := hex.EncodeToString(h[:])
	svcKID := del.KeyID()

	if err := db.Table("networks").Insert(ctx, db.Values{
		"id": netHex, "name": "clear-seat-net", "authority_node": "192.0.2.10:8443",
		"peers_count": 1, "region": "eu-central", "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("resources").InsertGetID(ctx, db.Values{
		"network_id": netHex, "resource_id": resHex, "label": "pool", "kind": "ext_sub",
		"delivery": "gateway", "capacity_mode": "unlimited", "source_gen": 1,
		"status": "active", "tags_json": "[]", "updated_at_ms": now.UnixMilli(),
		"created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}

	signerStore := dbstore.SignerStore{}
	if err := signerStore.SaveSigner(ctx, controlplane.SignerState{
		NetworkID:           netHex,
		KeyID:               hex.EncodeToString(svcKID[:]),
		KeyRole:             "service",
		Incarnation:         1,
		EncryptedPrivateKey: bytes.Repeat([]byte{1}, 64),
		AuthorityPeers:      []controlplane.AuthorityPeer{},
		CreatedAt:           now,
		UpdatedAt:           now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := signerStore.ReservePendingOp(ctx, netHex, 1, 0, controlplane.PendingOp{
		Incarnation: 1, Seq: 1, OpHash: opHashHex, Op: raw, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	reservation, err := (dbstore.SeatsStore{}).ReserveSeat(ctx, netHex, resHex, seats.ReserveSeatInput{
		SeatIdx: 0, ReservedAt: now.UnixMilli(),
		SeatID: func(uint64) string { return seatIDHex },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := (dbstore.SeatsStore{}).MarkSeatReservationAmbiguous(ctx, netHex, resHex, seatIDHex, seats.PendingSeatReservation{
		ResourceID: resHex, SeatID: seatIDHex, SeatIdx: 0, LeaseEpoch: 1,
		Action: seats.SeatReservationActionIssue, State: seats.SeatReservationStateAmbiguous,
		PendingOpHash: opHashHex, ReservationID: reservation.ReservationID, PendingUpdatedAtMs: now.UnixMilli(),
	}); err != nil {
		t.Fatal(err)
	}

	t.Run("clear preserves reservation", func(t *testing.T) {
		rollback := errors.New("restore pending op for recovery")
		err := db.Transaction(ctx, func(tx context.Context) error {
			if err := signerStore.ClearPendingOp(tx, netHex, 1, 1, opHashHex, now); err != nil {
				return err
			}
			amb, err := (dbstore.SeatsStore{}).ListSeatReservations(tx, netHex)
			if err != nil || len(amb) != 1 {
				return fmt.Errorf("expected preserved reservation, got %v err=%w", amb, err)
			}
			return rollback
		})
		if !errors.Is(err, rollback) {
			t.Fatal(err)
		}
	})
	t.Run("operator recovery", func(t *testing.T) {
		testSignerRecovery(ctx, t, netHex, resHex, opHashHex, seatIDHex)

		// Sign a different seat from the new incarnation with the same key.
		del, err := signing.NewDelegatedSigner(chainState, netID, head, svcKey, 2)
		if err != nil {
			t.Fatal(err)
		}
		fresh, err := controlplane.NewSigner(del, 0, oplog.Hash{})
		if err != nil {
			t.Fatal(err)
		}
		client := &raceSyncMissingClient{entered: make(chan struct{}), release: make(chan struct{})}
		close(client.release)
		sub, err := controlplane.NewSubmitter(fresh, signerStore, client, fixedDomainClock(now))
		if err != nil {
			t.Fatal(err)
		}
		svc := seats.NewService(dbstore.SeatsStore{}, nil, func(context.Context, string) (seats.Submitter, error) { return sub, nil }, authz.NewDefaultPolicy(), fixedDomainClock(now))
		owner := &authz.Subject{OperatorID: 1, GlobalRole: authz.RoleOwner, NetworkRoles: map[string]authz.Role{netHex: authz.RoleOwner}}
		if _, err := svc.IssueSeat(ctx, owner, netHex, resHex, seats.CreateSeatLeaseInput{SeatIdx: 1, HolderKind: seats.HolderKindNode, HolderID: hex.EncodeToString(nodeBytes)}, ""); err != nil {
			t.Fatalf("signer still blocked: %v", err)
		}
	})
}

func testSignerRecovery(ctx context.Context, t *testing.T, network, resource, hash, seatID string) {
	t.Helper()
	now := time.Now().UTC()
	store := dbstore.SignerStore{}
	original, err := store.GetSigner(ctx, network)
	if err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		cmd := new(commands.RecoverSigner)
		fs := flag.NewFlagSet(cmd.Name(), flag.ContinueOnError)
		cmd.Flags(fs)
		if err := fs.Parse(append([]string{"--network", network}, args...)); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		err := cmd.Run(ctx, console.New(nil, &buf, &buf))
		return buf.String(), err
	}
	out, err := run()
	if err != nil || !strings.Contains(out, hash) || !strings.Contains(out, seatID) || strings.Contains(out, hex.EncodeToString(original.PendingOp.Op)) {
		t.Fatalf("inspection: %q %v", out, err)
	}
	if _, err := run("--retire"); err == nil {
		t.Fatal("unconfirmed retirement")
	}
	retire := func(expected string) error {
		_, err := run("--retire", "--expect-op", expected, "--operator", "owner")
		return err
	}
	if err := retire(strings.Repeat("e", 64)); !errors.Is(err, controlplane.ErrChainConflict) {
		t.Fatalf("stale hash: %v", err)
	}
	id, err := db.Table("operators").InsertGetID(ctx, db.Values{"handle": "owner", "role": "owner", "password_hash": "fake", "created_at": now, "updated_at": now})
	if err != nil {
		t.Fatal(err)
	}
	if err := retire(hash); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("missing grant: %v", err)
	}
	if err := db.Table("operator_network_grants").Insert(ctx, db.Values{"operator_id": id, "network_id": network, "role": "owner", "created_at": now}); err != nil {
		t.Fatal(err)
	}
	if db.From(ctx).Dialect() == db.SQLite {
		if _, err := db.Exec(ctx, "create trigger fail_recovery_audit before insert on audit_logs begin select raise(abort, 'audit unavailable'); end"); err != nil {
			t.Fatal(err)
		}
		if err := retire(hash); err == nil {
			t.Fatal("missing audit allowed recovery")
		}
		if _, err := db.Exec(ctx, "drop trigger fail_recovery_audit"); err != nil {
			t.Fatal(err)
		}
	}
	st, err := store.GetSigner(ctx, network)
	if err != nil || st.Incarnation != 1 || st.PendingOp == nil || st.PendingOp.OpHash != hash {
		t.Fatalf("failed recovery changed signer: %v", err)
	}
	if err := retire(hash); err != nil {
		t.Fatal(err)
	}
	st, err = store.GetSigner(ctx, network)
	if err != nil || st.Incarnation != 2 || st.LastSeq != 0 || st.PendingOp != nil || st.PrevOpHash != "" {
		t.Fatalf("retirement failed: %v", err)
	}
	if err := store.RetirePendingOp(ctx, original, "owner"); !errors.Is(err, controlplane.ErrNoPendingOp) {
		t.Fatalf("stale recovery: %v", err)
	}
	if err := store.CommitPendingOp(ctx, network, 1, 1, hash, now); !errors.Is(err, controlplane.ErrChainConflict) {
		t.Fatal("stale signer committed")
	}
	row, err := db.SelectOne[struct {
		Count int `db:"cnt"`
	}](ctx, "select count(*) as cnt from audit_logs where network_id=? and actor_operator_id=? and action=? and target_id=?", network, id, "signer.incarnation_retired", hash)
	if err != nil || row.Count != 1 {
		t.Fatalf("audit: %v %v", row, err)
	}
	_, err = (dbstore.SeatsStore{}).ReserveSeat(ctx, network, resource, seats.ReserveSeatInput{SeatID: func(uint64) string { return seatID }})
	if !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("recovered seat reused: %v", err)
	}

}

func TestReservationUpgradeCrashAndStaleWriters(t *testing.T) {
	url, _ := testenv.NewIsolatedDB(t, "seat_upgrade")
	ctx, conn := openSharedDBInstance(t, url, false)
	migrate := func(list []db.Migration) {
		t.Helper()
		if _, err := (db.Migrator{DB: conn, Migrations: list}).Migrate(ctx); err != nil {
			t.Fatal(err)
		}
	}
	migrate(migrations.All[:18])
	netID, resID := strings.Repeat("a", 64), strings.Repeat("b", 32)
	now := time.Now().UTC()
	if err := db.Table("networks").Insert(ctx, db.Values{"id": netID, "name": "old", "authority_node": "192.0.2.1:8443", "peers_count": 1, "region": "eu", "created_at": now, "updated_at": now}); err != nil {
		t.Fatal(err)
	}
	if err := db.Table("resources").Insert(ctx, db.Values{"network_id": netID, "resource_id": resID, "label": "pool", "kind": "ext_sub", "delivery": "gateway", "capacity_mode": "unlimited", "status": "active", "created_at": now, "updated_at": now}); err != nil {
		t.Fatal(err)
	}
	if err := db.Table("seat_lease_reservations").Insert(ctx, db.Values{"network_id": netID, "resource_id": resID, "seat_idx": 0, "lease_epoch": 1, "seat_id": strings.Repeat("c", 64), "created_at": now, "updated_at": now}); err != nil {
		t.Fatal(err)
	}
	migrate(migrations.All)
	store := dbstore.SeatsStore{}
	rows, err := store.ListSeatReservations(ctx, netID)
	if err != nil || len(rows) != 1 || rows[0].State != "legacy" || rows[0].Action != "unknown" {
		t.Fatalf("legacy: %+v %v", rows, err)
	}
	seatID := strings.Repeat("d", 64)
	reserve := func() int64 {
		t.Helper()
		r, err := store.ReserveSeat(ctx, netID, resID, seats.ReserveSeatInput{SeatIdx: 1, ReservedAt: now.UnixMilli(), SeatID: func(uint64) string { return seatID }})
		if err != nil {
			t.Fatal(err)
		}
		return r.ReservationID
	}
	first := reserve()
	// Simulate process loss before the operation metadata was written.
	svc := seats.NewService(store, nil, func(context.Context, string) (seats.Submitter, error) {
		return nil, errors.New("expired signer, sensitive detail")
	}, nil, fixedDomainClock(now.Add(time.Hour)))
	svc.SetNetworkLister(store.ListReservationNetworks)
	rep := svc.ReconcileAllNetworks(ctx)
	if rep.Pending != 2 || len(rep.Errors) != 2 {
		t.Fatalf("missing pending or legacy alert: %+v", rep)
	}
	if err := store.ReleaseSeatReservation(ctx, netID, resID, seatID, first); err != nil {
		t.Fatal(err)
	}
	second := reserve()
	if first == second {
		t.Fatal("reservation generation reused")
	}
	conflict := func(err error) {
		t.Helper()
		if !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("stale writer: %v", err)
		}
	}
	conflict(store.ReleaseSeatReservation(ctx, netID, resID, seatID, first))
	mark := seats.PendingSeatReservation{ReservationID: first, Action: seats.SeatReservationActionIssue, PendingOpHash: strings.Repeat("e", 64)}
	conflict(store.MarkSeatReservationAmbiguous(ctx, netID, resID, seatID, mark))
	lease := seats.SeatLease{ID: seatID, ResourceID: resID, SeatIdx: 1, LeaseEpoch: 1, State: seats.SeatStateActive, HolderKind: seats.HolderKindNode, HolderID: strings.Repeat("1", 64), UpdatedAt: now.UnixMilli()}
	conflict(store.CommitSeatReservation(ctx, netID, lease, first))
	if err := store.CommitSeatReservation(ctx, netID, lease, second); err != nil {
		t.Fatal(err)
	}
	revoke := func() int64 {
		_, id, err := store.ReserveSeatRevoke(ctx, netID, resID, seatID, now.UnixMilli())
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	old := revoke()
	if err := store.ReleaseSeatReservation(ctx, netID, resID, seatID, old); err != nil {
		t.Fatal(err)
	}
	current := revoke()
	conflict(store.CommitSeatRevoke(ctx, netID, resID, seatID, now.UnixMilli(), old))
	mark.ReservationID = current
	mark.Action = seats.SeatReservationActionRevoke
	if err := store.MarkSeatReservationAmbiguous(ctx, netID, resID, seatID, mark); err != nil {
		t.Fatal(err)
	}
	conflict(store.ReleaseSeatReservation(ctx, netID, resID, seatID, current))
	rep = svc.ReconcileAllNetworks(ctx)
	alerts := fmt.Sprint(rep.Errors)
	if rep.Pending != 2 || !strings.Contains(alerts, "signer") || strings.Contains(alerts, "sensitive") {
		t.Fatalf("expired signer alert: %+v", rep)
	}
	if got, err := store.GetSeat(ctx, netID, resID, seatID); err != nil || got.State != seats.SeatStateActive {
		t.Fatalf("stale revoke changed seat: %+v %v", got, err)
	}
}

func TestRetirePendingSeatPreservesMetadataAndHandlesEpochZeroRevoke(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	nowHLC := hlc.New(now.UnixMilli(), 0)
	rootKey, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{91}, meshcrypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	svcKey, err := meshcrypto.NewKeyFromSeed(bytes.Repeat([]byte{92}, meshcrypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	keyDef := func(k meshcrypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
		pub := k.Public()
		return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}
	}
	c := chain.New()
	genesis := &chain.AUM{
		Version: 1, Kind: chain.KindGenesis,
		Key:     keyDef(rootKey, chain.RoleRoot, 100, chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "retire-meta-net", ChainThreshold: 100},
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
		Version: 1, Kind: chain.KindAddKey, Prev: netID[:],
		Key:     keyDef(svcKey, chain.RoleService, 0, "res:lease"),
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
	chainState, ok := c.State(head)
	if !ok {
		t.Fatal("missing chain state")
	}
	del, err := signing.NewDelegatedSigner(chainState, netID, head, svcKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	resBytes := bytes.Repeat([]byte{0x44}, 16)
	nodeBytes := bytes.Repeat([]byte{0x55}, 32)
	benBytes := bytes.Repeat([]byte{0x66}, 16)
	netHex := hex.EncodeToString(netID[:])
	resHex := hex.EncodeToString(resBytes)
	nodeHex := hex.EncodeToString(nodeBytes)
	benHex := hex.EncodeToString(benBytes)
	svcKID := del.KeyID()

	setupDB := func(t *testing.T, name string) (context.Context, int64) {
		t.Helper()
		url, _ := testenv.NewIsolatedDB(t, name)
		ctx, _ := openSharedDBInstance(t, url, true)
		if err := db.Table("networks").Insert(ctx, db.Values{
			"id": netHex, "name": name, "authority_node": "192.0.2.10:8443",
			"peers_count": 1, "region": "eu-central", "created_at": now, "updated_at": now,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Table("resources").InsertGetID(ctx, db.Values{
			"network_id": netHex, "resource_id": resHex, "label": "pool", "kind": "ext_sub",
			"delivery": "gateway", "capacity_mode": "unlimited", "source_gen": 2,
			"status": "active", "tags_json": "[]", "updated_at_ms": now.UnixMilli(),
			"created_at": now, "updated_at": now,
		}); err != nil {
			t.Fatal(err)
		}
		opID, err := db.Table("operators").InsertGetID(ctx, db.Values{
			"handle": "owner", "role": "owner", "password_hash": "fake", "created_at": now, "updated_at": now,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Table("operator_network_grants").Insert(ctx, db.Values{
			"operator_id": opID, "network_id": netHex, "role": "owner", "created_at": now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := (dbstore.SignerStore{}).SaveSigner(ctx, controlplane.SignerState{
			NetworkID:           netHex,
			KeyID:               hex.EncodeToString(svcKID[:]),
			KeyRole:             "service",
			Incarnation:         1,
			EncryptedPrivateKey: bytes.Repeat([]byte{1}, 64),
			AuthorityPeers:      []controlplane.AuthorityPeer{},
			CreatedAt:           now,
			UpdatedAt:           now,
		}); err != nil {
			t.Fatal(err)
		}
		return ctx, opID
	}

	t.Run("pending seat put promoted to ambiguous on retire", func(t *testing.T) {
		ctx, _ := setupDB(t, "retire_pending_put")
		sg := uint64(2)
		op, h, raw, err := signer.SignSeatLeasePutAt(controlplane.SeatLeasePut{
			ResourceID: resBytes, SeatIdx: 0, Epoch: 1,
			HolderKind: oplog.HolderNode, HolderID: nodeBytes,
			State: oplog.SeatActive, Beneficiary: benBytes, SourceGen: &sg,
			Time: hlc.New(now.UnixMilli(), 0).Uint64(),
		}, 0, oplog.Hash{})
		if err != nil {
			t.Fatal(err)
		}
		seatIDHex := hex.EncodeToString(op.Body.Entity.ID)
		opHashHex := hex.EncodeToString(h[:])

		signerStore := dbstore.SignerStore{}
		if err := signerStore.ReservePendingOp(ctx, netHex, 1, 0, controlplane.PendingOp{
			Incarnation: 1, Seq: 1, OpHash: opHashHex, Op: raw, CreatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		// Leave reservation in pending state with empty pending_op_hash (crash before MarkSeatReservationAmbiguous).
		if _, err := (dbstore.SeatsStore{}).ReserveSeat(ctx, netHex, resHex, seats.ReserveSeatInput{
			SeatIdx: 0, ReservedAt: now.UnixMilli(),
			SeatID: func(uint64) string { return seatIDHex },
		}); err != nil {
			t.Fatal(err)
		}
		st, err := signerStore.GetSigner(ctx, netHex)
		if err != nil {
			t.Fatal(err)
		}
		if err := signerStore.RetirePendingOp(ctx, st, "owner"); err != nil {
			t.Fatalf("RetirePendingOp: %v", err)
		}

		items, err := (dbstore.SeatsStore{}).ListSeatReservations(ctx, netHex)
		if err != nil || len(items) != 1 {
			t.Fatalf("expected 1 preserved reservation, got %+v err=%v", items, err)
		}
		item := items[0]
		if item.State != seats.SeatReservationStateAmbiguous || item.PendingOpHash != opHashHex || item.PendingStateJSON == "" {
			t.Fatalf("expected promoted ambiguous reservation with hash and lease json, got %+v", item)
		}
		var lease seats.SeatLease
		if err := json.Unmarshal([]byte(item.PendingStateJSON), &lease); err != nil {
			t.Fatalf("unmarshal pending_state_json: %v", err)
		}
		if lease.ID != seatIDHex || lease.ResourceID != resHex || lease.HolderKind != seats.HolderKindNode ||
			lease.HolderID != nodeHex || lease.BeneficiaryUserID == nil || *lease.BeneficiaryUserID != benHex ||
			lease.SourceGen != 2 || lease.State != seats.SeatStateActive || lease.LeaseEpoch != 1 {
			t.Fatalf("unexpected reconstructed lease: %+v", lease)
		}

		// ReconcileReservations commits the seat once the retired op is confirmed on an authority.
		svc := seats.NewService(dbstore.SeatsStore{}, nil, func(context.Context, string) (seats.Submitter, error) {
			return &appliedReconcilerSubmitter{applied: true, wantHash: h, wantSeat: seatIDHex, wantAction: oplog.ActionPut}, nil
		}, authz.NewDefaultPolicy(), fixedDomainClock(now.Add(2*time.Minute)))
		rep, err := svc.ReconcileReservations(ctx, netHex)
		if err != nil || rep.Committed != 1 || rep.Pending != 0 {
			t.Fatalf("expected retired op reconciled and committed, got %+v err=%v", rep, err)
		}
		got, err := (dbstore.SeatsStore{}).GetSeat(ctx, netHex, resHex, seatIDHex)
		if err != nil || got.HolderID != nodeHex || got.State != seats.SeatStateActive {
			t.Fatalf("unexpected committed seat: %+v err=%v", got, err)
		}
	})

	t.Run("epoch 0 revoke reservation retires cleanly", func(t *testing.T) {
		ctx, _ := setupDB(t, "retire_epoch0_revoke")
		seat0Bytes := oplog.SeatLeaseID(resBytes, 0, 0)
		seat0Hex := hex.EncodeToString(seat0Bytes[:])
		issuanceHash := strings.Repeat("aa", 32)
		if err := (dbstore.SeatsStore{}).SaveSeat(ctx, netHex, seats.SeatLease{
			ID: seat0Hex, ResourceID: resHex, SeatIdx: 0, LeaseEpoch: 0,
			HolderKind: seats.HolderKindNode, HolderID: nodeHex,
			State: seats.SeatStateActive, SourceGen: 2, OpHash: issuanceHash,
			UpdatedAt: now.UnixMilli(),
		}); err != nil {
			t.Fatal(err)
		}
		_, _, err := (dbstore.SeatsStore{}).ReserveSeatRevoke(ctx, netHex, resHex, seat0Hex, now.UnixMilli())
		if err != nil {
			t.Fatal(err)
		}
		depBytes, _ := hex.DecodeString(issuanceHash)
		_, h, raw, err := signer.SignSeatLeaseTombstoneAt(controlplane.SeatLeaseTombstone{
			ResourceID: resBytes, SeatIdx: 0, Epoch: 0,
			Deps: []oplog.Hash{oplog.Hash(depBytes)},
			Time: hlc.New(now.UnixMilli()+10, 0).Uint64(),
		}, 0, oplog.Hash{})
		if err != nil {
			t.Fatal(err)
		}
		opHashHex := hex.EncodeToString(h[:])
		signerStore := dbstore.SignerStore{}
		if err := signerStore.ReservePendingOp(ctx, netHex, 1, 0, controlplane.PendingOp{
			Incarnation: 1, Seq: 1, OpHash: opHashHex, Op: raw, CreatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		st, err := signerStore.GetSigner(ctx, netHex)
		if err != nil {
			t.Fatal(err)
		}
		if err := signerStore.RetirePendingOp(ctx, st, "owner"); err != nil {
			t.Fatalf("RetirePendingOp on epoch-0 revoke: %v", err)
		}
		items, err := (dbstore.SeatsStore{}).ListSeatReservations(ctx, netHex)
		if err != nil || len(items) != 1 || items[0].State != seats.SeatReservationStateAmbiguous || items[0].PendingOpHash != opHashHex {
			t.Fatalf("expected ambiguous epoch-0 revoke reservation with hash, got %+v err=%v", items, err)
		}
		svc := seats.NewService(dbstore.SeatsStore{}, nil, func(context.Context, string) (seats.Submitter, error) {
			return &appliedReconcilerSubmitter{applied: true, wantHash: h, wantSeat: seat0Hex, wantAction: oplog.ActionTombstone}, nil
		}, authz.NewDefaultPolicy(), fixedDomainClock(now.Add(2*time.Minute)))
		rep, err := svc.ReconcileReservations(ctx, netHex)
		if err != nil || rep.Committed != 1 || rep.Pending != 0 {
			t.Fatalf("expected retired epoch-0 revoke reconciled, got %+v err=%v", rep, err)
		}
		got, err := (dbstore.SeatsStore{}).GetSeat(ctx, netHex, resHex, seat0Hex)
		if err != nil || got.State != seats.SeatStateReleased {
			t.Fatalf("expected epoch-0 seat released, got %+v err=%v", got, err)
		}
	})
}

type appliedReconcilerSubmitter struct {
	applied    bool
	wantHash   oplog.Hash
	wantSeat   string
	wantAction uint8
}

func (a *appliedReconcilerSubmitter) SubmitSeatLeasePut(context.Context, controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	return nil, oplog.Hash{}, errors.New("unexpected submit")
}

func (a *appliedReconcilerSubmitter) SubmitSeatLeaseTombstone(context.Context, controlplane.SeatLeaseTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
	return nil, oplog.Hash{}, errors.New("unexpected submit")
}

func (a *appliedReconcilerSubmitter) ReconcileSeat(_ context.Context, hash oplog.Hash, seatID string, action uint8) (bool, error) {
	return a.applied && hash == a.wantHash && seatID == a.wantSeat && action == a.wantAction, nil
}
