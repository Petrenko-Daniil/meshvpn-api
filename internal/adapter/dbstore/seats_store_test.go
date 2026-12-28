package dbstore_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	gosync "sync"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/db"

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
	mu     gosync.Mutex
	states map[string]controlplane.SignerState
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
