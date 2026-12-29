package controlplane_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	gosync "sync"
	"testing"
	"time"

	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/signing"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

type fixedDomainClock struct {
	t time.Time
}

func (c fixedDomainClock) NowUTC(context.Context) time.Time { return c.t }

type memSignerStore struct {
	mu          gosync.Mutex
	states      map[string]controlplane.SignerState
	reserveErr  error
	reserveHook func(pending controlplane.PendingOp)
}

func newMemSignerStore(st controlplane.SignerState) *memSignerStore {
	return &memSignerStore{
		states: map[string]controlplane.SignerState{
			st.NetworkID: cloneSignerState(st),
		},
	}
}

func cloneSignerState(st controlplane.SignerState) controlplane.SignerState {
	out := st
	out.EncryptedPrivateKey = bytes.Clone(st.EncryptedPrivateKey)
	if st.PendingOp != nil {
		p := *st.PendingOp
		p.Op = bytes.Clone(st.PendingOp.Op)
		out.PendingOp = &p
	}
	return out
}

func (m *memSignerStore) GetSigner(_ context.Context, networkID string) (controlplane.SignerState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[networkID]
	if !ok {
		return controlplane.SignerState{}, errors.New("signer not found")
	}
	return cloneSignerState(st), nil
}

func (m *memSignerStore) SaveSigner(_ context.Context, st controlplane.SignerState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.states[st.NetworkID] = cloneSignerState(st)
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
		return errors.New("signer not found")
	}
	if st.PendingOp != nil {
		return controlplane.ErrPendingOpExists
	}
	if st.Incarnation != incarnation || st.LastSeq != expectedLastSeq || pending.Incarnation != incarnation || pending.Seq != expectedLastSeq+1 {
		return controlplane.ErrChainConflict
	}
	p := pending
	p.Op = bytes.Clone(pending.Op)
	st.PendingOp = &p
	st.UpdatedAt = pending.CreatedAt
	m.states[networkID] = st
	if m.reserveHook != nil {
		m.reserveHook(p)
	}
	return nil
}

func (m *memSignerStore) CommitPendingOp(_ context.Context, networkID string, incarnation, seq uint64, opHash string, updatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[networkID]
	if !ok || st.PendingOp == nil {
		return controlplane.ErrChainConflict
	}
	if st.Incarnation != incarnation || st.PendingOp.Incarnation != incarnation || st.PendingOp.Seq != seq || st.PendingOp.OpHash != opHash {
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
	if !ok || st.PendingOp == nil {
		return controlplane.ErrChainConflict
	}
	if st.Incarnation != incarnation || st.PendingOp.Incarnation != incarnation || st.PendingOp.Seq != seq || st.PendingOp.OpHash != opHash {
		return controlplane.ErrChainConflict
	}
	st.PendingOp = nil
	st.UpdatedAt = updatedAt
	m.states[networkID] = st
	return nil
}

func (m *memSignerStore) UpdateChainHead(_ context.Context, networkID string, incarnation, expectedLastSeq, newSeq uint64, prevOpHash string, updatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[networkID]
	if !ok || st.Incarnation != incarnation || st.LastSeq != expectedLastSeq || st.PendingOp != nil {
		return controlplane.ErrChainConflict
	}
	st.LastSeq = newSeq
	st.PrevOpHash = prevOpHash
	st.UpdatedAt = updatedAt
	m.states[networkID] = st
	return nil
}

func (m *memSignerStore) StartNewIncarnation(_ context.Context, networkID string, incarnation uint64, updatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[networkID]
	if !ok {
		return errors.New("signer not found")
	}
	st.Incarnation = incarnation
	st.LastSeq = 0
	st.PrevOpHash = ""
	st.PendingOp = nil
	st.UpdatedAt = updatedAt
	m.states[networkID] = st
	return nil
}

type fakeAuthorityClient struct {
	mu       gosync.Mutex
	calls    [][]byte
	submitFn func(req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error)
	digestFn func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error)
	opsFn    func(req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error)
}

func (c *fakeAuthorityClient) SubmitOp(_ context.Context, req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
	c.mu.Lock()
	c.calls = append(c.calls, bytes.Clone(req.Op))
	fn := c.submitFn
	c.mu.Unlock()
	return fn(req)
}

func (c *fakeAuthorityClient) SyncDigest(_ context.Context, req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
	c.mu.Lock()
	fn := c.digestFn
	c.mu.Unlock()
	if fn != nil {
		return fn(req)
	}
	return nil, errors.New("unexpected SyncDigest")
}

func (c *fakeAuthorityClient) SyncOps(_ context.Context, req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
	c.mu.Lock()
	fn := c.opsFn
	c.mu.Unlock()
	if fn != nil {
		return fn(req)
	}
	return nil, errors.New("unexpected SyncOps")
}

func emptyDigestSummary(netID, head [32]byte) *sync.SyncDigestResponse {
	dig, _ := sync.OpsDigest(nil)
	return &sync.SyncDigestResponse{
		Version:   sync.ProtocolVersion,
		NetworkID: bytes.Clone(netID[:]),
		ChainHead: bytes.Clone(head[:]),
		OpsDigest: bytes.Clone(dig[:]),
		OpCount:   0,
	}
}

func TestSubmitterReservesBeforeSubmitAndRetriesIdenticalBytes(t *testing.T) {
	f := newFixture(t)
	del, err := signing.NewDelegatedSigner(f.state, f.netID, f.head, f.service, 1)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}

	netHex := hex.EncodeToString(f.netID[:])
	kid := del.KeyID()
	store := newMemSignerStore(controlplane.SignerState{
		NetworkID:   netHex,
		KeyID:       hex.EncodeToString(kid[:]),
		KeyRole:     "service",
		Incarnation: 1,
	})

	// Seed a real authority so we verify actual oplog acceptance & duplicate handling.
	authStore := sync.NewMemStore()
	if _, err := authStore.AddAUMsAtomic(f.aums); err != nil {
		t.Fatal(err)
	}
	auth := sync.NewAuthority(sync.AuthorityConfig{
		NetworkID:   f.netID,
		AuthorityID: [32]byte{0x01},
		Store:       authStore,
		Clock:       fixedClock(f.now.Physical()),
	})
	caller := sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}

	ctx := context.Background()
	dropFirstResponse := true
	failSubmits := false
	reservedBeforeSubmit := false

	client := &fakeAuthorityClient{
		submitFn: func(req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
			st, err := store.GetSigner(ctx, netHex)
			if err != nil {
				return nil, err
			}
			if st.PendingOp != nil && bytes.Equal(st.PendingOp.Op, req.Op) && st.PendingOp.Seq == 1 {
				reservedBeforeSubmit = true
			}
			if failSubmits {
				return nil, errors.New("dial tcp: connection refused")
			}
			resp, err := auth.SubmitOp(caller, req)
			if err != nil {
				return nil, err
			}
			if dropFirstResponse {
				dropFirstResponse = false
				// Simulate response lost AFTER the authority already accepted the op.
				return nil, fmt.Errorf("%w: connection reset after commit", controlplane.ErrAmbiguousSubmit)
			}
			return resp, nil
		},
		digestFn: func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
			return auth.SyncDigest(caller, req)
		},
		opsFn: func(req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
			return auth.SyncOps(caller, req)
		},
	}

	clock := fixedDomainClock{t: time.Unix(1_700_000_000, 0).UTC()}
	sub, err := controlplane.NewSubmitter(signer, store, client, clock)
	if err != nil {
		t.Fatal(err)
	}

	resID := bytes.Repeat([]byte{0x21}, 16)
	nodeA := bytes.Repeat([]byte{0x31}, 32)
	nodeB := bytes.Repeat([]byte{0x32}, 32)

	_, h1, err := sub.SubmitSeatLeasePut(ctx, controlplane.SeatLeasePut{
		ResourceID: resID,
		SeatIdx:    0,
		Epoch:      1,
		HolderKind: oplog.HolderNode,
		HolderID:   nodeA,
		State:      oplog.SeatActive,
		Time:       f.now.Uint64(),
	})
	if !errors.Is(err, controlplane.ErrAmbiguousSubmit) {
		t.Fatalf("first submit error = %v, want ErrAmbiguousSubmit", err)
	}
	if !reservedBeforeSubmit {
		t.Fatal("pending op was not durably reserved with identical bytes before SubmitOp")
	}

	// Simulate process restart with a fresh Signer + Submitter backed by the same store.
	signer2, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	sub2, err := controlplane.NewSubmitter(signer2, store, client, clock)
	if err != nil {
		t.Fatal(err)
	}

	// A DIFFERENT op while slot 1 is still unresolved must fail closed: the
	// pending op is resent first (identical bytes), and while that resolution
	// keeps failing no new op may be signed or sent.
	failSubmits = true
	if _, _, err := sub2.SubmitSeatLeasePut(ctx, controlplane.SeatLeasePut{
		ResourceID: resID,
		SeatIdx:    0,
		Epoch:      1,
		HolderKind: oplog.HolderNode,
		HolderID:   nodeB,
		State:      oplog.SeatActive,
		Time:       f.now.Uint64() + 1,
	}); !errors.Is(err, controlplane.ErrPendingOpExists) {
		t.Fatalf("different op during pending = %v, want ErrPendingOpExists", err)
	}
	if len(client.calls) != 2 {
		t.Fatalf("expected one failed resend of the pending op, got %d calls", len(client.calls))
	}
	for i, c := range client.calls {
		if !bytes.Equal(c, client.calls[0]) {
			t.Fatalf("call %d sent different bytes than the pending op", i)
		}
	}
	failSubmits = false

	// Retrying the pending op must resend the EXACT bytes and commit on SubmitDuplicate.
	retryResp, retryHash, err := sub2.RetryPending(ctx)
	if err != nil {
		t.Fatalf("RetryPending: %v", err)
	}
	if retryResp.Status != sync.SubmitDuplicate {
		t.Fatalf("retry status = %d, want SubmitDuplicate", retryResp.Status)
	}
	if retryHash != h1 {
		t.Fatalf("retry hash = %x, want %x", retryHash, h1)
	}
	if len(client.calls) != 3 || !bytes.Equal(client.calls[0], client.calls[2]) {
		t.Fatal("RetryPending did not resend identical signed op bytes")
	}

	st, err := store.GetSigner(ctx, netHex)
	if err != nil {
		t.Fatal(err)
	}
	if st.PendingOp != nil || st.LastSeq != 1 || st.PrevOpHash != hex.EncodeToString(h1[:]) {
		t.Fatalf("unexpected state after retry commit: seq=%d prev=%s pending=%v", st.LastSeq, st.PrevOpHash, st.PendingOp)
	}

	// Next op now chains cleanly on seq=2 with prev_op_hash=h1.
	op2Resp, h2, err := sub2.SubmitSeatLeaseTombstone(ctx, controlplane.SeatLeaseTombstone{
		ResourceID: resID,
		SeatIdx:    0,
		Epoch:      1,
		Deps:       []oplog.Hash{h1},
		Time:       f.now.Uint64() + 2,
	})
	if err != nil {
		t.Fatalf("second submit: %v", err)
	}
	if op2Resp.Status != sync.SubmitAccepted {
		t.Fatalf("second submit status = %d, want SubmitAccepted", op2Resp.Status)
	}
	st, err = store.GetSigner(ctx, netHex)
	if err != nil {
		t.Fatal(err)
	}
	if st.LastSeq != 2 || st.PrevOpHash != hex.EncodeToString(h2[:]) {
		t.Fatalf("unexpected state after op2: seq=%d prev=%s", st.LastSeq, st.PrevOpHash)
	}

	// If ReservePendingOp fails, SubmitOp must never be called.
	store.reserveErr = errors.New("disk full")
	callsBefore := len(client.calls)
	if _, _, err := sub2.SubmitSeatLeasePut(ctx, controlplane.SeatLeasePut{
		ResourceID: resID,
		SeatIdx:    1,
		Epoch:      1,
		HolderKind: oplog.HolderNode,
		HolderID:   nodeB,
		State:      oplog.SeatActive,
		Time:       f.now.Uint64() + 3,
	}); err == nil {
		t.Fatal("expected error when ReservePendingOp fails")
	}
	if len(client.calls) != callsBefore {
		t.Fatal("SubmitOp must not be called if ReservePendingOp failed")
	}
	store.reserveErr = nil

	// A peer rejection alone cannot clear a seat operation.
	client.submitFn = func(req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
		op, _ := oplog.Decode(req.Op)
		oh, _ := op.Hash()
		return &sync.SubmitOpResponse{
			Version: sync.ProtocolVersion,
			Status:  sync.SubmitRejected,
			OpHash:  oh[:],
			Reason:  "unauthorized",
		}, nil
	}
	rejResp, _, err := sub2.SubmitSeatLeasePut(ctx, controlplane.SeatLeasePut{
		ResourceID: resID,
		SeatIdx:    2,
		Epoch:      1,
		HolderKind: oplog.HolderNode,
		HolderID:   nodeB,
		State:      oplog.SeatActive,
		Time:       f.now.Uint64() + 4,
	})
	if !errors.Is(err, controlplane.ErrAmbiguousSubmit) {
		t.Fatalf("rejected submit returned unexpected err: %v", err)
	}
	if rejResp.Status != sync.SubmitRejected {
		t.Fatalf("status=%d, want SubmitRejected", rejResp.Status)
	}
	st, err = store.GetSigner(ctx, netHex)
	if err != nil {
		t.Fatal(err)
	}
	if st.PendingOp == nil || st.LastSeq != 2 {
		t.Fatalf("expected pending retained and seq unchanged at 2, got seq=%d pending=%v", st.LastSeq, st.PendingOp)
	}
}

type h1Harness struct {
	f       *fixture
	del     *signing.DelegatedSigner
	netHex  string
	store   *memSignerStore
	client  *fakeAuthorityClient
	clock   fixedDomainClock
	auth    *sync.Authority
	failing *bool
}

func newH1Harness(t *testing.T) *h1Harness {
	t.Helper()
	f := newFixture(t)
	del, err := signing.NewDelegatedSigner(f.state, f.netID, f.head, f.service, 1)
	if err != nil {
		t.Fatal(err)
	}
	netHex := hex.EncodeToString(f.netID[:])
	kid := del.KeyID()
	store := newMemSignerStore(controlplane.SignerState{
		NetworkID:   netHex,
		KeyID:       hex.EncodeToString(kid[:]),
		KeyRole:     "service",
		Incarnation: 1,
	})
	authStore := sync.NewMemStore()
	if _, err := authStore.AddAUMsAtomic(f.aums); err != nil {
		t.Fatal(err)
	}
	auth := sync.NewAuthority(sync.AuthorityConfig{
		NetworkID:   f.netID,
		AuthorityID: [32]byte{0x01},
		Store:       authStore,
		Clock:       fixedClock(f.now.Physical()),
	})
	caller := sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}
	failing := false
	client := &fakeAuthorityClient{}
	client.submitFn = func(req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
		if failing {
			return nil, errors.New("dial tcp: connection refused")
		}
		return auth.SubmitOp(caller, req)
	}
	client.digestFn = func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
		return auth.SyncDigest(caller, req)
	}
	client.opsFn = func(req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
		return auth.SyncOps(caller, req)
	}
	return &h1Harness{
		f:       f,
		del:     del,
		netHex:  netHex,
		store:   store,
		client:  client,
		clock:   fixedDomainClock{t: time.Unix(1_700_000_000, 0).UTC()},
		auth:    auth,
		failing: &failing,
	}
}

func (h *h1Harness) submitter(t *testing.T) *controlplane.Submitter {
	t.Helper()
	signer, err := controlplane.NewSigner(h.del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := controlplane.NewSubmitter(signer, h.store, h.client, h.clock)
	if err != nil {
		t.Fatal(err)
	}
	return sub
}

func seatPut(seatIdx uint64, holder []byte, tm uint64) controlplane.SeatLeasePut {
	return controlplane.SeatLeasePut{
		ResourceID: bytes.Repeat([]byte{0x21}, 16),
		SeatIdx:    seatIdx,
		Epoch:      1,
		HolderKind: oplog.HolderNode,
		HolderID:   holder,
		State:      oplog.SeatActive,
		Time:       tm,
	}
}

// A plain transport failure leaves the PendingOp behind. The next submit must
// resend those exact bytes first, and only then sign and send the new op.
func TestSubmitterResolvesPendingOpBeforeSigningNewOp(t *testing.T) {
	h := newH1Harness(t)
	ctx := context.Background()
	nodeA := bytes.Repeat([]byte{0x31}, 32)
	nodeB := bytes.Repeat([]byte{0x32}, 32)

	*h.failing = true
	if _, _, err := h.submitter(t).SubmitSeatLeasePut(ctx, seatPut(0, nodeA, h.f.now.Uint64())); err == nil {
		t.Fatal("first submit unexpectedly succeeded")
	}
	pendingBytes := bytes.Clone(h.client.calls[0])

	*h.failing = false
	resp, _, err := h.submitter(t).SubmitSeatLeasePut(ctx, seatPut(1, nodeB, h.f.now.Uint64()+1))
	if err != nil {
		t.Fatalf("submit after pending op: %v", err)
	}
	if resp.Status != sync.SubmitAccepted {
		t.Fatalf("status = %d, want SubmitAccepted", resp.Status)
	}
	if len(h.client.calls) != 3 {
		t.Fatalf("calls = %d, want 3 (failed A, resent A, new B)", len(h.client.calls))
	}
	if !bytes.Equal(h.client.calls[1], pendingBytes) {
		t.Fatal("pending op was not resent with identical bytes")
	}
	if bytes.Equal(h.client.calls[2], pendingBytes) {
		t.Fatal("new op reused the pending bytes")
	}
	st, err := h.store.GetSigner(ctx, h.netHex)
	if err != nil {
		t.Fatal(err)
	}
	if st.PendingOp != nil || st.LastSeq != 2 {
		t.Fatalf("state after resolve: pending=%v seq=%d, want nil and 2", st.PendingOp, st.LastSeq)
	}
}

// While the stored op cannot be resolved, no new op is signed or sent.
func TestSubmitterDoesNotSignWhenPendingOpStillUnresolved(t *testing.T) {
	h := newH1Harness(t)
	ctx := context.Background()
	nodeA := bytes.Repeat([]byte{0x31}, 32)
	nodeB := bytes.Repeat([]byte{0x32}, 32)

	*h.failing = true
	if _, _, err := h.submitter(t).SubmitSeatLeasePut(ctx, seatPut(0, nodeA, h.f.now.Uint64())); err == nil {
		t.Fatal("first submit unexpectedly succeeded")
	}
	for i := 0; i < 3; i++ {
		_, _, err := h.submitter(t).SubmitSeatLeaseTombstone(ctx, controlplane.SeatLeaseTombstone{
			ResourceID: bytes.Repeat([]byte{0x21}, 16),
			SeatIdx:    1,
			Epoch:      1,
			Time:       h.f.now.Uint64() + uint64(i) + 1,
		})
		if !errors.Is(err, controlplane.ErrPendingOpExists) {
			t.Fatalf("attempt %d error = %v, want ErrPendingOpExists", i, err)
		}
	}
	_ = nodeB
	for i, c := range h.client.calls {
		if !bytes.Equal(c, h.client.calls[0]) {
			t.Fatalf("call %d sent a different op while the pending op was unresolved", i)
		}
	}
	st, err := h.store.GetSigner(ctx, h.netHex)
	if err != nil {
		t.Fatal(err)
	}
	if st.PendingOp == nil || st.LastSeq != 0 {
		t.Fatalf("pending op must stay reserved, got pending=%v seq=%d", st.PendingOp, st.LastSeq)
	}
}

func TestSubmitterRejectsNilResponseAndOpHashMismatchAsAmbiguous(t *testing.T) {
	f := newFixture(t)
	del, err := signing.NewDelegatedSigner(f.state, f.netID, f.head, f.service, 1)
	if err != nil {
		t.Fatal(err)
	}
	kid := del.KeyID()
	ctx := context.Background()
	netHex := hex.EncodeToString(f.netID[:])
	resID := bytes.Repeat([]byte{0x11}, 16)
	nodeID := bytes.Repeat([]byte{0x22}, 32)
	clk := fixedDomainClock{t: time.Unix(1_700_000_000, 0).UTC()}

	cases := []struct {
		name string
		resp *sync.SubmitOpResponse
	}{
		{
			name: "nil response",
			resp: nil,
		},
		{
			name: "mismatched op_hash",
			resp: &sync.SubmitOpResponse{
				Version: sync.ProtocolVersion,
				Status:  sync.SubmitAccepted,
				OpHash:  bytes.Repeat([]byte{0xff}, 32),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemSignerStore(controlplane.SignerState{
				NetworkID:   netHex,
				KeyID:       hex.EncodeToString(kid[:]),
				KeyRole:     "service",
				Incarnation: 1,
			})
			client := &fakeAuthorityClient{
				submitFn: func(*sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
					return tc.resp, nil
				},
				digestFn: func(*sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
					return emptyDigestSummary(f.netID, f.head), nil
				},
			}
			signer, err := controlplane.NewSigner(del, 0, oplog.Hash{})
			if err != nil {
				t.Fatal(err)
			}
			sub, err := controlplane.NewSubmitter(signer, store, client, clk)
			if err != nil {
				t.Fatal(err)
			}

			_, _, err = sub.SubmitSeatLeasePut(ctx, controlplane.SeatLeasePut{
				ResourceID: resID,
				SeatIdx:    0,
				Epoch:      1,
				HolderKind: oplog.HolderNode,
				HolderID:   nodeID,
				State:      oplog.SeatActive,
				Time:       f.now.Uint64() + 1,
			})
			if !errors.Is(err, controlplane.ErrAmbiguousSubmit) {
				t.Fatalf("got err=%v, want ErrAmbiguousSubmit", err)
			}
			st, err := store.GetSigner(ctx, netHex)
			if err != nil {
				t.Fatal(err)
			}
			if st.PendingOp == nil || st.LastSeq != 0 {
				t.Fatalf("expected PendingOp retained and LastSeq=0, got seq=%d pending=%v", st.LastSeq, st.PendingOp)
			}
		})
	}
}

func TestLoadChainAndSyncNetworkOplog(t *testing.T) {
	_, aums, netID, head, chainState, rootKey, adminKey, now := newUsersChainFixture(t)
	del, err := signing.NewDelegatedSigner(chainState, netID, head, adminKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	netHex := hex.EncodeToString(netID[:])
	kid := del.KeyID()
	store := newMemSignerStore(controlplane.SignerState{
		NetworkID:   netHex,
		KeyID:       hex.EncodeToString(kid[:]),
		KeyRole:     "admin",
		Incarnation: 1,
	})
	authStore := sync.NewMemStore()
	if _, err := authStore.AddAUMsAtomic(aums); err != nil {
		t.Fatal(err)
	}
	auth := sync.NewAuthority(sync.AuthorityConfig{
		NetworkID:   netID,
		AuthorityID: [32]byte{0x02},
		Store:       authStore,
		Clock:       fixedClock(now.Physical()),
	})
	caller := sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}

	unreachable := false
	dropNextSubmitResp := false
	client := &fakeAuthorityClient{}
	client.submitFn = func(req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
		if unreachable {
			return nil, errors.New("authority unreachable")
		}
		resp, err := auth.SubmitOp(caller, req)
		if err != nil {
			return nil, err
		}
		if dropNextSubmitResp {
			dropNextSubmitResp = false
			return nil, fmt.Errorf("%w: dropped response after authority commit", controlplane.ErrAmbiguousSubmit)
		}
		return resp, nil
	}
	client.digestFn = func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
		if unreachable {
			return nil, errors.New("authority unreachable")
		}
		return auth.SyncDigest(caller, req)
	}
	client.opsFn = func(req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
		if unreachable {
			return nil, errors.New("authority unreachable")
		}
		return auth.SyncOps(caller, req)
	}

	signer, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := controlplane.NewSubmitter(signer, store, client, fixedDomainClock{t: time.Unix(1_700_000_000, 0).UTC()})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	userID := bytes.Repeat([]byte{0x51}, 16)
	name := "alice"

	// 1. Submit one op via delegated admin key and one out-of-band op via root (meshctl).
	_, putHash, err := sub.SubmitUserPut(ctx, controlplane.UserPut{
		UserID:      userID,
		DisplayName: &name,
		Status:      controlplane.UserStatusActive,
		Time:        now.Uint64() + 1,
	})
	if err != nil {
		t.Fatalf("SubmitUserPut: %v", err)
	}

	// Sign an out-of-band op directly with the root key (simulating meshctl).
	rootUserID := bytes.Repeat([]byte{0x62}, 16)
	rootName := "cli-user"
	op, err := controlplane.BuildUserPutOp(controlplane.UserPut{
		UserID:      rootUserID,
		DisplayName: &rootName,
		Status:      controlplane.UserStatusActive,
		Time:        now.Uint64() + 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	rootPub := rootKey.Public()
	rootKID := chain.KeyIDOf(chain.KeyTypeEd25519, rootPub[:])
	op.Network = bytes.Clone(netID[:])
	op.Author = oplog.SignerID{Key: bytes.Clone(rootKID[:]), Incarnation: 1}
	op.Seq = 1
	op.TrustHead = bytes.Clone(head[:])
	if err := op.Sign(rootKey); err != nil {
		t.Fatal(err)
	}
	raw, err := op.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.SubmitOp(sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(rootKID[:])}, &sync.SubmitOpRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: bytes.Clone(netID[:]),
		Op:        raw,
	}); err != nil {
		t.Fatalf("meshctl SubmitOp: %v", err)
	}

	// 2. SyncOplog returns the verified chain and BOTH authors' ops.
	snap, err := sub.SyncOplog(ctx)
	if err != nil {
		t.Fatalf("SyncOplog: %v", err)
	}
	if snap.ChainHead != head || snap.NetworkID != netID {
		t.Fatalf("unexpected snapshot identity: net=%x head=%x", snap.NetworkID, snap.ChainHead)
	}
	if snap.Set.Len() != 2 {
		t.Fatalf("expected 2 ops in synced snapshot, got %d", snap.Set.Len())
	}
	if _, ok := snap.Set.Copies(putHash); !ok {
		t.Fatalf("expected delegated op %x in synced snapshot", putHash)
	}

	// 3. Ambiguous submit leaves PendingOp; SyncOplog fails while unreachable
	// and observes the accepted tombstone once reachable without mutating PendingOp.
	dropNextSubmitResp = true
	_, tombHash, err := sub.SubmitUserTombstone(ctx, controlplane.UserTombstone{
		UserID: userID,
		Deps:   []oplog.Hash{putHash},
		Time:   now.Uint64() + 3,
	})
	if !errors.Is(err, controlplane.ErrAmbiguousSubmit) {
		t.Fatalf("ambiguous tombstone err=%v, want ErrAmbiguousSubmit", err)
	}

	unreachable = true
	if _, err := sub.SyncOplog(ctx); err == nil {
		t.Fatal("expected SyncOplog to fail while authority is unreachable")
	}
	unreachable = false

	snapAfter, err := sub.SyncOplog(ctx)
	if err != nil {
		t.Fatalf("SyncOplog after recovery: %v", err)
	}
	if _, ok := snapAfter.Set.Copies(tombHash); !ok {
		t.Fatalf("expected accepted tombstone %x in synced snapshot", tombHash)
	}
	st, _ := store.GetSigner(ctx, netHex)
	if st.PendingOp == nil {
		t.Fatal("SyncOplog must remain read-only and leave PendingOp for Submitter retry")
	}

	// 4. RetryPending receives SubmitDuplicate and clears PendingOp cleanly.
	retryResp, _, err := sub.RetryPending(ctx)
	if err != nil || retryResp.Status != sync.SubmitDuplicate {
		t.Fatalf("RetryPending: resp=%+v err=%v", retryResp, err)
	}
	st, _ = store.GetSigner(ctx, netHex)
	if st.PendingOp != nil || st.LastSeq != 2 {
		t.Fatalf("expected PendingOp committed and LastSeq=2, got seq=%d pending=%v", st.LastSeq, st.PendingOp)
	}
}

type hookedSignerStore struct {
	controlplane.SignerStore
	mu            gosync.Mutex
	beforeReserve func(expectedLastSeq uint64)
}

func (h *hookedSignerStore) ReservePendingOp(ctx context.Context, networkID string, incarnation, expectedLastSeq uint64, pending controlplane.PendingOp) error {
	h.mu.Lock()
	fn := h.beforeReserve
	h.beforeReserve = nil
	h.mu.Unlock()
	if fn != nil {
		fn(expectedLastSeq)
	}
	return h.SignerStore.ReservePendingOp(ctx, networkID, incarnation, expectedLastSeq, pending)
}

func TestSubmitterConcurrentCommitAndClearAcrossInstancesDeterministic(t *testing.T) {
	_, aums, netID, head, chainState, _, adminKey, now := newUsersChainFixture(t)
	del, err := signing.NewDelegatedSigner(chainState, netID, head, adminKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	netHex := hex.EncodeToString(netID[:])
	kid := del.KeyID()
	baseStore := newMemSignerStore(controlplane.SignerState{
		NetworkID:   netHex,
		KeyID:       hex.EncodeToString(kid[:]),
		KeyRole:     "admin",
		Incarnation: 1,
	})
	store := &hookedSignerStore{SignerStore: baseStore}

	authStore := sync.NewMemStore()
	if _, err := authStore.AddAUMsAtomic(aums); err != nil {
		t.Fatal(err)
	}
	auth := sync.NewAuthority(sync.AuthorityConfig{
		NetworkID:   netID,
		AuthorityID: [32]byte{0x0b},
		Store:       authStore,
		Clock:       fixedClock(now.Physical()),
	})
	caller := sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}
	clk := fixedDomainClock{t: time.Unix(1_700_000_000, 0).UTC()}

	var muA gosync.Mutex
	var afterAcceptPauseA func()
	var rejectNext bool
	clientA := &fakeAuthorityClient{
		digestFn: func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
			return auth.SyncDigest(caller, req)
		},
		opsFn: func(req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
			return auth.SyncOps(caller, req)
		},
		submitFn: func(req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
			muA.Lock()
			rej := rejectNext
			rejectNext = false
			pause := afterAcceptPauseA
			afterAcceptPauseA = nil
			muA.Unlock()

			var resp *sync.SubmitOpResponse
			if rej {
				op, err := oplog.Decode(req.Op)
				if err != nil {
					return nil, err
				}
				oh, err := op.Hash()
				if err != nil {
					return nil, err
				}
				resp = &sync.SubmitOpResponse{
					Version: sync.ProtocolVersion,
					Status:  sync.SubmitRejected,
					OpHash:  oh[:],
					Reason:  "simulated_reject",
				}
			} else {
				var err error
				resp, err = auth.SubmitOp(caller, req)
				if err != nil {
					return nil, err
				}
			}
			if pause != nil {
				pause()
			}
			return resp, nil
		},
	}

	var muB gosync.Mutex
	var rejectHashB oplog.Hash
	clientB := &fakeAuthorityClient{
		digestFn: func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
			return auth.SyncDigest(caller, req)
		},
		opsFn: func(req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
			return auth.SyncOps(caller, req)
		},
		submitFn: func(req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
			op, err := oplog.Decode(req.Op)
			if err != nil {
				return nil, err
			}
			oh, err := op.Hash()
			if err != nil {
				return nil, err
			}
			muB.Lock()
			rejH := rejectHashB
			muB.Unlock()
			if !rejH.IsZero() && oh == rejH {
				return &sync.SubmitOpResponse{
					Version: sync.ProtocolVersion,
					Status:  sync.SubmitRejected,
					OpHash:  oh[:],
					Reason:  "simulated_reject",
				}, nil
			}
			return auth.SubmitOp(caller, req)
		},
	}

	signerA, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	subA, err := controlplane.NewSubmitter(signerA, store, clientA, clk)
	if err != nil {
		t.Fatal(err)
	}
	signerB, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	subB, err := controlplane.NewSubmitter(signerB, store, clientB, clk)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	u1 := bytes.Repeat([]byte{0x11}, 16)
	u2 := bytes.Repeat([]byte{0x22}, 16)
	u3 := bytes.Repeat([]byte{0x33}, 16)
	u4 := bytes.Repeat([]byte{0x44}, 16)
	u5 := bytes.Repeat([]byte{0x55}, 16)
	name := "user"

	// 1. Accepted CommitPendingOp race across two Submitter instances:
	// subA's op1 (seq=1) is accepted by authority, then subA pauses before CommitPendingOp.
	// subB resolves & commits op1 (LastSeq=1) and submits+commits op2 (seq=2, LastSeq=2).
	// subA resumes CommitPendingOp, reconciles via GetSigner, and returns nil error.
	enteredA1 := make(chan struct{})
	releaseA1 := make(chan struct{})
	muA.Lock()
	afterAcceptPauseA = func() {
		close(enteredA1)
		<-releaseA1
	}
	muA.Unlock()

	type submitOut struct {
		resp *sync.SubmitOpResponse
		hash oplog.Hash
		err  error
	}
	resA1 := make(chan submitOut, 1)
	go func() {
		resp, h, err := subA.SubmitUserPut(ctx, controlplane.UserPut{
			UserID: u1, DisplayName: &name, Status: controlplane.UserStatusActive, Time: now.Uint64() + 1,
		})
		resA1 <- submitOut{resp: resp, hash: h, err: err}
	}()
	<-enteredA1

	respB2, _, err := subB.SubmitUserPut(ctx, controlplane.UserPut{
		UserID: u2, DisplayName: &name, Status: controlplane.UserStatusActive, Time: now.Uint64() + 2,
	})
	if err != nil || respB2.Status != sync.SubmitAccepted {
		t.Fatalf("subB SubmitUserPut during subA commit gap: resp=%+v err=%v", respB2, err)
	}

	close(releaseA1)
	outA1 := <-resA1
	if outA1.err != nil || outA1.resp == nil || outA1.resp.Status != sync.SubmitAccepted {
		t.Fatalf("subA must not fail after authority accepted op1: out=%+v", outA1)
	}
	st, err := store.GetSigner(ctx, netHex)
	if err != nil {
		t.Fatal(err)
	}
	if st.LastSeq != 2 || st.PendingOp != nil {
		t.Fatalf("expected LastSeq=2 and nil PendingOp, got seq=%d pending=%v", st.LastSeq, st.PendingOp)
	}

	// 2. Rejected ClearPendingOp race across two Submitter instances:
	// subA receives SubmitRejected for seq=3 and pauses before ClearPendingOp;
	// subB resolves & clears seq=3 and commits op4 at seq=3.
	enteredA3 := make(chan struct{})
	releaseA3 := make(chan struct{})
	muA.Lock()
	rejectNext = true
	afterAcceptPauseA = func() {
		close(enteredA3)
		<-releaseA3
	}
	muA.Unlock()

	resA3 := make(chan submitOut, 1)
	go func() {
		resp, h, err := subA.SubmitUserPut(ctx, controlplane.UserPut{
			UserID: u3, DisplayName: &name, Status: controlplane.UserStatusActive, Time: now.Uint64() + 3,
		})
		resA3 <- submitOut{resp: resp, hash: h, err: err}
	}()
	<-enteredA3

	stPending, err := store.GetSigner(ctx, netHex)
	if err != nil || stPending.PendingOp == nil {
		t.Fatalf("expected pending op on seq=3: st=%+v err=%v", stPending, err)
	}
	var rejH oplog.Hash
	bRej, _ := hex.DecodeString(stPending.PendingOp.OpHash)
	copy(rejH[:], bRej)
	muB.Lock()
	rejectHashB = rejH
	muB.Unlock()

	respB4, _, err := subB.SubmitUserPut(ctx, controlplane.UserPut{
		UserID: u4, DisplayName: &name, Status: controlplane.UserStatusActive, Time: now.Uint64() + 4,
	})
	if err != nil || respB4.Status != sync.SubmitAccepted {
		t.Fatalf("subB after clearing rejected op3: resp=%+v err=%v", respB4, err)
	}
	muB.Lock()
	rejectHashB = oplog.Hash{}
	muB.Unlock()

	close(releaseA3)
	outA3 := <-resA3
	if !errors.Is(outA3.err, controlplane.ErrAmbiguousSubmit) || outA3.hash != rejH {
		t.Fatalf("subA cannot infer rejection from a different hash at seq=3: out=%+v", outA3)
	}

	// 3. Concurrent ReservePendingOp race: subA pauses before ReservePendingOp(seq=4)
	// while subB advances LastSeq to 4; subA retries at seq=5 and succeeds.
	reserveEntered := make(chan struct{})
	reserveRelease := make(chan struct{})
	store.mu.Lock()
	store.beforeReserve = func(uint64) {
		close(reserveEntered)
		<-reserveRelease
	}
	store.mu.Unlock()

	resA5 := make(chan submitOut, 1)
	go func() {
		resp, h, err := subA.SubmitUserPut(ctx, controlplane.UserPut{
			UserID: u5, DisplayName: &name, Status: controlplane.UserStatusActive, Time: now.Uint64() + 5,
		})
		resA5 <- submitOut{resp: resp, hash: h, err: err}
	}()
	<-reserveEntered

	u6 := bytes.Repeat([]byte{0x66}, 16)
	respB6, _, err := subB.SubmitUserPut(ctx, controlplane.UserPut{
		UserID: u6, DisplayName: &name, Status: controlplane.UserStatusActive, Time: now.Uint64() + 6,
	})
	if err != nil || respB6.Status != sync.SubmitAccepted {
		t.Fatalf("subB seq=4: resp=%+v err=%v", respB6, err)
	}

	close(reserveRelease)
	outA5 := <-resA5
	if outA5.err != nil || outA5.resp == nil || outA5.resp.Status != sync.SubmitAccepted {
		t.Fatalf("subA retry after ReservePendingOp conflict: out=%+v", outA5)
	}
	st, err = store.GetSigner(ctx, netHex)
	if err != nil || st.LastSeq != 5 || st.PendingOp != nil {
		t.Fatalf("expected LastSeq=5 and nil PendingOp, got seq=%d pending=%v err=%v", st.LastSeq, st.PendingOp, err)
	}
}

func TestSubmitterIsPendingOpCommittedLastSeqAdvance(t *testing.T) {
	_, aums, netID, head, chainState, _, adminKey, now := newUsersChainFixture(t)
	del, err := signing.NewDelegatedSigner(chainState, netID, head, adminKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	netHex := hex.EncodeToString(netID[:])
	kid := del.KeyID()
	caller := sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}
	clk := fixedDomainClock{t: time.Unix(1_700_000_000, 0).UTC()}
	ctx := context.Background()

	runCase := func(t *testing.T, opInAuthority bool, syncOpsErr error) error {
		t.Helper()
		store := newMemSignerStore(controlplane.SignerState{
			NetworkID:   netHex,
			KeyID:       hex.EncodeToString(kid[:]),
			KeyRole:     "admin",
			Incarnation: 1,
		})
		authStore := sync.NewMemStore()
		if _, err := authStore.AddAUMsAtomic(aums); err != nil {
			t.Fatal(err)
		}
		auth := sync.NewAuthority(sync.AuthorityConfig{
			NetworkID:   netID,
			AuthorityID: [32]byte{0x0c},
			Store:       authStore,
			Clock:       fixedClock(now.Physical()),
		})

		entered := make(chan struct{})
		release := make(chan struct{})
		client := &fakeAuthorityClient{
			submitFn: func(req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
				var resp *sync.SubmitOpResponse
				if opInAuthority {
					var err error
					resp, err = auth.SubmitOp(caller, req)
					if err != nil {
						return nil, err
					}
				} else {
					op, _ := oplog.Decode(req.Op)
					oh, _ := op.Hash()
					resp = &sync.SubmitOpResponse{
						Version: sync.ProtocolVersion,
						Status:  sync.SubmitAccepted,
						OpHash:  oh[:],
					}
				}
				close(entered)
				<-release
				return resp, nil
			},
			opsFn: func(req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
				if syncOpsErr != nil {
					return nil, syncOpsErr
				}
				return auth.SyncOps(caller, req)
			},
			digestFn: func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
				return auth.SyncDigest(caller, req)
			},
		}

		signer, err := controlplane.NewSigner(del, 0, oplog.Hash{})
		if err != nil {
			t.Fatal(err)
		}
		sub, err := controlplane.NewSubmitter(signer, store, client, clk)
		if err != nil {
			t.Fatal(err)
		}

		errCh := make(chan error, 1)
		name := "alice"
		go func() {
			_, _, err := sub.SubmitUserPut(ctx, controlplane.UserPut{
				UserID: bytes.Repeat([]byte{0x41}, 16), DisplayName: &name, Status: controlplane.UserStatusActive, Time: now.Uint64() + 1,
			})
			errCh <- err
		}()
		<-entered

		// Advance store past pending.Seq=1 to LastSeq=2 with a different op hash.
		st, err := store.GetSigner(ctx, netHex)
		if err != nil || st.PendingOp == nil {
			t.Fatalf("expected pending op: st=%+v err=%v", st, err)
		}
		if err := store.ClearPendingOp(ctx, netHex, 1, 1, st.PendingOp.OpHash, clk.t); err != nil {
			t.Fatal(err)
		}
		if err := store.UpdateChainHead(ctx, netHex, 1, 0, 2, hex.EncodeToString(bytes.Repeat([]byte{0xee}, 32)), clk.t); err != nil {
			t.Fatal(err)
		}

		close(release)
		return <-errCh
	}

	if err := runCase(t, true, nil); err != nil {
		t.Fatalf("LastSeq > pending.Seq with op in authority: got %v, want nil", err)
	}
	if err := runCase(t, false, nil); !errors.Is(err, controlplane.ErrAmbiguousSubmit) {
		t.Fatalf("LastSeq > pending.Seq with op missing from authority: got %v, want ErrAmbiguousSubmit", err)
	}
	if err := runCase(t, true, errors.New("authority down")); !errors.Is(err, controlplane.ErrAmbiguousSubmit) {
		t.Fatalf("LastSeq > pending.Seq with SyncOps failure: got %v, want ErrAmbiguousSubmit", err)
	}
}

func TestSubmitterReserveRetryBackoffJitterCtxAndClearedPending(t *testing.T) {
	_, aums, netID, head, chainState, _, adminKey, now := newUsersChainFixture(t)
	del, err := signing.NewDelegatedSigner(chainState, netID, head, adminKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	netHex := hex.EncodeToString(netID[:])
	kid := del.KeyID()
	caller := sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}
	clk := fixedDomainClock{t: time.Unix(1_700_000_000, 0).UTC()}

	t.Run("cleared_rejected_pending_does_not_terminate_early", func(t *testing.T) {
		baseStore := newMemSignerStore(controlplane.SignerState{
			NetworkID:   netHex,
			KeyID:       hex.EncodeToString(kid[:]),
			KeyRole:     "admin",
			Incarnation: 1,
		})
		authStore := sync.NewMemStore()
		if _, err := authStore.AddAUMsAtomic(aums); err != nil {
			t.Fatal(err)
		}
		auth := sync.NewAuthority(sync.AuthorityConfig{
			NetworkID: netID, AuthorityID: [32]byte{0x0d}, Store: authStore, Clock: fixedClock(now.Physical()),
		})
		client := &fakeAuthorityClient{
			submitFn: func(req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
				return auth.SubmitOp(caller, req)
			},
			digestFn: func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
				return auth.SyncDigest(caller, req)
			},
			opsFn: func(req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
				return auth.SyncOps(caller, req)
			},
		}

		ctx := context.Background()
		var delays []time.Duration
		wrap := &clearOnConflictStore{SignerStore: baseStore}
		signerW, err := controlplane.NewSigner(del, 0, oplog.Hash{})
		if err != nil {
			t.Fatal(err)
		}
		subW, err := controlplane.NewSubmitter(signerW, wrap, client, clk)
		if err != nil {
			t.Fatal(err)
		}
		controlplane.SetRetryWaitForTest(subW, func(_ context.Context, _ int, d time.Duration) error {
			delays = append(delays, d)
			return nil
		})

		name := "alice"
		resp, _, err := subW.SubmitUserPut(ctx, controlplane.UserPut{
			UserID: bytes.Repeat([]byte{0x42}, 16), DisplayName: &name, Status: controlplane.UserStatusActive, Time: now.Uint64() + 1,
		})
		if err != nil || resp == nil || resp.Status != sync.SubmitAccepted {
			t.Fatalf("expected retry to succeed after foreign pending cleared as rejected: resp=%+v err=%v", resp, err)
		}
		if len(delays) != 1 || delays[0] <= 0 {
			t.Fatalf("expected 1 backoff wait with positive delay, got %v", delays)
		}
	})

	t.Run("backoff_respects_ctx_done_without_sleep", func(t *testing.T) {
		store := newMemSignerStore(controlplane.SignerState{
			NetworkID:   netHex,
			KeyID:       hex.EncodeToString(kid[:]),
			KeyRole:     "admin",
			Incarnation: 1,
		})
		store.reserveErr = controlplane.ErrPendingOpExists
		client := &fakeAuthorityClient{
			submitFn: func(*sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
				return nil, errors.New("should not be called")
			},
			digestFn: func(*sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
				return emptyDigestSummary(netID, head), nil
			},
		}
		signer, err := controlplane.NewSigner(del, 0, oplog.Hash{})
		if err != nil {
			t.Fatal(err)
		}
		sub, err := controlplane.NewSubmitter(signer, store, client, clk)
		if err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		var attempts []int
		var delays []time.Duration
		controlplane.SetRetryWaitForTest(sub, func(c context.Context, attempt int, d time.Duration) error {
			attempts = append(attempts, attempt)
			delays = append(delays, d)
			if attempt == 1 {
				cancel()
			}
			return c.Err()
		})

		name := "bob"
		_, oh, err := sub.SubmitUserPut(ctx, controlplane.UserPut{
			UserID: bytes.Repeat([]byte{0x43}, 16), DisplayName: &name, Status: controlplane.UserStatusActive, Time: now.Uint64() + 1,
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if oh != (oplog.Hash{}) {
			t.Fatalf("expected zero opHash on pre-reserve cancel, got %x", oh)
		}
		if len(attempts) != 2 || delays[0] <= 0 || delays[1] <= 0 {
			t.Fatalf("unexpected retry attempts=%v delays=%v", attempts, delays)
		}
	})
}

type clearOnConflictStore struct {
	controlplane.SignerStore
	once bool
}

func (s *clearOnConflictStore) ReservePendingOp(ctx context.Context, networkID string, incarnation, expectedLastSeq uint64, pending controlplane.PendingOp) error {
	if !s.once {
		s.once = true
		return controlplane.ErrPendingOpExists
	}
	return s.SignerStore.ReservePendingOp(ctx, networkID, incarnation, expectedLastSeq, pending)
}

func TestSubmitterSyncOplogCachesUnchangedState(t *testing.T) {
	_, aums, netID, head, chainState, _, adminKey, now := newUsersChainFixture(t)
	del, err := signing.NewDelegatedSigner(chainState, netID, head, adminKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	netHex := hex.EncodeToString(netID[:])
	kid := del.KeyID()
	store := newMemSignerStore(controlplane.SignerState{
		NetworkID:   netHex,
		KeyID:       hex.EncodeToString(kid[:]),
		KeyRole:     "admin",
		Incarnation: 1,
	})
	authStore := sync.NewMemStore()
	if _, err := authStore.AddAUMsAtomic(aums); err != nil {
		t.Fatal(err)
	}
	auth := sync.NewAuthority(sync.AuthorityConfig{
		NetworkID:   netID,
		AuthorityID: [32]byte{0x02},
		Store:       authStore,
		Clock:       fixedClock(now.Physical()),
	})
	caller := sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}

	var digestCalls, opsCalls int
	client := &fakeAuthorityClient{
		submitFn: func(req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
			return auth.SubmitOp(caller, req)
		},
		digestFn: func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
			digestCalls++
			return auth.SyncDigest(caller, req)
		},
		opsFn: func(req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
			opsCalls++
			return auth.SyncOps(caller, req)
		},
	}

	signer, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := controlplane.NewSubmitter(signer, store, client, fixedDomainClock{t: time.Unix(1_700_000_000, 0).UTC()})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	name1 := "alice"
	if _, _, err := sub.SubmitUserPut(ctx, controlplane.UserPut{
		UserID:      bytes.Repeat([]byte{0x71}, 16),
		DisplayName: &name1,
		Status:      controlplane.UserStatusActive,
		Time:        now.Uint64() + 1,
	}); err != nil {
		t.Fatal(err)
	}

	snap1, err := sub.SyncOplogWithWatermark(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	wm1, err := controlplane.ComputeWatermark(netID, snap1.ChainHead, snap1.Set)
	if err != nil {
		t.Fatal(err)
	}
	if opsCalls != 2 {
		t.Fatalf("cold SyncOplog opsCalls=%d, want 2 (chain+ops)", opsCalls)
	}

	// Second sync with unchanged summary hits snapshot cache (0 SyncOps, 1 SyncDigest).
	digestCalls, opsCalls = 0, 0
	snap2, err := sub.SyncOplogWithWatermark(ctx, &wm1)
	if err != nil {
		t.Fatalf("cached SyncOplogWithWatermark: %v", err)
	}
	if digestCalls != 1 || opsCalls != 0 {
		t.Fatalf("cached hit counts: digest=%d ops=%d, want 1 and 0", digestCalls, opsCalls)
	}
	if snap2.OpCount != 1 {
		t.Fatalf("cached OpCount=%d, want 1", snap2.OpCount)
	}

	// New op with unchanged ChainHead reuses cached chain (1 DigestSummary + 1 oplog SyncOps).
	name2 := "bob"
	if _, _, err := sub.SubmitUserPut(ctx, controlplane.UserPut{
		UserID:      bytes.Repeat([]byte{0x72}, 16),
		DisplayName: &name2,
		Status:      controlplane.UserStatusActive,
		Time:        now.Uint64() + 2,
	}); err != nil {
		t.Fatal(err)
	}

	digestCalls, opsCalls = 0, 0
	snap3, err := sub.SyncOplogWithWatermark(ctx, &wm1)
	if err != nil {
		t.Fatalf("incremental SyncOplogWithWatermark: %v", err)
	}
	if digestCalls != 1 || opsCalls != 1 {
		t.Fatalf("unchanged chainHead counts: digest=%d ops=%d, want 1 and 1", digestCalls, opsCalls)
	}
	if snap3.OpCount != 2 {
		t.Fatalf("new OpCount=%d, want 2", snap3.OpCount)
	}
}

// faultySignerStore persists reservations but reports an error, or lets another
// instance finish the op just before it is cleared.
type faultySignerStore struct {
	*memSignerStore
	reserveErr  error
	beforeClear func(networkID string, incarnation, seq uint64, opHash string)
}

func (f *faultySignerStore) ReservePendingOp(ctx context.Context, networkID string, incarnation, lastSeq uint64, pending controlplane.PendingOp) error {
	if err := f.memSignerStore.ReservePendingOp(ctx, networkID, incarnation, lastSeq, pending); err != nil {
		return err
	}
	return f.reserveErr
}

func (f *faultySignerStore) ClearPendingOp(ctx context.Context, networkID string, incarnation, seq uint64, opHash string, at time.Time) error {
	if f.beforeClear != nil {
		f.beforeClear(networkID, incarnation, seq, opHash)
	}
	return f.memSignerStore.ClearPendingOp(ctx, networkID, incarnation, seq, opHash, at)
}

func TestSubmitterAmbiguousReserveAndCommittedBeforeClear(t *testing.T) {
	_, _, netID, head, chainState, _, adminKey, now := newUsersChainFixture(t)
	del, err := signing.NewDelegatedSigner(chainState, netID, head, adminKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	netHex := hex.EncodeToString(netID[:])
	kid := del.KeyID()
	clk := fixedDomainClock{t: time.Unix(1_700_000_000, 0).UTC()}
	ctx := context.Background()
	name := "alice"

	newSub := func(t *testing.T, store *faultySignerStore, client *fakeAuthorityClient) *controlplane.Submitter {
		t.Helper()
		signer, err := controlplane.NewSigner(del, 0, oplog.Hash{})
		if err != nil {
			t.Fatal(err)
		}
		sub, err := controlplane.NewSubmitter(signer, store, client, clk)
		if err != nil {
			t.Fatal(err)
		}
		return sub
	}
	newStore := func() *faultySignerStore {
		return &faultySignerStore{memSignerStore: newMemSignerStore(controlplane.SignerState{
			NetworkID: netHex, KeyID: hex.EncodeToString(kid[:]), KeyRole: "admin", Incarnation: 1,
		})}
	}
	put := controlplane.UserPut{UserID: bytes.Repeat([]byte{0x01}, 16), DisplayName: &name, Status: controlplane.UserStatusActive, Time: now.Uint64() + 1}

	t.Run("reserve error after persist keeps the op hash", func(t *testing.T) {
		store := newStore()
		store.reserveErr = errors.New("connection lost")
		client := &fakeAuthorityClient{
			digestFn: func(*sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
				return emptyDigestSummary(netID, head), nil
			},
		}
		_, h, err := newSub(t, store, client).SubmitUserPut(ctx, put)
		if !errors.Is(err, controlplane.ErrAmbiguousSubmit) || h == (oplog.Hash{}) {
			t.Fatalf("got hash=%x err=%v, want non-zero hash and ErrAmbiguousSubmit", h, err)
		}
	})

	t.Run("committed by another instance is not reported rejected", func(t *testing.T) {
		store := newStore()
		store.beforeClear = func(id string, incarnation, seq uint64, opHash string) {
			if err := store.CommitPendingOp(ctx, id, incarnation, seq, opHash, clk.t); err != nil {
				t.Error(err)
			}
		}
		client := &fakeAuthorityClient{
			submitFn: func(*sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
				return &sync.SubmitOpResponse{Version: sync.ProtocolVersion, Status: sync.SubmitRejected}, nil
			},
			digestFn: func(*sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
				return emptyDigestSummary(netID, head), nil
			},
		}
		resp, _, err := newSub(t, store, client).SubmitUserPut(ctx, put)
		if err != nil || resp == nil || resp.Status != sync.SubmitDuplicate {
			t.Fatalf("got resp=%+v err=%v, want duplicate", resp, err)
		}
	})
}

// committingSignerStore lets another instance commit the op before the failed
// reservation write is reported.
type committingSignerStore struct{ *memSignerStore }

func (c committingSignerStore) ReservePendingOp(ctx context.Context, networkID string, incarnation, lastSeq uint64, pending controlplane.PendingOp) error {
	if err := c.memSignerStore.ReservePendingOp(ctx, networkID, incarnation, lastSeq, pending); err != nil {
		return err
	}
	if err := c.CommitPendingOp(ctx, networkID, incarnation, pending.Seq, pending.OpHash, pending.CreatedAt); err != nil {
		return err
	}
	return errors.New("connection lost")
}

func TestSubmitterReserveErrorAfterForeignCommitStaysAmbiguous(t *testing.T) {
	_, _, netID, head, chainState, _, adminKey, now := newUsersChainFixture(t)
	del, err := signing.NewDelegatedSigner(chainState, netID, head, adminKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	kid := del.KeyID()
	store := committingSignerStore{newMemSignerStore(controlplane.SignerState{
		NetworkID: hex.EncodeToString(netID[:]), KeyID: hex.EncodeToString(kid[:]), KeyRole: "admin", Incarnation: 1,
	})}
	signer, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	client := &fakeAuthorityClient{
		digestFn: func(*sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
			return emptyDigestSummary(netID, head), nil
		},
	}
	sub, err := controlplane.NewSubmitter(signer, store, client, fixedDomainClock{t: time.Unix(1_700_000_000, 0).UTC()})
	if err != nil {
		t.Fatal(err)
	}
	name := "alice"
	_, h, err := sub.SubmitUserPut(context.Background(), controlplane.UserPut{
		UserID: bytes.Repeat([]byte{0x01}, 16), DisplayName: &name, Status: controlplane.UserStatusActive, Time: now.Uint64() + 1,
	})
	if !errors.Is(err, controlplane.ErrAmbiguousSubmit) || h == (oplog.Hash{}) {
		t.Fatalf("got hash=%x err=%v, want non-zero hash and ErrAmbiguousSubmit", h, err)
	}
}

func TestReconcileSeatRequiresEvaluatedOutcome(t *testing.T) {
	h := newH1Harness(t)
	ctx := context.Background()
	sub := h.submitter(t)
	caller := sync.Caller{Role: sync.CallerAdmin, ID: "test"}
	h.client.digestFn = func(r *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) { return h.auth.SyncDigest(caller, r) }
	h.client.opsFn = func(r *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) { return h.auth.SyncOps(caller, r) }
	put := seatPut(0, bytes.Repeat([]byte{1}, 32), h.f.now.Uint64()+10)
	id := oplog.SeatLeaseID(put.ResourceID, 0, 1)
	seatID := hex.EncodeToString(id[:])
	check := func(hash oplog.Hash, action uint8, want bool) {
		t.Helper()
		got, err := sub.ReconcileSeat(ctx, hash, seatID, action)
		if err != nil || got != want {
			t.Fatalf("applied=%v want %v err=%v", got, want, err)
		}
	}
	// A replacement or rebuilt signer can have any cursor. Even an exact
	// cursor match cannot prove evaluation of a missing operation.
	missing := oplog.Hash{7}
	for _, hash := range []string{"", strings.Repeat("aa", 32), hex.EncodeToString(missing[:])} {
		st, _ := h.store.GetSigner(ctx, h.netHex)
		st.LastSeq = 0
		if hash != "" {
			st.LastSeq = 1
		}
		st.PrevOpHash = hash
		h.store.states[h.netHex] = st
		check(missing, oplog.ActionPut, false)
	}
	st, _ := h.store.GetSigner(ctx, h.netHex)
	st.LastSeq = 0
	st.PrevOpHash = ""
	h.store.states[h.netHex] = st
	_, ph, err := sub.SubmitSeatLeasePut(ctx, put)
	if err != nil {
		t.Fatal(err)
	}
	check(ph, oplog.ActionPut, true)
	// A replacement key at the same incarnation starts at zero while an
	// earlier instance has already delivered the previous signer's Put.
	saved, _ := h.store.GetSigner(ctx, h.netHex)
	rotated := saved
	rotated.KeyID = strings.Repeat("cd", 32)
	rotated.LastSeq = 0
	rotated.PrevOpHash = ""
	if err := h.store.SaveSigner(ctx, rotated); err != nil {
		t.Fatal(err)
	}
	check(ph, oplog.ActionPut, true)
	if err := h.store.SaveSigner(ctx, saved); err != nil {
		t.Fatal(err)
	}
	tomb := controlplane.SeatLeaseTombstone{ResourceID: put.ResourceID, Epoch: 1, Time: put.Time + 1, Deps: []oplog.Hash{missing}}
	resp, th, err := sub.SubmitSeatLeaseTombstone(ctx, tomb)
	if err != nil || resp.Status != sync.SubmitStored {
		t.Fatalf("missing dependency: %v %v", resp, err)
	}
	check(th, oplog.ActionTombstone, false)
	tomb.Deps = []oplog.Hash{ph}
	tomb.Time = put.Time - 1
	_, th, err = sub.SubmitSeatLeaseTombstone(ctx, tomb)
	if err != nil {
		t.Fatal(err)
	}
	check(th, oplog.ActionTombstone, false)
	tomb.Time = put.Time + 2
	_, th, err = sub.SubmitSeatLeaseTombstone(ctx, tomb)
	if err != nil {
		t.Fatal(err)
	}
	check(th, oplog.ActionTombstone, true)
}

// TestSubmitterReconcilesAuthorityBeforeSigningAndBlocksBackupRestore simulates
// restoring the API database from an older backup after newer ops were already
// accepted by the authority. Before signing, Submitter must reconcile its
// (KeyID, Incarnation, LastSeq, PrevOpHash) cursor with the authority, refuse
// to sign on any mismatch or unreachable authority, and resume cleanly after
// rotating to a new delegated signer key.
func TestSubmitterReconcilesAuthorityBeforeSigningAndBlocksBackupRestore(t *testing.T) {
	f := newFixture(t)
	del, err := signing.NewDelegatedSigner(f.state, f.netID, f.head, f.service, 1)
	if err != nil {
		t.Fatal(err)
	}
	netHex := hex.EncodeToString(f.netID[:])
	kid := del.KeyID()
	initialState := controlplane.SignerState{
		NetworkID:   netHex,
		KeyID:       hex.EncodeToString(kid[:]),
		KeyRole:     "service",
		Incarnation: 1,
	}
	store := newMemSignerStore(initialState)

	authStore := sync.NewMemStore()
	if _, err := authStore.AddAUMsAtomic(f.aums); err != nil {
		t.Fatal(err)
	}
	auth := sync.NewAuthority(sync.AuthorityConfig{
		NetworkID:   f.netID,
		AuthorityID: [32]byte{0x0e},
		Store:       authStore,
		Clock:       fixedClock(f.now.Physical()),
	})
	caller := sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}

	var digestErr, opsErr error
	client := &fakeAuthorityClient{
		submitFn: func(req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
			return auth.SubmitOp(caller, req)
		},
		digestFn: func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
			if digestErr != nil {
				return nil, digestErr
			}
			return auth.SyncDigest(caller, req)
		},
		opsFn: func(req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
			if opsErr != nil {
				return nil, opsErr
			}
			return auth.SyncOps(caller, req)
		},
	}

	clk := fixedDomainClock{t: time.Unix(1_700_000_000, 0).UTC()}
	newSub := func(t *testing.T, d *signing.DelegatedSigner) *controlplane.Submitter {
		t.Helper()
		signer, err := controlplane.NewSigner(d, 0, oplog.Hash{})
		if err != nil {
			t.Fatal(err)
		}
		sub, err := controlplane.NewSubmitter(signer, store, client, clk)
		if err != nil {
			t.Fatal(err)
		}
		return sub
	}

	ctx := context.Background()
	sub := newSub(t, del)
	nodeA := bytes.Repeat([]byte{0x31}, 32)
	nodeB := bytes.Repeat([]byte{0x32}, 32)
	nodeC := bytes.Repeat([]byte{0x33}, 32)
	nodeD := bytes.Repeat([]byte{0x34}, 32)

	// Take backup #0 before any op is signed (LastSeq=0).
	backupAtSeq0, err := store.GetSigner(ctx, netHex)
	if err != nil {
		t.Fatal(err)
	}

	// Sign and submit op 1 (Seq=1), then take backup #1 (LastSeq=1).
	resp1, h1, err := sub.SubmitSeatLeasePut(ctx, seatPut(0, nodeA, f.now.Uint64()+1))
	if err != nil || resp1.Status != sync.SubmitAccepted {
		t.Fatalf("op1: resp=%+v err=%v", resp1, err)
	}
	backupAtSeq1, err := store.GetSigner(ctx, netHex)
	if err != nil {
		t.Fatal(err)
	}
	if backupAtSeq1.LastSeq != 1 || backupAtSeq1.PrevOpHash != hex.EncodeToString(h1[:]) {
		t.Fatalf("unexpected backupAtSeq1: %+v", backupAtSeq1)
	}

	// Sign and submit ops 2 and 3 after the backup was taken.
	resp2, _, err := sub.SubmitSeatLeasePut(ctx, seatPut(1, nodeB, f.now.Uint64()+2))
	if err != nil || resp2.Status != sync.SubmitAccepted {
		t.Fatalf("op2: resp=%+v err=%v", resp2, err)
	}
	resp3, h3, err := sub.SubmitSeatLeasePut(ctx, seatPut(2, nodeC, f.now.Uint64()+3))
	if err != nil || resp3.Status != sync.SubmitAccepted {
		t.Fatalf("op3: resp=%+v err=%v", resp3, err)
	}
	stateAtSeq3, err := store.GetSigner(ctx, netHex)
	if err != nil {
		t.Fatal(err)
	}
	if authStore.OpCount() != 3 {
		t.Fatalf("authority op count = %d, want 3", authStore.OpCount())
	}

	// 1. Simulate restoring DB to backupAtSeq1 (authority is ahead at Seq=3).
	if err := store.SaveSigner(ctx, backupAtSeq1); err != nil {
		t.Fatal(err)
	}
	callsBefore := len(client.calls)
	_, h, err := newSub(t, del).SubmitSeatLeasePut(ctx, seatPut(3, nodeD, f.now.Uint64()+4))
	if !errors.Is(err, controlplane.ErrChainConflict) {
		t.Fatalf("restore to seq 1: err=%v, want ErrChainConflict", err)
	}
	if h != (oplog.Hash{}) {
		t.Fatalf("restore to seq 1: expected zero op hash, got %x", h)
	}
	if len(client.calls) != callsBefore {
		t.Fatalf("restore to seq 1: SubmitOp must not be called, got %d new calls", len(client.calls)-callsBefore)
	}
	if authStore.OpCount() != 3 {
		t.Fatalf("restore to seq 1: authority must not accept a duplicate seq op, got %d ops", authStore.OpCount())
	}
	if st, _ := store.GetSigner(ctx, netHex); st.PendingOp != nil || st.LastSeq != 1 {
		t.Fatalf("restore to seq 1: store must stay clean, got seq=%d pending=%v", st.LastSeq, st.PendingOp)
	}

	// 2. Simulate restoring DB to backupAtSeq0 (authority is ahead at Seq=3, local cursor is 0).
	if err := store.SaveSigner(ctx, backupAtSeq0); err != nil {
		t.Fatal(err)
	}
	_, _, err = newSub(t, del).SubmitSeatLeasePut(ctx, seatPut(3, nodeD, f.now.Uint64()+5))
	if !errors.Is(err, controlplane.ErrChainConflict) {
		t.Fatalf("restore to seq 0: err=%v, want ErrChainConflict", err)
	}
	if len(client.calls) != callsBefore || authStore.OpCount() != 3 {
		t.Fatalf("restore to seq 0: SubmitOp must not be called")
	}

	// 3. Same sequence number (Seq=3) but wrong PrevOpHash in local DB must be rejected.
	wrongPrev := stateAtSeq3
	wrongPrev.PrevOpHash = hex.EncodeToString(bytes.Repeat([]byte{0xab}, 32))
	if err := store.SaveSigner(ctx, wrongPrev); err != nil {
		t.Fatal(err)
	}
	_, _, err = newSub(t, del).SubmitSeatLeasePut(ctx, seatPut(3, nodeD, f.now.Uint64()+6))
	if !errors.Is(err, controlplane.ErrChainConflict) {
		t.Fatalf("prev_op_hash mismatch: err=%v, want ErrChainConflict", err)
	}
	if len(client.calls) != callsBefore {
		t.Fatalf("prev_op_hash mismatch: SubmitOp must not be called")
	}

	// 4. Local DB ahead of authority (Seq=4 local vs Seq=3 authority) must be rejected.
	localAhead := stateAtSeq3
	localAhead.LastSeq = 4
	localAhead.PrevOpHash = hex.EncodeToString(bytes.Repeat([]byte{0xcd}, 32))
	if err := store.SaveSigner(ctx, localAhead); err != nil {
		t.Fatal(err)
	}
	_, _, err = newSub(t, del).SubmitSeatLeasePut(ctx, seatPut(3, nodeD, f.now.Uint64()+7))
	if !errors.Is(err, controlplane.ErrChainConflict) {
		t.Fatalf("local ahead of authority: err=%v, want ErrChainConflict", err)
	}
	if len(client.calls) != callsBefore {
		t.Fatalf("local ahead of authority: SubmitOp must not be called")
	}

	// 5. No authority reachable (SyncDigest fails, or SyncOps fails when LastSeq > 0)
	// must fail closed without signing or reserving.
	if err := store.SaveSigner(ctx, stateAtSeq3); err != nil {
		t.Fatal(err)
	}
	digestErr = errors.New("dial tcp: connection refused")
	_, _, err = newSub(t, del).SubmitSeatLeasePut(ctx, seatPut(3, nodeD, f.now.Uint64()+8))
	if !errors.Is(err, controlplane.ErrOplogSyncFailed) {
		t.Fatalf("unreachable authority (SyncDigest): err=%v, want ErrOplogSyncFailed", err)
	}
	digestErr = nil
	opsErr = errors.New("dial tcp: connection reset")
	_, _, err = newSub(t, del).SubmitSeatLeasePut(ctx, seatPut(3, nodeD, f.now.Uint64()+9))
	if !errors.Is(err, controlplane.ErrOplogSyncFailed) {
		t.Fatalf("unreachable authority (SyncOps): err=%v, want ErrOplogSyncFailed", err)
	}
	opsErr = nil
	if len(client.calls) != callsBefore {
		t.Fatalf("unreachable authority: SubmitOp must not be called")
	}
	if st, _ := store.GetSigner(ctx, netHex); st.PendingOp != nil || st.LastSeq != 3 || st.PrevOpHash != hex.EncodeToString(h3[:]) {
		t.Fatalf("unreachable authority: store must remain unchanged, got %+v", st)
	}

	// 6. Existing equivocation at Seq=3 on authority must also block signing.
	forkSigner, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	opsAfter1 := authStore.OpsByAuthorAfter(kid, 1, 1, nil)
	if len(opsAfter1) == 0 || opsAfter1[0].Seq != 2 {
		t.Fatalf("expected seq=2 op in authority store, got %+v", opsAfter1)
	}
	_, _, forkRaw, err := forkSigner.SignSeatLeasePutAt(seatPut(99, nodeD, f.now.Uint64()+10), 2, opsAfter1[0].Hash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.SubmitOp(caller, &sync.SubmitOpRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: bytes.Clone(f.netID[:]),
		Op:        forkRaw,
	}); err != nil {
		t.Fatal(err)
	}
	_, _, err = newSub(t, del).SubmitSeatLeasePut(ctx, seatPut(4, nodeD, f.now.Uint64()+11))
	if !errors.Is(err, controlplane.ErrChainConflict) {
		t.Fatalf("existing fork at tip: err=%v, want ErrChainConflict", err)
	}
	if len(client.calls) != callsBefore {
		t.Fatalf("existing fork at tip: SubmitOp must not be called")
	}

	// 7. Recovery via delegated signer key rotation (new key admitted, old key
	// forward-removed) resets cursor cleanly at Seq=0 and resumes signing.
	newSvcKey := testKey(t, 9)
	newPub := newSvcKey.Public()
	addNewKey := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    f.head[:],
		Key: &chain.KeyDef{
			Type:   chain.KeyTypeEd25519,
			Public: newPub[:],
			Role:   chain.RoleService,
			Weight: 0,
			Scopes: []string{"res:lease"},
		},
		Created: f.now.Uint64() + 12,
	}
	if err := addNewKey.Sign(f.root); err != nil {
		t.Fatal(err)
	}
	addNewRaw, err := addNewKey.Encode()
	if err != nil {
		t.Fatal(err)
	}
	addNewHead, err := addNewKey.Hash()
	if err != nil {
		t.Fatal(err)
	}
	remOldKey := &chain.AUM{
		Version: 1,
		Kind:    chain.KindRemoveKey,
		Prev:    addNewHead[:],
		KeyID:   kid[:],
		Revoke:  &chain.RevokeSpec{Mode: chain.RevokeForward},
		Created: f.now.Uint64() + 13,
	}
	if err := remOldKey.Sign(f.root); err != nil {
		t.Fatal(err)
	}
	remOldRaw, err := remOldKey.Encode()
	if err != nil {
		t.Fatal(err)
	}
	newHead, err := remOldKey.Hash()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authStore.AddAUMsAtomic([][]byte{addNewRaw, remOldRaw}); err != nil {
		t.Fatal(err)
	}
	newChainState, ok := authStore.ChainState(newHead)
	if !ok {
		t.Fatal("missing rotated chain state")
	}
	delRotated, err := signing.NewDelegatedSigner(newChainState, f.netID, newHead, newSvcKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	newKID := delRotated.KeyID()
	caller = sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(newKID[:])}
	if err := store.SaveSigner(ctx, controlplane.SignerState{
		NetworkID:   netHex,
		KeyID:       hex.EncodeToString(newKID[:]),
		KeyRole:     "service",
		Incarnation: 1,
	}); err != nil {
		t.Fatal(err)
	}

	respRotated, hRot, err := newSub(t, delRotated).SubmitSeatLeasePut(ctx, seatPut(4, nodeD, f.now.Uint64()+14))
	if err != nil || respRotated.Status != sync.SubmitAccepted {
		t.Fatalf("submit after key rotation: resp=%+v err=%v", respRotated, err)
	}
	if st, _ := store.GetSigner(ctx, netHex); st.LastSeq != 1 || st.PrevOpHash != hex.EncodeToString(hRot[:]) {
		t.Fatalf("state after rotated submit: %+v", st)
	}
}

func TestSeatReserveFailureAfterPublicationKeepsHash(t *testing.T) {
	for _, scenario := range []string{"persisted", "concurrent commit", "unsettled write"} {
		t.Run(scenario, func(t *testing.T) {
			h := newH1Harness(t)
			var store controlplane.SignerStore
			switch scenario {
			case "persisted":
				store = &faultySignerStore{memSignerStore: h.store, reserveErr: errors.New("lost commit reply")}
			case "concurrent commit":
				store = committingSignerStore{h.store}
			default:
				h.store.reserveErr = controlplane.ErrAmbiguousSubmit
				store = h.store
			}
			signer, err := controlplane.NewSigner(h.del, 0, oplog.Hash{})
			if err != nil {
				t.Fatal(err)
			}
			sub, err := controlplane.NewSubmitter(signer, store, h.client, h.clock)
			if err != nil {
				t.Fatal(err)
			}
			resp, hash, err := sub.SubmitSeatLeasePut(t.Context(), seatPut(0, bytes.Repeat([]byte{1}, 32), h.f.now.Uint64()+1))
			if !errors.Is(err, controlplane.ErrAmbiguousSubmit) || hash.IsZero() || len(h.client.calls) != 0 || controlplane.FailedBeforeSubmit(resp, hash, err) {
				t.Fatalf("hash=%x err=%v submit calls=%d", hash, err, len(h.client.calls))
			}
		})
	}
}

type cancelOnCommitStore struct {
	*memSignerStore
	cancel context.CancelFunc
}

func (c *cancelOnCommitStore) CommitPendingOp(ctx context.Context, networkID string, incarnation, seq uint64, opHash string, updatedAt time.Time) error {
	// Simulate another instance committing the op just as our request context is canceled.
	if err := c.memSignerStore.CommitPendingOp(context.Background(), networkID, incarnation, seq, opHash, updatedAt); err != nil {
		return err
	}
	c.cancel()
	return controlplane.ErrChainConflict
}

func (c *cancelOnCommitStore) GetSigner(ctx context.Context, networkID string) (controlplane.SignerState, error) {
	if err := ctx.Err(); err != nil {
		return controlplane.SignerState{}, err
	}
	return c.memSignerStore.GetSigner(ctx, networkID)
}

func TestSubmitterCommitRaceReadsCommittedSignerAfterCancel(t *testing.T) {
	h := newH1Harness(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	store := &cancelOnCommitStore{memSignerStore: h.store, cancel: cancel}
	signer, err := controlplane.NewSigner(h.del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := controlplane.NewSubmitter(signer, store, h.client, h.clock)
	if err != nil {
		t.Fatal(err)
	}
	resp, hash, err := sub.SubmitSeatLeasePut(ctx, seatPut(0, bytes.Repeat([]byte{2}, 32), h.f.now.Uint64()+1))
	if err != nil || resp == nil || hash.IsZero() {
		t.Fatalf("expected concurrent commit recognized after cancel: resp=%+v hash=%x err=%v", resp, hash, err)
	}
}
