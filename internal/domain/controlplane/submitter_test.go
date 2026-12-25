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

	// Definitive SubmitRejected clears PendingOp without advancing LastSeq.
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
	if err != nil {
		t.Fatalf("rejected submit returned unexpected err: %v", err)
	}
	if rejResp.Status != sync.SubmitRejected {
		t.Fatalf("status=%d, want SubmitRejected", rejResp.Status)
	}
	st, err = store.GetSigner(ctx, netHex)
	if err != nil {
		t.Fatal(err)
	}
	if st.PendingOp != nil || st.LastSeq != 2 {
		t.Fatalf("expected pending cleared and seq unchanged at 2, got seq=%d pending=%v", st.LastSeq, st.PendingOp)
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
	failing := false
	client := &fakeAuthorityClient{}
	client.submitFn = func(req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
		if failing {
			return nil, errors.New("dial tcp: connection refused")
		}
		return auth.SubmitOp(sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}, req)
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

func TestSubmitterBeforeSubmitHookAndLookupOp(t *testing.T) {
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

	// 1. BeforeSubmit error aborts before ReservePendingOp and before SubmitOp.
	sentinel := errors.New("reservation superseded")
	abortCtx := controlplane.WithBeforeSubmit(ctx, func(context.Context, oplog.Hash) error {
		return sentinel
	})
	_, abortedHash, err := sub.SubmitUserPut(abortCtx, controlplane.UserPut{
		UserID:      userID,
		DisplayName: &name,
		Status:      controlplane.UserStatusActive,
		Time:        now.Uint64() + 1,
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("aborted SubmitUserPut err=%v, want %v", err, sentinel)
	}
	if abortedHash != (oplog.Hash{}) {
		t.Fatalf("aborted SubmitUserPut must return zero hash, got %x", abortedHash)
	}
	if len(client.calls) != 0 {
		t.Fatalf("SubmitOp must not be called when BeforeSubmit fails, got %d calls", len(client.calls))
	}
	st, _ := store.GetSigner(ctx, netHex)
	if st.PendingOp != nil || st.LastSeq != 0 {
		t.Fatalf("expected clean signer state after BeforeSubmit abort, got seq=%d pending=%v", st.LastSeq, st.PendingOp)
	}

	// 2. BeforeSubmit observes opHash before ReservePendingOp / SubmitOp.
	var hookHash oplog.Hash
	var sawPendingDuringHook bool
	var callsDuringHook int
	recordCtx := controlplane.WithBeforeSubmit(ctx, func(bCtx context.Context, h oplog.Hash) error {
		hookHash = h
		stCur, _ := store.GetSigner(bCtx, netHex)
		sawPendingDuringHook = stCur.PendingOp != nil
		callsDuringHook = len(client.calls)
		return nil
	})
	tPut := now.Uint64() + 2
	_, putHash, err := sub.SubmitUserPut(recordCtx, controlplane.UserPut{
		UserID:      userID,
		DisplayName: &name,
		Status:      controlplane.UserStatusActive,
		Time:        tPut,
	})
	if err != nil {
		t.Fatalf("SubmitUserPut: %v", err)
	}
	if hookHash != putHash {
		t.Fatalf("BeforeSubmit hash = %x, want %x", hookHash, putHash)
	}
	if sawPendingDuringHook || callsDuringHook != 0 {
		t.Fatalf("BeforeSubmit must run before ReservePendingOp and SubmitOp: pending=%v calls=%d", sawPendingDuringHook, callsDuringHook)
	}

	// 3. LookupOp by exact hash (found & missing).
	foundByHash, err := sub.LookupOp(ctx, controlplane.OpLookupQuery{
		OpHash:     hex.EncodeToString(putHash[:]),
		EntityType: oplog.EntityUser,
		EntityID:   userID,
		Action:     oplog.ActionPut,
		AuthorKey:  kid[:],
		OpTime:     tPut,
	})
	if err != nil || !foundByHash.Found || foundByHash.OpHash != putHash || foundByHash.Op == nil {
		t.Fatalf("LookupOp by hash: res=%+v err=%v", foundByHash, err)
	}

	missingHash := strings.Repeat("aa", 32)
	notFoundByHash, err := sub.LookupOp(ctx, controlplane.OpLookupQuery{
		OpHash:     missingHash,
		EntityType: oplog.EntityUser,
		EntityID:   userID,
		Action:     oplog.ActionPut,
		AuthorKey:  kid[:],
		OpTime:     tPut,
	})
	if err != nil || notFoundByHash.Found {
		t.Fatalf("LookupOp missing hash: res=%+v err=%v", notFoundByHash, err)
	}

	// 4. LookupOp without OpHash (fallback to SyncDigest + SyncOps author range).
	foundByAuthor, err := sub.LookupOp(ctx, controlplane.OpLookupQuery{
		EntityType: oplog.EntityUser,
		EntityID:   userID,
		Action:     oplog.ActionPut,
		AuthorKey:  kid[:],
		OpTime:     tPut,
	})
	if err != nil || !foundByAuthor.Found || foundByAuthor.OpHash != putHash {
		t.Fatalf("LookupOp by author+time: res=%+v err=%v", foundByAuthor, err)
	}
	notFoundByTime, err := sub.LookupOp(ctx, controlplane.OpLookupQuery{
		EntityType: oplog.EntityUser,
		EntityID:   userID,
		Action:     oplog.ActionPut,
		AuthorKey:  kid[:],
		OpTime:     tPut + 999,
	})
	if err != nil || notFoundByTime.Found {
		t.Fatalf("LookupOp missing opTime: res=%+v err=%v", notFoundByTime, err)
	}

	// 5. Ambiguous tombstone submit leaves PendingOp; LookupOp fails while authority
	// is unreachable and resolves PendingOp + returns Found=true once reachable.
	dropNextSubmitResp = true
	tTomb := now.Uint64() + 3
	_, tombHash, err := sub.SubmitUserTombstone(ctx, controlplane.UserTombstone{
		UserID: userID,
		Deps:   []oplog.Hash{putHash},
		Time:   tTomb,
	})
	if !errors.Is(err, controlplane.ErrAmbiguousSubmit) {
		t.Fatalf("ambiguous tombstone err=%v, want ErrAmbiguousSubmit", err)
	}

	unreachable = true
	if _, err := sub.LookupOp(ctx, controlplane.OpLookupQuery{
		OpHash:     hex.EncodeToString(tombHash[:]),
		EntityType: oplog.EntityUser,
		EntityID:   userID,
		Action:     oplog.ActionTombstone,
		AuthorKey:  kid[:],
		OpTime:     tTomb,
	}); err == nil {
		t.Fatal("expected LookupOp to fail while authority is unreachable")
	}
	st, _ = store.GetSigner(ctx, netHex)
	if st.PendingOp == nil {
		t.Fatal("PendingOp must remain intact while authority is unreachable")
	}

	unreachable = false
	foundTomb, err := sub.LookupOp(ctx, controlplane.OpLookupQuery{
		OpHash:     hex.EncodeToString(tombHash[:]),
		EntityType: oplog.EntityUser,
		EntityID:   userID,
		Action:     oplog.ActionTombstone,
		AuthorKey:  kid[:],
		OpTime:     tTomb,
	})
	if err != nil || !foundTomb.Found || foundTomb.OpHash != tombHash {
		t.Fatalf("LookupOp after recovery: res=%+v err=%v", foundTomb, err)
	}
	st, _ = store.GetSigner(ctx, netHex)
	if st.PendingOp != nil || st.LastSeq != 2 {
		t.Fatalf("expected PendingOp committed and LastSeq=2 after LookupOp, got seq=%d pending=%v", st.LastSeq, st.PendingOp)
	}
}
