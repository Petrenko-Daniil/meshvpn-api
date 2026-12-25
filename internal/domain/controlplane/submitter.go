package controlplane

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	gosync "sync"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

// ErrNilStore indicates a nil SignerStore was supplied to Submitter.
var ErrNilStore = errors.New("controlplane: signer store is required")

// ErrNilClient indicates a nil AuthorityClient was supplied to Submitter.
var ErrNilClient = errors.New("controlplane: authority client is required")

// Submitter coordinates durable chain-slot reservation and idempotent op
// submission. Every signed op is persisted to SignerStore before SubmitOp is
// called; if the submit outcome is ambiguous, the slot remains reserved and
// RetryPending resends only the exact persisted bytes. No different op can be
// signed for the same (Incarnation, Seq, PrevOpHash) slot while a PendingOp
// exists.
type Submitter struct {
	mu     gosync.Mutex
	signer *Signer
	store  SignerStore
	client AuthorityClient
	clock  domain.Clock

	// cacheMu guards verified snapshot/chain state so unchanged trust-chain heads
	// and unchanged (ChainHead, OpsDigest, OpCount, Authors) summaries avoid
	// redundant SyncOps traffic against rate-limited authorities while still
	// checking live DigestSummary on every call.
	cacheMu         gosync.RWMutex
	cachedChainHead chain.Hash
	cachedChain     *chain.Chain
	cachedSnap      *OplogSnapshot
	cachedWM        *ProjectionWatermark
}

// NewSubmitter constructs a Submitter backed by signer, store, client, and clock.
func NewSubmitter(signer *Signer, store SignerStore, client AuthorityClient, clock domain.Clock) (*Submitter, error) {
	if signer == nil {
		return nil, ErrNilSigner
	}
	if store == nil {
		return nil, ErrNilStore
	}
	if client == nil {
		return nil, ErrNilClient
	}
	if clock == nil {
		clock = domain.SystemClock{}
	}
	return &Submitter{
		signer: signer,
		store:  store,
		client: client,
		clock:  clock,
	}, nil
}

// KeyID returns the delegated signer's chain key identifier.
func (s *Submitter) KeyID() chain.KeyID { return s.signer.KeyID() }

// KeyDef returns a defensive copy of the delegated signer's chain key definition.
func (s *Submitter) KeyDef() chain.KeyDef { return s.signer.KeyDef() }

// SyncOplog fetches the network's verified trust chain and full op set from
// the configured authority without modifying local signer state.
func (s *Submitter) SyncOplog(ctx context.Context) (*OplogSnapshot, error) {
	return s.SyncOplogWithWatermark(ctx, nil)
}

// SyncOplogWithWatermark fetches the network's verified trust chain and full
// op set, failing closed if the authority summary or collected ops do not
// cover minWatermark.
func (s *Submitter) SyncOplogWithWatermark(ctx context.Context, minWatermark *ProjectionWatermark) (*OplogSnapshot, error) {
	if s.client == nil {
		return nil, fmt.Errorf("%w: %w", ErrOplogSyncFailed, ErrNilClient)
	}
	if minWatermark != nil {
		if err := minWatermark.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrOplogSyncFailed, err)
		}
	}
	netID := s.signer.NetworkID()
	head, opsDigest, opCount, frontiers, err := collectDigestSummary(ctx, s.client, netID)
	if err != nil {
		return nil, err
	}
	if err := CheckSummaryCoversWatermark(opCount, opsDigest, frontiers, minWatermark); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrOplogSyncFailed, err)
	}

	s.cacheMu.RLock()
	var cachedC *chain.Chain
	if s.cachedChain != nil && s.cachedChainHead == head {
		cachedC = s.cachedChain
	}
	var hitSnap *OplogSnapshot
	var hitWM *ProjectionWatermark
	if s.cachedSnap != nil &&
		s.cachedWM != nil &&
		s.cachedSnap.ChainHead == head &&
		s.cachedSnap.OpCount == opCount &&
		bytes.Equal(s.cachedSnap.OpsDigest, opsDigest) &&
		frontiersEqual(s.cachedSnap.Authors, frontiers) {
		hitSnap = s.cachedSnap
		hitWM = s.cachedWM
	}
	s.cacheMu.RUnlock()

	if hitSnap != nil {
		if err := CheckWatermarkCovers(hitWM, minWatermark); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrOplogSyncFailed, err)
		}
		return cloneOplogSnapshot(hitSnap), nil
	}

	c := cachedC
	if c == nil {
		var gotHead chain.Hash
		c, gotHead, err = LoadChain(ctx, s.client, netID)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrOplogSyncFailed, err)
		}
		if gotHead != head {
			return nil, fmt.Errorf("%w: chain head changed during oplog sync", ErrOplogSyncFailed)
		}
	}

	snap, wm, err := fetchSnapshotFromSummary(ctx, s.client, netID, c, head, opsDigest, opCount, frontiers, minWatermark)
	if err != nil {
		return nil, err
	}

	s.cacheMu.Lock()
	s.cachedChainHead = head
	s.cachedChain = c
	s.cachedSnap = snap
	s.cachedWM = wm
	s.cacheMu.Unlock()

	return cloneOplogSnapshot(snap), nil
}

// SubmitSeatLeasePut reserves the next chain slot with the signed
// EntitySeatLease Put bytes before submitting them to the authority.
// If a prior op is still pending, it returns ErrPendingOpExists without signing.
func (s *Submitter) SubmitSeatLeasePut(ctx context.Context, in SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	return s.signReserveAndSubmit(ctx, func(lastSeq uint64, prev oplog.Hash) (*oplog.Op, oplog.Hash, []byte, error) {
		return s.signer.SignSeatLeasePutAt(in, lastSeq, prev)
	})
}

// SubmitSeatLeaseTombstone reserves the next chain slot with the signed
// EntitySeatLease Tombstone bytes before submitting them to the authority.
// If a prior op is still pending, it returns ErrPendingOpExists without signing.
func (s *Submitter) SubmitSeatLeaseTombstone(ctx context.Context, in SeatLeaseTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
	return s.signReserveAndSubmit(ctx, func(lastSeq uint64, prev oplog.Hash) (*oplog.Op, oplog.Hash, []byte, error) {
		return s.signer.SignSeatLeaseTombstoneAt(in, lastSeq, prev)
	})
}

// SubmitUserPut reserves the next chain slot with the signed EntityUser Put
// bytes before submitting them to the authority.
func (s *Submitter) SubmitUserPut(ctx context.Context, in UserPut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	return s.signReserveAndSubmit(ctx, func(lastSeq uint64, prev oplog.Hash) (*oplog.Op, oplog.Hash, []byte, error) {
		return s.signer.SignUserPutAt(in, lastSeq, prev)
	})
}

// SubmitUserTombstone reserves the next chain slot with the signed EntityUser
// Tombstone bytes before submitting them to the authority.
func (s *Submitter) SubmitUserTombstone(ctx context.Context, in UserTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
	return s.signReserveAndSubmit(ctx, func(lastSeq uint64, prev oplog.Hash) (*oplog.Op, oplog.Hash, []byte, error) {
		return s.signer.SignUserTombstoneAt(in, lastSeq, prev)
	})
}

// SubmitDevicePut reserves the next chain slot with the signed EntityDevice Put
// bytes before submitting them to the authority.
func (s *Submitter) SubmitDevicePut(ctx context.Context, in DevicePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	return s.signReserveAndSubmit(ctx, func(lastSeq uint64, prev oplog.Hash) (*oplog.Op, oplog.Hash, []byte, error) {
		return s.signer.SignDevicePutAt(in, lastSeq, prev)
	})
}

// SubmitDeviceTombstone reserves the next chain slot with the signed
// EntityDevice Tombstone bytes before submitting them to the authority.
func (s *Submitter) SubmitDeviceTombstone(ctx context.Context, in DeviceTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
	return s.signReserveAndSubmit(ctx, func(lastSeq uint64, prev oplog.Hash) (*oplog.Op, oplog.Hash, []byte, error) {
		return s.signer.SignDeviceTombstoneAt(in, lastSeq, prev)
	})
}

// SubmitDeviceRevoke reserves the next chain slot with the signed EntityDevice
// Revoke bytes before submitting them to the authority.
func (s *Submitter) SubmitDeviceRevoke(ctx context.Context, in DeviceRevoke) (*sync.SubmitOpResponse, oplog.Hash, error) {
	return s.signReserveAndSubmit(ctx, func(lastSeq uint64, prev oplog.Hash) (*oplog.Op, oplog.Hash, []byte, error) {
		return s.signer.SignDeviceRevokeAt(in, lastSeq, prev)
	})
}

// RetryPending resends the exact persisted PendingOp bytes to the authority
// without signing a new op. It returns ErrNoPendingOp if no slot is reserved.
func (s *Submitter) RetryPending(ctx context.Context) (*sync.SubmitOpResponse, oplog.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	netID := s.signer.NetworkID()
	netHex := hex.EncodeToString(netID[:])
	st, err := s.store.GetSigner(ctx, netHex)
	if err != nil {
		return nil, oplog.Hash{}, err
	}
	if st.PendingOp == nil {
		return nil, oplog.Hash{}, ErrNoPendingOp
	}
	if st.PendingOp.Incarnation != s.signer.Incarnation() {
		return nil, oplog.Hash{}, ErrChainConflict
	}
	return s.submitAndReconcile(ctx, netID, netHex, *st.PendingOp)
}

func (s *Submitter) signReserveAndSubmit(
	ctx context.Context,
	signFn func(lastSeq uint64, prev oplog.Hash) (*oplog.Op, oplog.Hash, []byte, error),
) (*sync.SubmitOpResponse, oplog.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	netID := s.signer.NetworkID()
	netHex := hex.EncodeToString(netID[:])
	st, err := s.store.GetSigner(ctx, netHex)
	if err != nil {
		return nil, oplog.Hash{}, err
	}
	if st.PendingOp != nil {
		// A previous submit left its slot reserved (transport error, timeout,
		// or restart). Resend those exact persisted bytes first; only once that
		// op has a definitive outcome may a new op take the slot. If the
		// resend is still ambiguous, nothing new is signed or sent.
		if err := s.resolvePendingLocked(ctx, netID, netHex, *st.PendingOp); err != nil {
			return nil, oplog.Hash{}, fmt.Errorf("%w: %w", ErrPendingOpExists, err)
		}
		st, err = s.store.GetSigner(ctx, netHex)
		if err != nil {
			return nil, oplog.Hash{}, err
		}
		if st.PendingOp != nil {
			return nil, oplog.Hash{}, ErrPendingOpExists
		}
	}
	if st.Incarnation != s.signer.Incarnation() {
		return nil, oplog.Hash{}, ErrChainConflict
	}
	prev, err := parseChainHead(st.LastSeq, st.PrevOpHash)
	if err != nil {
		return nil, oplog.Hash{}, err
	}

	op, h, raw, err := signFn(st.LastSeq, prev)
	if err != nil {
		return nil, oplog.Hash{}, err
	}

	pending := PendingOp{
		Incarnation: st.Incarnation,
		Seq:         op.Seq,
		OpHash:      hex.EncodeToString(h[:]),
		Op:          bytes.Clone(raw),
		CreatedAt:   s.clock.NowUTC(ctx),
	}
	if err := s.store.ReservePendingOp(ctx, netHex, st.Incarnation, st.LastSeq, pending); err != nil {
		return nil, oplog.Hash{}, err
	}
	return s.submitAndReconcile(ctx, netID, netHex, pending)
}

// resolvePendingLocked resends pending bytes and reconciles the reservation.
// It returns nil only when the op reached a definitive accepted, duplicate,
// stored, or rejected outcome and the slot is free again (committed or cleared).
// Caller must hold s.mu.
func (s *Submitter) resolvePendingLocked(ctx context.Context, netID [32]byte, netHex string, pending PendingOp) error {
	if pending.Incarnation != s.signer.Incarnation() {
		return ErrChainConflict
	}
	_, _, err := s.submitAndReconcile(ctx, netID, netHex, pending)
	return err
}

func (s *Submitter) submitAndReconcile(ctx context.Context, netID [32]byte, netHex string, pending PendingOp) (*sync.SubmitOpResponse, oplog.Hash, error) {
	h, err := parseHash32(pending.OpHash)
	if err != nil {
		return nil, oplog.Hash{}, fmt.Errorf("%w: pending op hash: %w", ErrChainConflict, err)
	}
	if len(pending.Op) == 0 {
		return nil, h, fmt.Errorf("%w: empty pending op bytes", ErrChainConflict)
	}

	resp, err := s.client.SubmitOp(ctx, &sync.SubmitOpRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: bytes.Clone(netID[:]),
		Op:        bytes.Clone(pending.Op),
	})
	if err != nil {
		// Keep the reserved slot intact on any transport, timeout, or ambiguous error.
		return nil, h, err
	}
	if resp == nil {
		return nil, h, fmt.Errorf("%w: empty submit response", ErrAmbiguousSubmit)
	}

	now := s.clock.NowUTC(ctx)
	switch resp.Status {
	case sync.SubmitAccepted, sync.SubmitDuplicate, sync.SubmitStored:
		if len(resp.OpHash) > 0 && !bytes.Equal(resp.OpHash, h[:]) {
			return nil, h, fmt.Errorf("%w: response op_hash mismatch", ErrAmbiguousSubmit)
		}
		if err := s.store.CommitPendingOp(ctx, netHex, pending.Incarnation, pending.Seq, pending.OpHash, now); err != nil {
			// The authority already accepted/stored the op; keep PendingOp so a
			// subsequent RetryPending receives SubmitDuplicate and commits cleanly.
			return resp, h, err
		}
		return resp, h, nil
	case sync.SubmitRejected:
		if err := s.store.ClearPendingOp(ctx, netHex, pending.Incarnation, pending.Seq, pending.OpHash, now); err != nil {
			return resp, h, err
		}
		return resp, h, nil
	default:
		return nil, h, fmt.Errorf("%w: unexpected submit status %d", ErrAmbiguousSubmit, resp.Status)
	}
}

func parseChainHead(lastSeq uint64, prevHex string) (oplog.Hash, error) {
	if lastSeq == 0 {
		if prevHex != "" {
			return oplog.Hash{}, ErrInvalidChainHead
		}
		return oplog.Hash{}, nil
	}
	h, err := parseHash32(prevHex)
	if err != nil {
		return oplog.Hash{}, ErrInvalidChainHead
	}
	return h, nil
}

func parseHash32(s string) (oplog.Hash, error) {
	var out oplog.Hash
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(out) {
		return out, ErrInvalidChainHead
	}
	copy(out[:], b)
	return out, nil
}
