package controlplane

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	gosync "sync"
	"time"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

const (
	maxReserveAttempts    = 6
	reserveRetryBaseDelay = 2 * time.Millisecond
	reserveRetryMaxDelay  = 32 * time.Millisecond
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
	mu        gosync.Mutex
	signer    *Signer
	store     SignerStore
	client    AuthorityClient
	clock     domain.Clock
	waitRetry func(ctx context.Context, attempt int, delay time.Duration) error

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

	for attempt := range maxReserveAttempts {
		if err := ctx.Err(); err != nil {
			return nil, oplog.Hash{}, err
		}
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
				if attempt+1 >= maxReserveAttempts {
					return nil, oplog.Hash{}, ErrPendingOpExists
				}
				if wErr := s.waitForRetry(ctx, attempt); wErr != nil {
					return nil, oplog.Hash{}, wErr
				}
				continue
			}
		}
		if st.Incarnation != s.signer.Incarnation() {
			return nil, oplog.Hash{}, ErrChainConflict
		}
		prev, err := parseChainHead(st.LastSeq, st.PrevOpHash)
		if err != nil {
			return nil, oplog.Hash{}, err
		}
		if err := s.reconcileAuthorCursorLocked(ctx, netID, st.Incarnation, st.LastSeq, prev); err != nil {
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
		err = s.store.ReservePendingOp(ctx, netHex, st.Incarnation, st.LastSeq, pending)
		if err == nil {
			return s.submitAndReconcile(ctx, netID, netHex, pending)
		}
		if !errors.Is(err, ErrPendingOpExists) && !errors.Is(err, ErrChainConflict) {
			if errors.Is(err, ErrReservationRolledBack) {
				return nil, oplog.Hash{}, errors.Join(domain.ErrUnavailable, err)
			}
			// Seat rejections never clear a slot. Once the write has settled,
			// an unchanged, empty slot proves these bytes were never durable.
			if op.Body.Entity.Type == oplog.EntitySeatLease && !errors.Is(err, ErrAmbiguousSubmit) {
				cur, readErr := s.store.GetSigner(context.WithoutCancel(ctx), netHex)
				if readErr == nil && cur.PendingOp == nil && cur.KeyID == st.KeyID &&
					cur.Incarnation == st.Incarnation && cur.LastSeq == st.LastSeq && cur.PrevOpHash == st.PrevOpHash {
					return nil, oplog.Hash{}, errors.Join(domain.ErrUnavailable, err)
				}
			}
			// The write may have persisted even though it reported an error. A
			// non-zero hash tells the caller that this op can still be delivered.
			return nil, h, fmt.Errorf("%w: %w", ErrAmbiguousSubmit, err)
		}
		if attempt+1 >= maxReserveAttempts {
			return nil, oplog.Hash{}, err
		}
		// Another instance sharing SignerStore may have reserved, committed, or
		// cleared a rejected op between GetSigner and ReservePendingOp; stop only
		// if our incarnation changed, otherwise back off and retry.
		cur, gErr := s.store.GetSigner(ctx, netHex)
		if gErr == nil && cur.Incarnation != s.signer.Incarnation() {
			return nil, oplog.Hash{}, ErrChainConflict
		}
		if wErr := s.waitForRetry(ctx, attempt); wErr != nil {
			return nil, oplog.Hash{}, wErr
		}
	}
	return nil, oplog.Hash{}, ErrChainConflict
}

// ReconcileSeat retries only the identical pending operation. Neither a local
// cursor nor a peer's storage acknowledgement proves a seat mutation effective.
func (s *Submitter) ReconcileSeat(ctx context.Context, hash oplog.Hash, seatID string, action uint8) (bool, error) {
	if hash.IsZero() {
		return false, ErrInvalidChainHead
	}
	netID := s.signer.NetworkID()
	netHex := hex.EncodeToString(netID[:])
	if err := s.retryMatchingPending(ctx, netID, netHex, hash); err != nil {
		return false, err
	}
	snap, err := s.SyncOplog(ctx)
	if err != nil {
		return false, err
	}
	copies, ok := snap.Set.Copies(hash)
	if !ok || len(copies) == 0 {
		return false, nil
	}
	op, err := oplog.Decode(copies[0])
	if err != nil {
		return false, err
	}
	entity := op.Body.Entity
	if entity.Type != oplog.EntitySeatLease || hex.EncodeToString(entity.ID) != seatID || op.Body.Action != action {
		return false, ErrChainConflict
	}
	ev := oplog.NewEvaluator(snap.Chain, snap.Set, hlc.New(s.clock.NowUTC(ctx).UnixMilli(), 0))
	if !ev.Valid(hash) {
		return false, nil
	}
	state := ev.State()
	key := oplog.EntityKey{Type: entity.Type, ID: string(entity.ID)}
	switch action {
	case oplog.ActionPut:
		return state.Winners[key][oplog.SeatHolderID].OpHash == hash && state.Winners[key][oplog.SeatState].OpHash == hash, nil
	case oplog.ActionTombstone:
		// A missing entity alone is insufficient. Verify the issuance in
		// the same snapshot and ensure no later Put beats the tombstone.
		if _, visible := state.Entities[key]; visible || len(op.Deps) != 1 {
			return false, nil
		}
		dep := oplog.Hash(op.Deps[0])
		puts, ok := snap.Set.Copies(dep)
		if !ok || len(puts) == 0 || !ev.Valid(dep) {
			return false, nil
		}
		put, err := oplog.Decode(puts[0])
		if err != nil {
			return false, err
		}
		return put.Body.Action == oplog.ActionPut && put.Body.Entity.Type == entity.Type && bytes.Equal(put.Body.Entity.ID, entity.ID), nil
	}
	return false, ErrChainConflict
}

func (s *Submitter) retryMatchingPending(ctx context.Context, netID [32]byte, netHex string, hash oplog.Hash) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.store.GetSigner(ctx, netHex)
	if err != nil {
		return err
	}
	if st.PendingOp == nil || st.PendingOp.OpHash != hex.EncodeToString(hash[:]) {
		return nil
	}
	return s.resolvePendingLocked(ctx, netID, netHex, *st.PendingOp)
}

// reconcileAuthorCursorLocked verifies that the authority's view of this
// signer's (KeyID, Incarnation) author chain agrees with (lastSeq, prev)
// before signing a new op. It fails closed if no authority can be queried, if
// the authority reports a different sequence head or a gap/fork, or if the tip
// op hash at lastSeq disagrees with prev. Caller must hold s.mu.
func (s *Submitter) reconcileAuthorCursorLocked(
	ctx context.Context,
	netID [32]byte,
	incarnation, lastSeq uint64,
	prev oplog.Hash,
) error {
	_, _, opCount, frontiers, err := collectDigestSummary(ctx, s.client, netID)
	if err != nil {
		return err
	}
	if (opCount == 0) != (len(frontiers) == 0) {
		return fmt.Errorf("%w: summary op_count %d inconsistent with %d author frontiers", ErrOplogSyncFailed, opCount, len(frontiers))
	}

	kid := s.signer.KeyID()
	var matched *sync.AuthorFrontier
	for i := range frontiers {
		if bytes.Equal(frontiers[i].Key, kid[:]) && frontiers[i].Incarnation == incarnation {
			matched = &frontiers[i]
			break
		}
	}

	if matched == nil {
		if lastSeq != 0 {
			return fmt.Errorf("%w: authority has no ops for signer %x incarnation %d, local cursor is seq %d", ErrChainConflict, kid[:8], incarnation, lastSeq)
		}
		return nil
	}

	if lastSeq == 0 {
		return fmt.Errorf("%w: authority already has seq %d for signer %x incarnation %d, local cursor is 0", ErrChainConflict, matched.MaxSeq, kid[:8], incarnation)
	}
	if matched.MaxSeq != lastSeq || matched.ContiguousSeq != lastSeq {
		return fmt.Errorf("%w: authority cursor for signer %x incarnation %d is contiguous=%d max=%d, local cursor is %d", ErrChainConflict, kid[:8], incarnation, matched.ContiguousSeq, matched.MaxSeq, lastSeq)
	}

	// Same sequence number on both sides: fetch this author's ops at
	// Seq >= lastSeq to verify PrevOpHash matches and no equivocation or newer
	// op exists at or beyond lastSeq.
	var opsCursor []byte
	seenOpsCur := make(map[string]struct{})
	seenAtTip := make(map[oplog.Hash]struct{})
	for page := 0; page < maxSyncPages; page++ {
		req := &sync.SyncOpsRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: bytes.Clone(netID[:]),
			Cursor:    opsCursor,
		}
		if len(opsCursor) == 0 {
			req.Ranges = []sync.AuthorRange{{
				Key:         bytes.Clone(kid[:]),
				Incarnation: incarnation,
				AfterSeq:    lastSeq - 1,
			}}
		}
		resp, err := s.client.SyncOps(ctx, req)
		if err != nil {
			return fmt.Errorf("%w: sync ops: %w", ErrOplogSyncFailed, err)
		}
		if resp == nil {
			return fmt.Errorf("%w: empty sync ops response", ErrOplogSyncFailed)
		}
		if len(resp.MissingIDs) > 0 {
			return fmt.Errorf("%w: authority missing %d requested ops", ErrOplogSyncFailed, len(resp.MissingIDs))
		}
		for _, raw := range resp.Ops {
			op, err := oplog.Decode(raw)
			if err != nil {
				return fmt.Errorf("%w: decode op: %w", ErrOplogSyncFailed, err)
			}
			if !bytes.Equal(op.Network, netID[:]) {
				return fmt.Errorf("%w: authority returned op for wrong network", ErrOplogSyncFailed)
			}
			if !bytes.Equal(op.Author.Key, kid[:]) || op.Author.Incarnation != incarnation {
				return fmt.Errorf("%w: authority returned op for unexpected author", ErrOplogSyncFailed)
			}
			h, err := op.Hash()
			if err != nil {
				return fmt.Errorf("%w: hash op: %w", ErrOplogSyncFailed, err)
			}
			if op.Seq < lastSeq {
				return fmt.Errorf("%w: authority returned out-of-range seq %d (expected >= %d)", ErrOplogSyncFailed, op.Seq, lastSeq)
			}
			if op.Seq > lastSeq {
				return fmt.Errorf("%w: authority already has seq %d for signer %x incarnation %d, local cursor is %d", ErrChainConflict, op.Seq, kid[:8], incarnation, lastSeq)
			}
			seenAtTip[h] = struct{}{}
		}
		if len(resp.NextCursor) == 0 {
			break
		}
		if bytes.Equal(opsCursor, resp.NextCursor) {
			return fmt.Errorf("%w: stalled sync ops cursor", ErrOplogSyncFailed)
		}
		key := string(resp.NextCursor)
		if _, dup := seenOpsCur[key]; dup {
			return fmt.Errorf("%w: cyclic sync ops cursor", ErrOplogSyncFailed)
		}
		seenOpsCur[key] = struct{}{}
		opsCursor = bytes.Clone(resp.NextCursor)
		if page == maxSyncPages-1 {
			return fmt.Errorf("%w: sync ops exceeded page limit", ErrOplogSyncFailed)
		}
	}

	if len(seenAtTip) == 0 {
		return fmt.Errorf("%w: authority missing op at seq %d for signer %x incarnation %d", ErrChainConflict, lastSeq, kid[:8], incarnation)
	}
	if len(seenAtTip) > 1 {
		return fmt.Errorf("%w: authority has %d conflicting ops at seq %d for signer %x incarnation %d", ErrChainConflict, len(seenAtTip), lastSeq, kid[:8], incarnation)
	}
	if _, ok := seenAtTip[prev]; !ok {
		return fmt.Errorf("%w: authority op hash at seq %d disagrees with local prev_op_hash", ErrChainConflict, lastSeq)
	}
	return nil
}

// resolvePendingLocked resends pending bytes and reconciles the reservation.
// It returns nil only when the slot is free again. Rejected seat operations
// remain pending until confirmed delivery or explicit operator recovery.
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
		if err := s.store.CommitPendingOp(context.WithoutCancel(ctx), netHex, pending.Incarnation, pending.Seq, pending.OpHash, now); err != nil {
			if errors.Is(err, ErrChainConflict) {
				if cur, gErr := s.store.GetSigner(context.WithoutCancel(ctx), netHex); gErr == nil && s.pendingOpStored(ctx, netID, cur, pending, h) {
					return resp, h, nil
				}
				return resp, h, fmt.Errorf("%w: %s", ErrAmbiguousSubmit, err.Error())
			}
			// The authority already accepted/stored the op; keep PendingOp so a
			// subsequent RetryPending receives SubmitDuplicate and commits cleanly.
			return resp, h, err
		}
		return resp, h, nil
	case sync.SubmitRejected:
		// A replica may already have delivered these bytes to a different
		// authority. A single peer cannot certify global rejection. Keep the
		// seat operation and its author slot intact, including on RetryPending.
		op, decodeErr := oplog.Decode(pending.Op)
		if decodeErr != nil || op.Body.Entity.Type == oplog.EntitySeatLease {
			return resp, h, ErrAmbiguousSubmit
		}
		if err := s.store.ClearPendingOp(context.WithoutCancel(ctx), netHex, pending.Incarnation, pending.Seq, pending.OpHash, now); err != nil {
			if errors.Is(err, ErrChainConflict) {
				cur, gErr := s.store.GetSigner(context.WithoutCancel(ctx), netHex)
				if gErr != nil {
					return nil, h, fmt.Errorf("%w: %w", ErrAmbiguousSubmit, gErr)
				}
				if s.pendingOpStored(ctx, netID, cur, pending, h) {
					// Another instance got this op accepted: report it as such.
					return &sync.SubmitOpResponse{Status: sync.SubmitDuplicate, OpHash: bytes.Clone(h[:])}, h, nil
				}
				return nil, h, fmt.Errorf("%w: %w", ErrAmbiguousSubmit, err)
			}
			return resp, h, err
		}
		return resp, h, nil
	default:
		return nil, h, fmt.Errorf("%w: unexpected submit status %d", ErrAmbiguousSubmit, resp.Status)
	}
}

func (s *Submitter) waitForRetry(ctx context.Context, attempt int) error {
	delay := domain.BackoffDelay(attempt, reserveRetryBaseDelay, reserveRetryMaxDelay, nil)
	if s.waitRetry != nil {
		return s.waitRetry(ctx, attempt, delay)
	}
	return domain.SleepContext(ctx, delay)
}

// pendingOpStored resolves a concurrent signer commit, never a rejection
// or an evaluated seat outcome. A different or regressed cursor proves nothing.
func (s *Submitter) pendingOpStored(ctx context.Context, netID [32]byte, st SignerState, pending PendingOp, h oplog.Hash) bool {
	if st.PendingOp != nil && st.PendingOp.OpHash == pending.OpHash {
		return false
	}
	if st.Incarnation == pending.Incarnation && st.LastSeq == pending.Seq && st.PrevOpHash == pending.OpHash {
		return true
	}
	return s.authorityHasOp(ctx, netID, h)
}

// authorityHasOp reports whether the answering authority holds h.
func (s *Submitter) authorityHasOp(ctx context.Context, netID [32]byte, h oplog.Hash) bool {
	resp, err := s.client.SyncOps(ctx, &sync.SyncOpsRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: bytes.Clone(netID[:]),
		OpIDs:     [][]byte{bytes.Clone(h[:])},
	})
	if err != nil || resp == nil {
		return false
	}
	for _, raw := range resp.Ops {
		op, decErr := oplog.Decode(raw)
		if decErr != nil {
			continue
		}
		if got, hashErr := op.Hash(); hashErr == nil && got == h {
			return true
		}
	}
	return false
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

// FailedBeforeSubmit distinguishes failure of this request from an ambiguous
// delivery of a previous operation that blocked it.
func FailedBeforeSubmit(resp *sync.SubmitOpResponse, hash oplog.Hash, err error) bool {
	return resp == nil && hash.IsZero() && err != nil && (!errors.Is(err, ErrAmbiguousSubmit) || errors.Is(err, ErrPendingOpExists))
}
