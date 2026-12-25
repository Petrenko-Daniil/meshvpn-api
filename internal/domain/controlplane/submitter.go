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

const maxLookupPages = 4096

// BeforeSubmitFunc is invoked by Submitter immediately after signing an op and
// before reserving PendingOp or calling AuthorityClient.SubmitOp. Returning a
// non-nil error aborts submission without advancing or reserving the author
// chain.
type BeforeSubmitFunc func(ctx context.Context, opHash oplog.Hash) error

type beforeSubmitCtxKey struct{}

// WithBeforeSubmit attaches fn to ctx so Submitter persists op identity (such
// as op_hash on an entity mutation reservation) before network submission.
func WithBeforeSubmit(ctx context.Context, fn BeforeSubmitFunc) context.Context {
	if fn == nil {
		return ctx
	}
	return context.WithValue(ctx, beforeSubmitCtxKey{}, fn)
}

func beforeSubmitFromContext(ctx context.Context) BeforeSubmitFunc {
	fn, _ := ctx.Value(beforeSubmitCtxKey{}).(BeforeSubmitFunc)
	return fn
}

// OpLookupQuery identifies a previously reserved entity operation to check
// against the authority's oplog during stale-reservation reconciliation.
type OpLookupQuery struct {
	OpHash     string // optional 64-char lowercase hex op_hash recorded before submit
	EntityType uint8  // oplog.EntityUser or oplog.EntityDevice
	EntityID   []byte // raw entity ID bytes
	Action     uint8  // oplog.ActionPut, oplog.ActionTombstone, or oplog.ActionRevoke
	AuthorKey  []byte // optional 32-byte author key_id (defaults to submitter's KeyID)
	OpTime     uint64 // exact HLC timestamp reserved before submit
}

// OpLookupResult reports whether the authority holds the queried operation.
type OpLookupResult struct {
	Found  bool
	OpHash oplog.Hash
	Op     *oplog.Op
}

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

	if hook := beforeSubmitFromContext(ctx); hook != nil {
		if err := hook(ctx, h); err != nil {
			return nil, oplog.Hash{}, err
		}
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

// LookupOp queries the authority to determine whether the op described by q
// has been accepted into the oplog. Any persisted signer PendingOp is resolved
// first so an unsubmitted local op cannot be mistaken for absent while still
// queued for resend.
func (s *Submitter) LookupOp(ctx context.Context, q OpLookupQuery) (OpLookupResult, error) {
	if len(q.EntityID) == 0 || (q.OpHash == "" && q.OpTime == 0) {
		return OpLookupResult{}, fmt.Errorf("%w: incomplete op lookup query", ErrChainConflict)
	}
	if len(q.AuthorKey) != 0 && len(q.AuthorKey) != 32 {
		return OpLookupResult{}, fmt.Errorf("%w: invalid author key length", ErrChainConflict)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	netID := s.signer.NetworkID()
	netHex := hex.EncodeToString(netID[:])
	st, err := s.store.GetSigner(ctx, netHex)
	if err != nil {
		return OpLookupResult{}, err
	}
	if st.PendingOp != nil {
		if err := s.resolvePendingLocked(ctx, netID, netHex, *st.PendingOp); err != nil {
			return OpLookupResult{}, err
		}
	}

	if q.OpHash != "" {
		wantHash, err := parseHash32(q.OpHash)
		if err != nil {
			return OpLookupResult{}, fmt.Errorf("%w: lookup op hash: %w", ErrChainConflict, err)
		}
		return s.lookupOpByHashLocked(ctx, netID, wantHash, q)
	}
	return s.lookupOpByAuthorLocked(ctx, netID, q)
}

func (s *Submitter) lookupOpByHashLocked(ctx context.Context, netID [32]byte, wantHash oplog.Hash, q OpLookupQuery) (OpLookupResult, error) {
	var cursor []byte
	seenCursors := make(map[string]struct{})
	for page := 0; page < maxLookupPages; page++ {
		req := &sync.SyncOpsRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: bytes.Clone(netID[:]),
			Cursor:    cursor,
		}
		if len(cursor) == 0 {
			req.OpIDs = [][]byte{bytes.Clone(wantHash[:])}
		}
		resp, err := s.client.SyncOps(ctx, req)
		if err != nil {
			return OpLookupResult{}, err
		}
		if resp == nil {
			return OpLookupResult{}, fmt.Errorf("%w: empty sync ops response", ErrAmbiguousSubmit)
		}
		for _, raw := range resp.Ops {
			op, err := oplog.Decode(raw)
			if err != nil {
				continue
			}
			h, err := op.Hash()
			if err != nil {
				continue
			}
			if h == wantHash && opMatchesQuery(op, q) {
				return OpLookupResult{Found: true, OpHash: h, Op: op}, nil
			}
		}
		for _, miss := range resp.MissingIDs {
			if bytes.Equal(miss, wantHash[:]) {
				return OpLookupResult{Found: false}, nil
			}
		}
		if len(resp.NextCursor) == 0 {
			return OpLookupResult{Found: false}, nil
		}
		if bytes.Equal(cursor, resp.NextCursor) {
			return OpLookupResult{}, fmt.Errorf("%w: stalled sync ops cursor", ErrAmbiguousSubmit)
		}
		key := string(resp.NextCursor)
		if _, dup := seenCursors[key]; dup {
			return OpLookupResult{}, fmt.Errorf("%w: cyclic sync ops cursor", ErrAmbiguousSubmit)
		}
		seenCursors[key] = struct{}{}
		cursor = bytes.Clone(resp.NextCursor)
	}
	return OpLookupResult{}, fmt.Errorf("%w: sync ops lookup exceeded page limit", ErrAmbiguousSubmit)
}

func (s *Submitter) lookupOpByAuthorLocked(ctx context.Context, netID [32]byte, q OpLookupQuery) (OpLookupResult, error) {
	authorKey := q.AuthorKey
	if len(authorKey) == 0 {
		kid := s.signer.KeyID()
		authorKey = kid[:]
	}

	var frontiers []sync.AuthorFrontier
	var digCursor []byte
	seenDigCursors := make(map[string]struct{})
	for page := 0; page < maxLookupPages; page++ {
		dig, err := s.client.SyncDigest(ctx, &sync.SyncDigestRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: bytes.Clone(netID[:]),
			Mode:      sync.DigestSummary,
			Cursor:    digCursor,
		})
		if err != nil {
			return OpLookupResult{}, err
		}
		if dig == nil {
			return OpLookupResult{}, fmt.Errorf("%w: empty sync digest response", ErrAmbiguousSubmit)
		}
		for _, f := range dig.Authors {
			if bytes.Equal(f.Key, authorKey) && f.MaxSeq > 0 {
				frontiers = append(frontiers, f)
			}
		}
		if len(dig.NextCursor) == 0 {
			break
		}
		if bytes.Equal(digCursor, dig.NextCursor) {
			return OpLookupResult{}, fmt.Errorf("%w: stalled sync digest cursor", ErrAmbiguousSubmit)
		}
		key := string(dig.NextCursor)
		if _, dup := seenDigCursors[key]; dup {
			return OpLookupResult{}, fmt.Errorf("%w: cyclic sync digest cursor", ErrAmbiguousSubmit)
		}
		seenDigCursors[key] = struct{}{}
		digCursor = bytes.Clone(dig.NextCursor)
		if page == maxLookupPages-1 {
			return OpLookupResult{}, fmt.Errorf("%w: sync digest lookup exceeded page limit", ErrAmbiguousSubmit)
		}
	}
	if len(frontiers) == 0 {
		return OpLookupResult{Found: false}, nil
	}

	matchQuery := q
	matchQuery.AuthorKey = authorKey
	for _, f := range frontiers {
		var opsCursor []byte
		seenOpsCursors := make(map[string]struct{})
		for page := 0; page < maxLookupPages; page++ {
			req := &sync.SyncOpsRequest{
				Version:   sync.ProtocolVersion,
				NetworkID: bytes.Clone(netID[:]),
				Cursor:    opsCursor,
			}
			if len(opsCursor) == 0 {
				req.Ranges = []sync.AuthorRange{{
					Key:         bytes.Clone(f.Key),
					Incarnation: f.Incarnation,
					AfterSeq:    0,
				}}
			}
			resp, err := s.client.SyncOps(ctx, req)
			if err != nil {
				return OpLookupResult{}, err
			}
			if resp == nil {
				return OpLookupResult{}, fmt.Errorf("%w: empty sync ops response", ErrAmbiguousSubmit)
			}
			for _, raw := range resp.Ops {
				op, err := oplog.Decode(raw)
				if err != nil {
					continue
				}
				if opMatchesQuery(op, matchQuery) {
					h, err := op.Hash()
					if err != nil {
						continue
					}
					return OpLookupResult{Found: true, OpHash: h, Op: op}, nil
				}
			}
			if len(resp.NextCursor) == 0 {
				break
			}
			if bytes.Equal(opsCursor, resp.NextCursor) {
				return OpLookupResult{}, fmt.Errorf("%w: stalled sync ops cursor", ErrAmbiguousSubmit)
			}
			key := string(resp.NextCursor)
			if _, dup := seenOpsCursors[key]; dup {
				return OpLookupResult{}, fmt.Errorf("%w: cyclic sync ops cursor", ErrAmbiguousSubmit)
			}
			seenOpsCursors[key] = struct{}{}
			opsCursor = bytes.Clone(resp.NextCursor)
			if page == maxLookupPages-1 {
				return OpLookupResult{}, fmt.Errorf("%w: sync ops range lookup exceeded page limit", ErrAmbiguousSubmit)
			}
		}
	}
	return OpLookupResult{Found: false}, nil
}

func opMatchesQuery(op *oplog.Op, q OpLookupQuery) bool {
	if op == nil {
		return false
	}
	if op.Body.Entity.Type != q.EntityType || !bytes.Equal(op.Body.Entity.ID, q.EntityID) {
		return false
	}
	if op.Body.Action != q.Action {
		return false
	}
	if len(q.AuthorKey) > 0 && !bytes.Equal(op.Author.Key, q.AuthorKey) {
		return false
	}
	if q.OpTime > 0 && op.Time != q.OpTime {
		return false
	}
	return true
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
