package controlplane

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

const (
	maxChainAUMs = 4096
	maxSyncPages = 4096
)

var (
	// ErrChainSyncFailed indicates the network trust chain could not be loaded
	// or verified from the authority.
	ErrChainSyncFailed = errors.New("controlplane: failed to load network trust chain")
	// ErrOplogSyncFailed indicates the network oplog could not be synced from
	// the authority.
	ErrOplogSyncFailed = errors.New("controlplane: failed to sync network oplog")
	// ErrStaleWatermark indicates an authority summary or oplog snapshot does
	// not cover the previously persisted projection watermark.
	ErrStaleWatermark = errors.New("controlplane: authority summary is behind stored projection watermark")
)

// OplogSnapshot holds a cryptographically verified trust chain and decoded op
// set synced from an authority for a single network.
//
// Chain and Set may be shared with the Submitter cache and between callers:
// treat both as read-only.
type OplogSnapshot struct {
	NetworkID chain.Hash
	Chain     *chain.Chain
	ChainHead chain.Hash
	OpsDigest []byte
	OpCount   uint64
	Authors   []sync.AuthorFrontier
	Set       *oplog.Set
}

// ProjectionWatermark records the verified oplog coverage of a persisted
// projection for a single network.
type ProjectionWatermark struct {
	ChainHead chain.Hash
	OpsDigest []byte
	OpCount   uint64
	MaxHLC    uint64
	Authors   []sync.AuthorFrontier
	OpHashes  []oplog.Hash // strictly ascending
}

type authorInc struct {
	key [crypto.HashSize]byte
	inc uint64
}

func compareAuthorInc(a, b authorInc) int {
	if c := bytes.Compare(a.key[:], b.key[:]); c != 0 {
		return c
	}
	return cmp.Compare(a.inc, b.inc)
}

func authorIncFromFrontier(f sync.AuthorFrontier) (authorInc, error) {
	if len(f.Key) != crypto.HashSize {
		return authorInc{}, fmt.Errorf("%w: invalid author key length %d", ErrOplogSyncFailed, len(f.Key))
	}
	if len(f.FrontierHash) != crypto.HashSize {
		return authorInc{}, fmt.Errorf("%w: invalid frontier hash length %d", ErrOplogSyncFailed, len(f.FrontierHash))
	}
	if f.Incarnation > math.MaxInt64 || f.MaxSeq > math.MaxInt64 || f.MaxHLC > math.MaxInt64 {
		return authorInc{}, fmt.Errorf("%w: author frontier integer out of range", ErrOplogSyncFailed)
	}
	if f.MaxSeq == 0 {
		return authorInc{}, fmt.Errorf("%w: empty author frontier", ErrOplogSyncFailed)
	}
	if f.ContiguousSeq > f.MaxSeq {
		return authorInc{}, fmt.Errorf("%w: author frontier contiguous_seq exceeds max_seq", ErrOplogSyncFailed)
	}
	var ai authorInc
	copy(ai.key[:], f.Key)
	ai.inc = f.Incarnation
	return ai, nil
}

func cloneFrontier(f sync.AuthorFrontier) sync.AuthorFrontier {
	return sync.AuthorFrontier{
		Key:           bytes.Clone(f.Key),
		Incarnation:   f.Incarnation,
		ContiguousSeq: f.ContiguousSeq,
		MaxSeq:        f.MaxSeq,
		MaxHLC:        f.MaxHLC,
		FrontierHash:  bytes.Clone(f.FrontierHash),
	}
}

func cloneFrontiers(in []sync.AuthorFrontier) []sync.AuthorFrontier {
	if len(in) == 0 {
		return nil
	}
	out := make([]sync.AuthorFrontier, len(in))
	for i, f := range in {
		out[i] = cloneFrontier(f)
	}
	return out
}

// Validate checks internal consistency of a ProjectionWatermark.
func (w *ProjectionWatermark) Validate() error {
	if w == nil {
		return fmt.Errorf("%w: watermark is nil", ErrOplogSyncFailed)
	}
	if len(w.OpsDigest) != crypto.HashSize {
		return fmt.Errorf("%w: invalid watermark ops_digest length %d", ErrOplogSyncFailed, len(w.OpsDigest))
	}
	if w.MaxHLC > math.MaxInt64 {
		return fmt.Errorf("%w: watermark max_hlc exceeds int64", ErrOplogSyncFailed)
	}
	if w.OpCount != uint64(len(w.OpHashes)) {
		return fmt.Errorf("%w: watermark op_count %d does not match %d op hashes", ErrOplogSyncFailed, w.OpCount, len(w.OpHashes))
	}
	if (w.OpCount == 0) != (len(w.Authors) == 0) {
		return fmt.Errorf("%w: watermark op_count %d inconsistent with %d author frontiers", ErrOplogSyncFailed, w.OpCount, len(w.Authors))
	}
	for i := 1; i < len(w.OpHashes); i++ {
		if bytes.Compare(w.OpHashes[i-1][:], w.OpHashes[i][:]) >= 0 {
			return fmt.Errorf("%w: watermark op_hashes must be strictly ascending", ErrOplogSyncFailed)
		}
	}
	seen := make(map[authorInc]struct{}, len(w.Authors))
	for _, f := range w.Authors {
		ai, err := authorIncFromFrontier(f)
		if err != nil {
			return err
		}
		if _, dup := seen[ai]; dup {
			return fmt.Errorf("%w: duplicate author frontier in watermark", ErrOplogSyncFailed)
		}
		seen[ai] = struct{}{}
	}
	return nil
}

// CheckSummaryCoversWatermark verifies that an incoming DigestSummary does not
// regress behind stored. It rejects missing authors, decreased op counts,
// decreased contiguous_seq/max_seq/max_hlc, and changed frontier hashes when
// op_count did not strictly increase.
func CheckSummaryCoversWatermark(opCount uint64, opsDigest []byte, authors []sync.AuthorFrontier, stored *ProjectionWatermark) error {
	if len(opsDigest) != crypto.HashSize {
		return fmt.Errorf("%w: invalid summary ops_digest length %d", ErrOplogSyncFailed, len(opsDigest))
	}
	if (opCount == 0) != (len(authors) == 0) {
		return fmt.Errorf("%w: summary op_count %d inconsistent with %d author frontiers", ErrOplogSyncFailed, opCount, len(authors))
	}
	incoming := make(map[authorInc]sync.AuthorFrontier, len(authors))
	for _, f := range authors {
		ai, err := authorIncFromFrontier(f)
		if err != nil {
			return err
		}
		if _, dup := incoming[ai]; dup {
			return fmt.Errorf("%w: duplicate author frontier in summary", ErrOplogSyncFailed)
		}
		incoming[ai] = f
	}
	if stored == nil {
		return nil
	}
	if opCount < stored.OpCount {
		return fmt.Errorf("%w: op count regressed from %d to %d", ErrStaleWatermark, stored.OpCount, opCount)
	}
	for _, sf := range stored.Authors {
		ai, err := authorIncFromFrontier(sf)
		if err != nil {
			return err
		}
		inf, ok := incoming[ai]
		if !ok {
			return fmt.Errorf("%w: missing author %x incarnation %d", ErrStaleWatermark, ai.key, ai.inc)
		}
		if inf.ContiguousSeq < sf.ContiguousSeq {
			return fmt.Errorf("%w: author %x inc %d contiguous_seq regressed from %d to %d", ErrStaleWatermark, ai.key, ai.inc, sf.ContiguousSeq, inf.ContiguousSeq)
		}
		if inf.MaxSeq < sf.MaxSeq {
			return fmt.Errorf("%w: author %x inc %d max_seq regressed from %d to %d", ErrStaleWatermark, ai.key, ai.inc, sf.MaxSeq, inf.MaxSeq)
		}
		if inf.MaxHLC < sf.MaxHLC {
			return fmt.Errorf("%w: author %x inc %d max_hlc regressed from %d to %d", ErrStaleWatermark, ai.key, ai.inc, sf.MaxHLC, inf.MaxHLC)
		}
		if inf.ContiguousSeq == sf.ContiguousSeq && inf.MaxSeq == sf.MaxSeq && !bytes.Equal(inf.FrontierHash, sf.FrontierHash) {
			if opCount <= stored.OpCount {
				return fmt.Errorf("%w: author %x inc %d frontier hash changed without new ops", ErrStaleWatermark, ai.key, ai.inc)
			}
		}
	}
	if opCount == stored.OpCount && len(incoming) > len(stored.Authors) {
		return fmt.Errorf("%w: author set grew without increasing op count", ErrStaleWatermark)
	}
	return nil
}

// CheckWatermarkCovers verifies that incoming is valid and covers every author
// frontier and every previously projected op hash in stored.
func CheckWatermarkCovers(incoming, stored *ProjectionWatermark) error {
	if err := incoming.Validate(); err != nil {
		return err
	}
	if stored == nil {
		return nil
	}
	if err := stored.Validate(); err != nil {
		return err
	}
	if err := CheckSummaryCoversWatermark(incoming.OpCount, incoming.OpsDigest, incoming.Authors, stored); err != nil {
		return err
	}
	if incoming.MaxHLC < stored.MaxHLC {
		return fmt.Errorf("%w: max_hlc regressed from %d to %d", ErrStaleWatermark, stored.MaxHLC, incoming.MaxHLC)
	}
	// Both slices are strictly ascending; verify stored ⊆ incoming in O(n+m).
	i, j := 0, 0
	for i < len(stored.OpHashes) {
		for j < len(incoming.OpHashes) && bytes.Compare(incoming.OpHashes[j][:], stored.OpHashes[i][:]) < 0 {
			j++
		}
		if j >= len(incoming.OpHashes) || incoming.OpHashes[j] != stored.OpHashes[i] {
			return fmt.Errorf("%w: missing previously projected op %x", ErrStaleWatermark, stored.OpHashes[i])
		}
		i++
		j++
	}
	return nil
}

func extractAuthorSig(op *oplog.Op) ([crypto.HashSize]byte, [crypto.SignatureSize]byte, bool) {
	var kid [crypto.HashSize]byte
	var sig [crypto.SignatureSize]byte
	if len(op.Author.Key) != len(kid) {
		return kid, sig, false
	}
	copy(kid[:], op.Author.Key)
	for _, p := range op.Signatures {
		if bytes.Equal(p.KeyID, kid[:]) && len(p.Sig) == crypto.SignatureSize {
			copy(sig[:], p.Sig)
			return kid, sig, true
		}
	}
	return kid, sig, false
}

// ComputeWatermark derives the canonical ProjectionWatermark from set,
// matching core/sync.MemStore's OpCount, OpsDigest, and AuthorFrontiers rules.
func ComputeWatermark(networkID, chainHead chain.Hash, set *oplog.Set) (ProjectionWatermark, error) {
	if set == nil {
		return ProjectionWatermark{}, fmt.Errorf("%w: nil op set", ErrOplogSyncFailed)
	}
	hashes := set.Hashes()
	allCopies := make([]sync.OpCopies, 0, len(hashes))
	byAuthor := make(map[authorInc][]sync.FrontierOp)
	var maxHLC uint64

	for _, h := range hashes {
		copies, ok := set.Copies(h)
		if !ok || len(copies) == 0 {
			return ProjectionWatermark{}, fmt.Errorf("%w: op %x has no copies", ErrOplogSyncFailed, h)
		}
		sigs := make([][]byte, 0, len(copies))
		var (
			opAI   authorInc
			opSeq  uint64
			opTime uint64
		)
		for i, raw := range copies {
			op, err := oplog.Decode(raw)
			if err != nil {
				return ProjectionWatermark{}, fmt.Errorf("%w: decode op %x: %w", ErrOplogSyncFailed, h, err)
			}
			if !bytes.Equal(op.Network, networkID[:]) {
				return ProjectionWatermark{}, fmt.Errorf("%w: op %x network mismatch", ErrOplogSyncFailed, h)
			}
			if op.Seq < 1 || op.Seq > math.MaxInt64 || op.Author.Incarnation > math.MaxInt64 || op.Time > math.MaxInt64 {
				return ProjectionWatermark{}, fmt.Errorf("%w: op %x header integer out of range", ErrOplogSyncFailed, h)
			}
			kid, sig, ok := extractAuthorSig(op)
			if !ok {
				return ProjectionWatermark{}, fmt.Errorf("%w: op %x missing author signature", ErrOplogSyncFailed, h)
			}
			ai := authorInc{key: kid, inc: op.Author.Incarnation}
			if i == 0 {
				opAI = ai
				opSeq = op.Seq
				opTime = op.Time
			} else if opAI != ai || opSeq != op.Seq || opTime != op.Time {
				return ProjectionWatermark{}, fmt.Errorf("%w: op %x copies disagree on header", ErrOplogSyncFailed, h)
			}
			sigs = append(sigs, bytes.Clone(sig[:]))
		}
		if opTime > maxHLC {
			maxHLC = opTime
		}
		allCopies = append(allCopies, sync.OpCopies{OpHash: h, Sigs: sigs})
		byAuthor[opAI] = append(byAuthor[opAI], sync.FrontierOp{
			Seq:    opSeq,
			OpHash: h,
			HLC:    opTime,
		})
	}

	entries, err := sync.MergeOpCopies(allCopies)
	if err != nil {
		return ProjectionWatermark{}, fmt.Errorf("%w: merge op copies: %w", ErrOplogSyncFailed, err)
	}
	dig, err := sync.OpsDigest(entries)
	if err != nil {
		return ProjectionWatermark{}, fmt.Errorf("%w: compute ops digest: %w", ErrOplogSyncFailed, err)
	}

	authorKeys := make([]authorInc, 0, len(byAuthor))
	for ai := range byAuthor {
		authorKeys = append(authorKeys, ai)
	}
	slices.SortFunc(authorKeys, compareAuthorInc)

	var frontiers []sync.AuthorFrontier
	if len(authorKeys) > 0 {
		frontiers = make([]sync.AuthorFrontier, 0, len(authorKeys))
		for _, ai := range authorKeys {
			af, err := sync.FrontierHash(ai.key[:], ai.inc, byAuthor[ai])
			if err != nil {
				return ProjectionWatermark{}, fmt.Errorf("%w: compute author frontier: %w", ErrOplogSyncFailed, err)
			}
			frontiers = append(frontiers, af)
		}
	}

	return ProjectionWatermark{
		ChainHead: chainHead,
		OpsDigest: bytes.Clone(dig[:]),
		OpCount:   uint64(len(hashes)),
		MaxHLC:    maxHLC,
		Authors:   frontiers,
		OpHashes:  hashes,
	}, nil
}

// VerifyWatermarkMatchesSummary checks that computed matches the summary's
// OpCount, OpsDigest, and every AuthorFrontier exactly.
func VerifyWatermarkMatchesSummary(computed ProjectionWatermark, opCount uint64, opsDigest []byte, authors []sync.AuthorFrontier) error {
	if computed.OpCount != opCount {
		return fmt.Errorf("%w: op count mismatch: collected %d, summary %d", ErrOplogSyncFailed, computed.OpCount, opCount)
	}
	if !bytes.Equal(computed.OpsDigest, opsDigest) {
		return fmt.Errorf("%w: ops digest mismatch: collected %x, summary %x", ErrOplogSyncFailed, computed.OpsDigest, opsDigest)
	}
	expected := make(map[authorInc]sync.AuthorFrontier, len(authors))
	for _, f := range authors {
		ai, err := authorIncFromFrontier(f)
		if err != nil {
			return err
		}
		if _, dup := expected[ai]; dup {
			return fmt.Errorf("%w: duplicate author frontier in summary", ErrOplogSyncFailed)
		}
		expected[ai] = f
	}
	if len(computed.Authors) != len(expected) {
		return fmt.Errorf("%w: author frontier count mismatch: collected %d, summary %d", ErrOplogSyncFailed, len(computed.Authors), len(expected))
	}
	for _, got := range computed.Authors {
		ai, err := authorIncFromFrontier(got)
		if err != nil {
			return err
		}
		want, ok := expected[ai]
		if !ok {
			return fmt.Errorf("%w: unexpected author %x incarnation %d in collected ops", ErrOplogSyncFailed, ai.key, ai.inc)
		}
		if got.ContiguousSeq != want.ContiguousSeq ||
			got.MaxSeq != want.MaxSeq ||
			got.MaxHLC != want.MaxHLC ||
			!bytes.Equal(got.FrontierHash, want.FrontierHash) {
			return fmt.Errorf("%w: author %x incarnation %d frontier mismatch", ErrOplogSyncFailed, ai.key, ai.inc)
		}
	}
	return nil
}

// LoadChain fetches and cryptographically verifies the network trust chain from
// client using SyncDigest (DigestChain) and SyncOps (AUMIDs).
func LoadChain(ctx context.Context, client AuthorityClient, networkID chain.Hash) (*chain.Chain, chain.Hash, error) {
	if client == nil {
		return nil, chain.Hash{}, fmt.Errorf("%w: %w", ErrChainSyncFailed, ErrNilClient)
	}
	var head chain.Hash
	var aumIDs [][]byte
	seenIDs := make(map[[32]byte]struct{})
	seenDigCursors := make(map[string]struct{})
	var cursor []byte

	for {
		dig, err := client.SyncDigest(ctx, &sync.SyncDigestRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: bytes.Clone(networkID[:]),
			Mode:      sync.DigestChain,
			Cursor:    cursor,
		})
		if err != nil {
			return nil, chain.Hash{}, fmt.Errorf("%w: sync digest: %w", ErrChainSyncFailed, err)
		}
		if dig == nil || len(dig.ChainHead) != len(head) {
			return nil, chain.Hash{}, fmt.Errorf("%w: missing or invalid chain head", ErrChainSyncFailed)
		}
		var respHead chain.Hash
		copy(respHead[:], dig.ChainHead)
		if respHead == (chain.Hash{}) {
			return nil, chain.Hash{}, fmt.Errorf("%w: empty chain head", ErrChainSyncFailed)
		}
		if head == (chain.Hash{}) {
			head = respHead
		} else if head != respHead {
			return nil, chain.Hash{}, fmt.Errorf("%w: chain head changed during sync", ErrChainSyncFailed)
		}
		for _, entry := range dig.ChainEntries {
			if len(entry.AUMHash) != 32 {
				return nil, chain.Hash{}, fmt.Errorf("%w: invalid AUM hash length", ErrChainSyncFailed)
			}
			var id [32]byte
			copy(id[:], entry.AUMHash)
			if _, ok := seenIDs[id]; ok {
				continue
			}
			if len(seenIDs) >= maxChainAUMs {
				return nil, chain.Hash{}, fmt.Errorf("%w: chain exceeds %d AUMs", ErrChainSyncFailed, maxChainAUMs)
			}
			seenIDs[id] = struct{}{}
			aumIDs = append(aumIDs, bytes.Clone(entry.AUMHash))
		}
		if len(dig.NextCursor) == 0 {
			break
		}
		nextKey := string(dig.NextCursor)
		if bytes.Equal(cursor, dig.NextCursor) {
			return nil, chain.Hash{}, fmt.Errorf("%w: stalled digest cursor", ErrChainSyncFailed)
		}
		if _, dup := seenDigCursors[nextKey]; dup {
			return nil, chain.Hash{}, fmt.Errorf("%w: cyclic digest cursor", ErrChainSyncFailed)
		}
		if len(seenDigCursors) >= maxChainAUMs {
			return nil, chain.Hash{}, fmt.Errorf("%w: digest pagination exceeded limit", ErrChainSyncFailed)
		}
		seenDigCursors[nextKey] = struct{}{}
		cursor = bytes.Clone(dig.NextCursor)
	}

	if len(aumIDs) == 0 {
		return nil, chain.Hash{}, fmt.Errorf("%w: authority returned no AUMs", ErrChainSyncFailed)
	}

	var rawAUMs [][]byte
	for start := 0; start < len(aumIDs); start += sync.MaxSyncOpsAUMIDs {
		end := min(start+sync.MaxSyncOpsAUMIDs, len(aumIDs))
		batch := aumIDs[start:end]
		seenOpsCursors := make(map[string]struct{})
		var opsCursor []byte
		for {
			req := &sync.SyncOpsRequest{
				Version:   sync.ProtocolVersion,
				NetworkID: bytes.Clone(networkID[:]),
				Cursor:    opsCursor,
			}
			if len(opsCursor) == 0 {
				req.AUMIDs = batch
			}
			resp, err := client.SyncOps(ctx, req)
			if err != nil {
				return nil, chain.Hash{}, fmt.Errorf("%w: sync ops: %w", ErrChainSyncFailed, err)
			}
			if resp == nil {
				return nil, chain.Hash{}, fmt.Errorf("%w: empty sync ops response", ErrChainSyncFailed)
			}
			if len(resp.MissingIDs) > 0 {
				return nil, chain.Hash{}, fmt.Errorf("%w: authority missing %d AUMs", ErrChainSyncFailed, len(resp.MissingIDs))
			}
			if len(rawAUMs)+len(resp.AUMs) > maxChainAUMs {
				return nil, chain.Hash{}, fmt.Errorf("%w: sync ops exceeded %d AUMs", ErrChainSyncFailed, maxChainAUMs)
			}
			for _, raw := range resp.AUMs {
				rawAUMs = append(rawAUMs, bytes.Clone(raw))
			}
			if len(resp.NextCursor) == 0 {
				break
			}
			nextKey := string(resp.NextCursor)
			if bytes.Equal(opsCursor, resp.NextCursor) {
				return nil, chain.Hash{}, fmt.Errorf("%w: stalled sync ops cursor", ErrChainSyncFailed)
			}
			if _, dup := seenOpsCursors[nextKey]; dup {
				return nil, chain.Hash{}, fmt.Errorf("%w: cyclic sync ops cursor", ErrChainSyncFailed)
			}
			if len(seenOpsCursors) >= maxChainAUMs {
				return nil, chain.Hash{}, fmt.Errorf("%w: sync ops pagination exceeded limit", ErrChainSyncFailed)
			}
			seenOpsCursors[nextKey] = struct{}{}
			opsCursor = bytes.Clone(resp.NextCursor)
		}
	}

	c := chain.New()
	pending := rawAUMs
	for len(pending) > 0 {
		var next [][]byte
		var lastErr error
		progressed := false
		for _, raw := range pending {
			if _, err := c.Add(raw); err != nil {
				if errors.Is(err, chain.ErrBadPrev) {
					next = append(next, raw)
					lastErr = err
					continue
				}
				return nil, chain.Hash{}, fmt.Errorf("%w: invalid AUM: %w", ErrChainSyncFailed, err)
			}
			progressed = true
		}
		if !progressed {
			return nil, chain.Hash{}, fmt.Errorf("%w: unresolved AUM parent: %w", ErrChainSyncFailed, lastErr)
		}
		pending = next
	}

	gotNetID, ok := c.NetworkID()
	if !ok || gotNetID != networkID {
		return nil, chain.Hash{}, fmt.Errorf("%w: chain network_id mismatch", ErrChainSyncFailed)
	}
	if _, ok := c.State(head); !ok {
		return nil, chain.Hash{}, fmt.Errorf("%w: chain head state missing", ErrChainSyncFailed)
	}
	return c, head, nil
}

// SyncNetworkOplog fetches the network's verified trust chain and all ops for
// every author frontier reported by SyncDigest(DigestSummary), failing closed
// unless the collected ops match the summary exactly.
func SyncNetworkOplog(ctx context.Context, client AuthorityClient, networkID chain.Hash) (*OplogSnapshot, error) {
	return SyncNetworkOplogWithWatermark(ctx, client, networkID, nil)
}

// SyncNetworkOplogWithWatermark fetches the network's verified trust chain and
// all ops for every author frontier reported by SyncDigest(DigestSummary). It
// fails closed unless:
//   - DigestSummary stays consistent across pagination pages,
//   - DigestSummary covers minWatermark (when non-nil),
//   - collected ops match OpCount, OpsDigest, and every AuthorFrontier exactly, and
//   - collected ops cover minWatermark (when non-nil).
func SyncNetworkOplogWithWatermark(
	ctx context.Context,
	client AuthorityClient,
	networkID chain.Hash,
	minWatermark *ProjectionWatermark,
) (*OplogSnapshot, error) {
	if client == nil {
		return nil, fmt.Errorf("%w: %w", ErrOplogSyncFailed, ErrNilClient)
	}
	if minWatermark != nil {
		if err := minWatermark.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrOplogSyncFailed, err)
		}
	}
	c, head, err := LoadChain(ctx, client, networkID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrOplogSyncFailed, err)
	}
	summaryHead, opsDigest, opCount, frontiers, err := collectDigestSummary(ctx, client, networkID)
	if err != nil {
		return nil, err
	}
	if summaryHead != head {
		return nil, fmt.Errorf("%w: chain head changed during oplog sync", ErrOplogSyncFailed)
	}
	snap, _, err := fetchSnapshotFromSummary(ctx, client, networkID, c, head, opsDigest, opCount, frontiers, minWatermark)
	return snap, err
}

func collectDigestSummary(
	ctx context.Context,
	client AuthorityClient,
	networkID chain.Hash,
) (chain.Hash, []byte, uint64, []sync.AuthorFrontier, error) {
	var (
		head        chain.Hash
		frontiers   []sync.AuthorFrontier
		seenAuthors = make(map[authorInc]struct{})
		opsDigest   []byte
		opCount     uint64
		digCursor   []byte
		seenDigCur  = make(map[string]struct{})
	)
	for page := 0; page < maxSyncPages; page++ {
		dig, err := client.SyncDigest(ctx, &sync.SyncDigestRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: bytes.Clone(networkID[:]),
			Mode:      sync.DigestSummary,
			Cursor:    digCursor,
		})
		if err != nil {
			return chain.Hash{}, nil, 0, nil, fmt.Errorf("%w: sync digest: %w", ErrOplogSyncFailed, err)
		}
		if dig == nil || len(dig.ChainHead) != len(head) {
			return chain.Hash{}, nil, 0, nil, fmt.Errorf("%w: missing or invalid chain head", ErrOplogSyncFailed)
		}
		var respHead chain.Hash
		copy(respHead[:], dig.ChainHead)
		if page == 0 {
			head = respHead
		} else if respHead != head {
			return chain.Hash{}, nil, 0, nil, fmt.Errorf("%w: chain head changed during oplog sync", ErrOplogSyncFailed)
		}
		if len(dig.OpsDigest) != crypto.HashSize {
			return chain.Hash{}, nil, 0, nil, fmt.Errorf("%w: missing or invalid ops digest", ErrOplogSyncFailed)
		}
		if page == 0 {
			opsDigest = bytes.Clone(dig.OpsDigest)
			opCount = dig.OpCount
		} else if !bytes.Equal(opsDigest, dig.OpsDigest) || opCount != dig.OpCount {
			return chain.Hash{}, nil, 0, nil, fmt.Errorf("%w: ops digest or count changed during oplog sync", ErrOplogSyncFailed)
		}
		for _, f := range dig.Authors {
			ai, err := authorIncFromFrontier(f)
			if err != nil {
				return chain.Hash{}, nil, 0, nil, err
			}
			if _, dup := seenAuthors[ai]; dup {
				return chain.Hash{}, nil, 0, nil, fmt.Errorf("%w: duplicate author frontier %x incarnation %d", ErrOplogSyncFailed, ai.key, ai.inc)
			}
			seenAuthors[ai] = struct{}{}
			frontiers = append(frontiers, cloneFrontier(f))
		}
		if len(dig.NextCursor) == 0 {
			break
		}
		if bytes.Equal(digCursor, dig.NextCursor) {
			return chain.Hash{}, nil, 0, nil, fmt.Errorf("%w: stalled sync digest cursor", ErrOplogSyncFailed)
		}
		key := string(dig.NextCursor)
		if _, dup := seenDigCur[key]; dup {
			return chain.Hash{}, nil, 0, nil, fmt.Errorf("%w: cyclic sync digest cursor", ErrOplogSyncFailed)
		}
		seenDigCur[key] = struct{}{}
		digCursor = bytes.Clone(dig.NextCursor)
		if page == maxSyncPages-1 {
			return chain.Hash{}, nil, 0, nil, fmt.Errorf("%w: sync digest exceeded page limit", ErrOplogSyncFailed)
		}
	}

	// Canonicalize author ordering before watermark check and snapshot return.
	slices.SortFunc(frontiers, func(a, b sync.AuthorFrontier) int {
		if cmpKey := bytes.Compare(a.Key, b.Key); cmpKey != 0 {
			return cmpKey
		}
		return cmp.Compare(a.Incarnation, b.Incarnation)
	})
	return head, opsDigest, opCount, frontiers, nil
}

func fetchSnapshotFromSummary(
	ctx context.Context,
	client AuthorityClient,
	networkID chain.Hash,
	c *chain.Chain,
	head chain.Hash,
	opsDigest []byte,
	opCount uint64,
	frontiers []sync.AuthorFrontier,
	minWatermark *ProjectionWatermark,
) (*OplogSnapshot, *ProjectionWatermark, error) {
	if err := CheckSummaryCoversWatermark(opCount, opsDigest, frontiers, minWatermark); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrOplogSyncFailed, err)
	}

	set := oplog.NewSet()
	for _, f := range frontiers {
		var opsCursor []byte
		seenOpsCur := make(map[string]struct{})
		for page := 0; page < maxSyncPages; page++ {
			req := &sync.SyncOpsRequest{
				Version:   sync.ProtocolVersion,
				NetworkID: bytes.Clone(networkID[:]),
				Cursor:    opsCursor,
			}
			if len(opsCursor) == 0 {
				req.Ranges = []sync.AuthorRange{{
					Key:         bytes.Clone(f.Key),
					Incarnation: f.Incarnation,
					AfterSeq:    0,
				}}
			}
			resp, err := client.SyncOps(ctx, req)
			if err != nil {
				return nil, nil, fmt.Errorf("%w: sync ops: %w", ErrOplogSyncFailed, err)
			}
			if resp == nil {
				return nil, nil, fmt.Errorf("%w: empty sync ops response", ErrOplogSyncFailed)
			}
			if len(resp.MissingIDs) > 0 {
				return nil, nil, fmt.Errorf("%w: authority missing %d requested ops", ErrOplogSyncFailed, len(resp.MissingIDs))
			}
			for _, raw := range resp.Ops {
				if _, err := set.Add(raw); err != nil {
					return nil, nil, fmt.Errorf("%w: decode op: %w", ErrOplogSyncFailed, err)
				}
			}
			if len(resp.NextCursor) == 0 {
				break
			}
			if bytes.Equal(opsCursor, resp.NextCursor) {
				return nil, nil, fmt.Errorf("%w: stalled sync ops cursor", ErrOplogSyncFailed)
			}
			key := string(resp.NextCursor)
			if _, dup := seenOpsCur[key]; dup {
				return nil, nil, fmt.Errorf("%w: cyclic sync ops cursor", ErrOplogSyncFailed)
			}
			seenOpsCur[key] = struct{}{}
			opsCursor = bytes.Clone(resp.NextCursor)
			if page == maxSyncPages-1 {
				return nil, nil, fmt.Errorf("%w: sync ops exceeded page limit", ErrOplogSyncFailed)
			}
		}
	}

	wm, err := ComputeWatermark(networkID, head, set)
	if err != nil {
		return nil, nil, err
	}
	if err := VerifyWatermarkMatchesSummary(wm, opCount, opsDigest, frontiers); err != nil {
		return nil, nil, err
	}
	if err := CheckWatermarkCovers(&wm, minWatermark); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrOplogSyncFailed, err)
	}

	snap := &OplogSnapshot{
		NetworkID: networkID,
		Chain:     c,
		ChainHead: head,
		OpsDigest: bytes.Clone(opsDigest),
		OpCount:   opCount,
		Authors:   cloneFrontiers(wm.Authors),
		Set:       set,
	}
	return snap, &wm, nil
}

func frontiersEqual(a, b []sync.AuthorFrontier) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i].Key, b[i].Key) ||
			a[i].Incarnation != b[i].Incarnation ||
			a[i].ContiguousSeq != b[i].ContiguousSeq ||
			a[i].MaxSeq != b[i].MaxSeq ||
			a[i].MaxHLC != b[i].MaxHLC ||
			!bytes.Equal(a[i].FrontierHash, b[i].FrontierHash) {
			return false
		}
	}
	return true
}

func cloneOplogSnapshot(s *OplogSnapshot) *OplogSnapshot {
	if s == nil {
		return nil
	}
	return &OplogSnapshot{
		NetworkID: s.NetworkID,
		Chain:     s.Chain,
		ChainHead: s.ChainHead,
		OpsDigest: bytes.Clone(s.OpsDigest),
		OpCount:   s.OpCount,
		Authors:   cloneFrontiers(s.Authors),
		Set:       s.Set,
	}
}
