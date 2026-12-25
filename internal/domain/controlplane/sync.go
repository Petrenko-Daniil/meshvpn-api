package controlplane

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"meshvpn.local/core/chain"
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
)

// OplogSnapshot holds a cryptographically verified trust chain and decoded op
// set synced from an authority for a single network.
type OplogSnapshot struct {
	NetworkID chain.Hash
	Chain     *chain.Chain
	ChainHead chain.Hash
	OpsDigest []byte
	OpCount   uint64
	Set       *oplog.Set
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
// every author frontier reported by SyncDigest(DigestSummary). The returned
// OplogSnapshot is suitable for direct evaluation via core/oplog.NewEvaluator.
func SyncNetworkOplog(ctx context.Context, client AuthorityClient, networkID chain.Hash) (*OplogSnapshot, error) {
	if client == nil {
		return nil, fmt.Errorf("%w: %w", ErrOplogSyncFailed, ErrNilClient)
	}
	c, head, err := LoadChain(ctx, client, networkID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrOplogSyncFailed, err)
	}

	var (
		frontiers  []sync.AuthorFrontier
		opsDigest  []byte
		opCount    uint64
		digCursor  []byte
		seenDigCur = make(map[string]struct{})
	)
	for page := 0; page < maxSyncPages; page++ {
		dig, err := client.SyncDigest(ctx, &sync.SyncDigestRequest{
			Version:   sync.ProtocolVersion,
			NetworkID: bytes.Clone(networkID[:]),
			Mode:      sync.DigestSummary,
			Cursor:    digCursor,
		})
		if err != nil {
			return nil, fmt.Errorf("%w: sync digest: %w", ErrOplogSyncFailed, err)
		}
		if dig == nil || len(dig.ChainHead) != len(head) {
			return nil, fmt.Errorf("%w: missing or invalid chain head", ErrOplogSyncFailed)
		}
		var respHead chain.Hash
		copy(respHead[:], dig.ChainHead)
		if respHead != head {
			return nil, fmt.Errorf("%w: chain head changed during oplog sync", ErrOplogSyncFailed)
		}
		if page == 0 {
			opsDigest = bytes.Clone(dig.OpsDigest)
			opCount = dig.OpCount
		}
		for _, f := range dig.Authors {
			if f.MaxSeq > 0 {
				frontiers = append(frontiers, f)
			}
		}
		if len(dig.NextCursor) == 0 {
			break
		}
		if bytes.Equal(digCursor, dig.NextCursor) {
			return nil, fmt.Errorf("%w: stalled sync digest cursor", ErrOplogSyncFailed)
		}
		key := string(dig.NextCursor)
		if _, dup := seenDigCur[key]; dup {
			return nil, fmt.Errorf("%w: cyclic sync digest cursor", ErrOplogSyncFailed)
		}
		seenDigCur[key] = struct{}{}
		digCursor = bytes.Clone(dig.NextCursor)
		if page == maxSyncPages-1 {
			return nil, fmt.Errorf("%w: sync digest exceeded page limit", ErrOplogSyncFailed)
		}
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
				return nil, fmt.Errorf("%w: sync ops: %w", ErrOplogSyncFailed, err)
			}
			if resp == nil {
				return nil, fmt.Errorf("%w: empty sync ops response", ErrOplogSyncFailed)
			}
			for _, raw := range resp.Ops {
				if _, err := set.Add(raw); err != nil {
					return nil, fmt.Errorf("%w: decode op: %w", ErrOplogSyncFailed, err)
				}
			}
			if len(resp.NextCursor) == 0 {
				break
			}
			if bytes.Equal(opsCursor, resp.NextCursor) {
				return nil, fmt.Errorf("%w: stalled sync ops cursor", ErrOplogSyncFailed)
			}
			key := string(resp.NextCursor)
			if _, dup := seenOpsCur[key]; dup {
				return nil, fmt.Errorf("%w: cyclic sync ops cursor", ErrOplogSyncFailed)
			}
			seenOpsCur[key] = struct{}{}
			opsCursor = bytes.Clone(resp.NextCursor)
			if page == maxSyncPages-1 {
				return nil, fmt.Errorf("%w: sync ops exceeded page limit", ErrOplogSyncFailed)
			}
		}
	}

	return &OplogSnapshot{
		NetworkID: networkID,
		Chain:     c,
		ChainHead: head,
		OpsDigest: opsDigest,
		OpCount:   opCount,
		Set:       set,
	}, nil
}
