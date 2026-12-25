// Package signerresolver wires persisted delegated res:lease signers from
// network_signers into controlplane.Submitter instances backed by pinned
// TLS 1.3 mTLS authority clients.
package signerresolver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	gosync "sync"
	"time"

	"meshvpn.local/admin-api/internal/adapter/authorityclient"
	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/seats"
	"meshvpn.local/admin-api/internal/domain/signing"
	"meshvpn.local/admin-api/internal/domain/users"
	"meshvpn.local/core/chain"
	meshcrypto "meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

const (
	// EnvMasterKey is the environment variable carrying the 32-byte KEK used
	// to seal and open delegated signer private keys stored in network_signers.
	EnvMasterKey = "SIGNER_MASTER_KEY"

	// MasterKeySize is the required decoded length of the sealing master key.
	MasterKeySize = 32

	resLeaseScope    = "res:lease"
	usersCreateScope = "users:create"
	usersWriteScope  = "users:write"
	maxChainAUMs     = 4096
)

var (
	// ErrMissingMasterKey indicates SIGNER_MASTER_KEY was not provided.
	ErrMissingMasterKey = errors.New("signerresolver: SIGNER_MASTER_KEY is not configured")
	// ErrInvalidMasterKey indicates SIGNER_MASTER_KEY could not be parsed as a 32-byte key.
	ErrInvalidMasterKey = errors.New("signerresolver: SIGNER_MASTER_KEY must be 64 hex chars or base64:<32 bytes>")
	// ErrRoleMismatch indicates the stored key_role does not match the chain state role.
	ErrRoleMismatch = errors.New("signerresolver: signer role does not match chain state")
	// ErrChainSyncFailed indicates the network trust chain could not be loaded or verified.
	ErrChainSyncFailed = errors.New("signerresolver: failed to load network trust chain")
	// ErrInvalidNetworkID indicates a malformed network_id or key_id hex string.
	ErrInvalidNetworkID = errors.New("signerresolver: invalid 32-byte lowercase hex identifier")
)

// ParseMasterKey decodes a 32-byte KEK from either 64 hex characters or a
// "base64:"-prefixed standard base64 string. Returned errors never echo raw.
func ParseMasterKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, ErrMissingMasterKey
	}
	var decoded []byte
	var err error
	if encoded, ok := strings.CutPrefix(trimmed, "base64:"); ok {
		decoded, err = base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	} else {
		if len(trimmed) != MasterKeySize*2 {
			return nil, ErrInvalidMasterKey
		}
		decoded, err = hex.DecodeString(trimmed)
	}
	if err != nil || len(decoded) != MasterKeySize {
		clear(decoded)
		return nil, ErrInvalidMasterKey
	}
	return decoded, nil
}

// ParseRole validates and maps a stored/CLI role name to its chain role byte.
// Only "admin" and "service" are accepted; "root" and "recovery" are rejected.
func ParseRole(role string) (uint8, error) {
	switch role {
	case "admin":
		return chain.RoleAdmin, nil
	case "service":
		return chain.RoleService, nil
	default:
		return 0, fmt.Errorf("%w: %q", signing.ErrForbiddenRole, role)
	}
}

// ParseHash32Hex decodes a strict 64-char lowercase hex string into a 32-byte array.
func ParseHash32Hex(s string) ([32]byte, error) {
	var out [32]byte
	if len(s) != 64 {
		return out, ErrInvalidNetworkID
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return out, ErrInvalidNetworkID
		}
	}
	if _, err := hex.Decode(out[:], []byte(s)); err != nil {
		return out, ErrInvalidNetworkID
	}
	return out, nil
}

// ToClientPeers filters enabled authority peers and maps them to authorityclient.Peer.
func ToClientPeers(peers []controlplane.AuthorityPeer) ([]authorityclient.Peer, error) {
	out := make([]authorityclient.Peer, 0, len(peers))
	for _, p := range peers {
		if !p.Enabled {
			continue
		}
		out = append(out, authorityclient.Peer{
			URL:      p.URL,
			NodeID:   p.NodeID,
			SignKey:  p.SignKey,
			Priority: p.Priority,
		})
	}
	if len(out) == 0 {
		return nil, authorityclient.ErrNoPeers
	}
	return out, nil
}

// LoadChainState fetches and cryptographically verifies the network trust chain
// from a pinned authority using SyncDigest (DigestChain) and SyncOps (AUMIDs).
func LoadChainState(ctx context.Context, client controlplane.AuthorityClient, networkID chain.Hash) (*chain.State, chain.Hash, error) {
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
		if len(dig.ChainHead) != len(head) {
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
	state, ok := c.State(head)
	if !ok {
		return nil, chain.Hash{}, fmt.Errorf("%w: chain head state missing", ErrChainSyncFailed)
	}
	return state, head, nil
}

// fetchChainHead queries the pinned authority for its current chain head hash
// without transferring AUM payloads.
func fetchChainHead(ctx context.Context, client controlplane.AuthorityClient, networkID chain.Hash) (chain.Hash, error) {
	dig, err := client.SyncDigest(ctx, &sync.SyncDigestRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: bytes.Clone(networkID[:]),
		Mode:      sync.DigestChain,
	})
	if err != nil {
		return chain.Hash{}, fmt.Errorf("%w: sync digest: %w", ErrChainSyncFailed, err)
	}
	var head chain.Hash
	if len(dig.ChainHead) != len(head) {
		return chain.Hash{}, fmt.Errorf("%w: missing or invalid chain head", ErrChainSyncFailed)
	}
	copy(head[:], dig.ChainHead)
	if head == (chain.Hash{}) {
		return chain.Hash{}, fmt.Errorf("%w: empty chain head", ErrChainSyncFailed)
	}
	return head, nil
}

// ValidateDelegatedSigner constructs a signing.DelegatedSigner and verifies
// that the key role matches expectedRole ("admin" or "service"), is neither
// root nor recovery, carries no chain:* scope, never carries users:write on a
// RoleService key (ADR-0041 addendum), and holds at least one supported API
// write scope (full res:lease, users:create, or users:write for RoleAdmin).
// Keys carrying only res:lease@own without any other supported scope are
// rejected fail closed.
func ValidateDelegatedSigner(
	state *chain.State,
	networkID, trustHead chain.Hash,
	priv meshcrypto.PrivateKey,
	expectedRole string,
	incarnation uint64,
) (*signing.DelegatedSigner, error) {
	wantChainRole, err := ParseRole(expectedRole)
	if err != nil {
		return nil, err
	}
	del, err := signing.NewDelegatedSigner(state, networkID, trustHead, priv, incarnation)
	if err != nil {
		return nil, err
	}
	kd := del.KeyDef()
	if kd.Role != wantChainRole {
		return nil, fmt.Errorf("%w: stored %q, chain role %d", ErrRoleMismatch, expectedRole, kd.Role)
	}
	hasSupported := kd.HasScope(resLeaseScope) ||
		kd.HasScope(usersCreateScope) ||
		(kd.Role == chain.RoleAdmin && kd.HasScope(usersWriteScope))
	if !hasSupported {
		if kd.HasScope(resLeaseScope + "@own") {
			return nil, fmt.Errorf("%w: need full %q (res:lease@own is not supported)", signing.ErrMissingScope, resLeaseScope)
		}
		return nil, fmt.Errorf("%w: need %q, %q, or admin %q", signing.ErrMissingScope, resLeaseScope, usersCreateScope, usersWriteScope)
	}
	return del, nil
}

type cachedSubmitter struct {
	keyID       string
	keyRole     string
	incarnation uint64
	peersDigest [32]byte
	trustHead   chain.Hash
	notAfter    uint64
	client      *authorityclient.Client
	submitter   *controlplane.Submitter
}

// Resolver lazily loads, verifies, and caches per-network delegated res:lease
// Submitters from persisted network_signers rows.
type Resolver struct {
	masterKey    []byte
	masterKeyErr error
	store        controlplane.SignerStore
	clock        domain.Clock

	mu    gosync.Mutex
	cache map[string]*cachedSubmitter
}

// New creates a Resolver from the raw SIGNER_MASTER_KEY value. If raw is empty
// or malformed, the resolver fails closed on every Resolve call without ever
// logging or returning the raw value.
func New(rawMasterKey string, store controlplane.SignerStore, clock domain.Clock) *Resolver {
	kek, err := ParseMasterKey(rawMasterKey)
	if clock == nil {
		clock = domain.SystemClock{}
	}
	return &Resolver{
		masterKey:    kek,
		masterKeyErr: err,
		store:        store,
		clock:        clock,
		cache:        make(map[string]*cachedSubmitter),
	}
}

// Close closes idle connections across all cached authority clients and zeroes
// the in-memory sealing master key copy.
func (r *Resolver) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, entry := range r.cache {
		entry.client.Close()
		delete(r.cache, k)
	}
	clear(r.masterKey)
	r.masterKey = nil
	r.masterKeyErr = ErrMissingMasterKey
}

// SealPrivateKey encrypts a delegated Ed25519 private key bound to
// (networkID, keyID) using the resolver's configured master key. It fails
// closed when SIGNER_MASTER_KEY is absent or malformed and never exposes the
// master key bytes.
func (r *Resolver) SealPrivateKey(
	rng io.Reader,
	networkID chain.Hash,
	keyID chain.KeyID,
	priv meshcrypto.PrivateKey,
) ([]byte, error) {
	r.mu.Lock()
	keyErr := r.masterKeyErr
	var kekCopy []byte
	if keyErr == nil && len(r.masterKey) == MasterKeySize {
		kekCopy = bytes.Clone(r.masterKey)
	} else if keyErr == nil {
		keyErr = ErrMissingMasterKey
	}
	r.mu.Unlock()
	if keyErr != nil {
		return nil, keyErr
	}
	defer clear(kekCopy)
	return controlplane.SealPrivateKey(kekCopy, rng, networkID, keyID, priv)
}

func (r *Resolver) evict(networkID string, target *cachedSubmitter) {
	if target == nil {
		return
	}
	r.mu.Lock()
	if cur, ok := r.cache[networkID]; ok && cur == target {
		delete(r.cache, networkID)
		r.mu.Unlock()
		target.client.Close()
		return
	}
	r.mu.Unlock()
}

func isKeyExpired(notAfter uint64, now time.Time) bool {
	if notAfter == 0 {
		return false
	}
	ms := now.UTC().UnixMilli()
	if ms < 0 || ms > hlc.MaxPhysical {
		return true
	}
	return hlc.New(ms, 0).Uint64() > notAfter
}

// Resolve implements seats.SubmitterResolver. It resolves the cached network
// submitter and verifies that the signer holds full res:lease.
func (r *Resolver) Resolve(ctx context.Context, networkID string) (seats.Submitter, error) {
	sub, err := r.ResolveSubmitter(ctx, networkID)
	if err != nil {
		return nil, err
	}
	kd := sub.KeyDef()
	if !kd.HasScope(resLeaseScope) {
		return nil, fmt.Errorf("%w: %w: need %q", domain.ErrUnavailable, signing.ErrMissingScope, resLeaseScope)
	}
	return sub, nil
}

// ResolveUsers implements users.SubmitterResolver. It resolves the cached
// network submitter and verifies that the signer holds users:create or
// (for RoleAdmin) users:write.
func (r *Resolver) ResolveUsers(ctx context.Context, networkID string) (users.Submitter, error) {
	sub, err := r.ResolveSubmitter(ctx, networkID)
	if err != nil {
		return nil, err
	}
	kd := sub.KeyDef()
	if !kd.HasScope(usersCreateScope) && !(kd.Role == chain.RoleAdmin && kd.HasScope(usersWriteScope)) {
		return nil, fmt.Errorf("%w: %w: need %q or admin %q", domain.ErrUnavailable, signing.ErrMissingScope, usersCreateScope, usersWriteScope)
	}
	return sub, nil
}

// ResolveSubmitter returns the validated, cached *controlplane.Submitter for
// networkID. All configuration, decryption, pinning, and chain-policy failures
// fail closed with domain.ErrUnavailable. Cached entries are revalidated
// against the pinned authority's current chain head and key expiration on every
// call so revoked, re-scoped, or expired keys cannot remain usable.
func (r *Resolver) ResolveSubmitter(ctx context.Context, networkID string) (*controlplane.Submitter, error) {
	if r.store == nil {
		return nil, domain.ErrUnavailable
	}
	r.mu.Lock()
	keyErr := r.masterKeyErr
	var kekCopy []byte
	if keyErr == nil && len(r.masterKey) == MasterKeySize {
		kekCopy = bytes.Clone(r.masterKey)
	} else if keyErr == nil {
		keyErr = ErrMissingMasterKey
	}
	r.mu.Unlock()
	if keyErr != nil {
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, keyErr)
	}
	defer clear(kekCopy)

	netID, err := ParseHash32Hex(networkID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}

	st, err := r.store.GetSigner(ctx, networkID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, domain.ErrUnavailable
		}
		return nil, err
	}

	if _, err := ParseRole(st.KeyRole); err != nil {
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	keyID, err := ParseHash32Hex(st.KeyID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	peersDigest, err := digestPeers(st.AuthorityPeers)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}

	var cached, stale *cachedSubmitter
	r.mu.Lock()
	if entry, ok := r.cache[networkID]; ok {
		if entry.keyID == st.KeyID &&
			entry.keyRole == st.KeyRole &&
			entry.incarnation == st.Incarnation &&
			entry.peersDigest == peersDigest {
			cached = entry
		} else {
			stale = entry
			delete(r.cache, networkID)
		}
	}
	r.mu.Unlock()
	if stale != nil {
		stale.client.Close()
	}

	if cached != nil {
		if isKeyExpired(cached.notAfter, r.clock.NowUTC(ctx)) {
			r.evict(networkID, cached)
			return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, signing.ErrKeyExpired)
		}
		head, err := fetchChainHead(ctx, cached.client, netID)
		if err != nil {
			r.evict(networkID, cached)
			return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
		}
		if head == cached.trustHead {
			return cached.submitter, nil
		}
		// Chain head changed: fall through to reload and revalidate the key.
	}

	priv, err := controlplane.OpenPrivateKey(kekCopy, netID, keyID, st.EncryptedPrivateKey)
	if err != nil {
		r.evict(networkID, cached)
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}

	peers, err := ToClientPeers(st.AuthorityPeers)
	if err != nil {
		r.evict(networkID, cached)
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	authClient, err := authorityclient.New(authorityclient.Config{
		ClientKey: priv,
		Peers:     peers,
	})
	if err != nil {
		r.evict(networkID, cached)
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}

	chainState, head, err := LoadChainState(ctx, authClient, netID)
	if err != nil {
		authClient.Close()
		r.evict(networkID, cached)
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}

	del, err := ValidateDelegatedSigner(chainState, netID, head, priv, st.KeyRole, st.Incarnation)
	if err != nil {
		authClient.Close()
		r.evict(networkID, cached)
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	gotKID := del.KeyID()
	if hex.EncodeToString(gotKID[:]) != st.KeyID {
		authClient.Close()
		r.evict(networkID, cached)
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, controlplane.ErrKeyIDMismatch)
	}
	notAfter := del.KeyDef().NotAfter
	if isKeyExpired(notAfter, r.clock.NowUTC(ctx)) {
		authClient.Close()
		r.evict(networkID, cached)
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, signing.ErrKeyExpired)
	}

	var prevHash oplog.Hash
	if st.LastSeq > 0 {
		h, err := ParseHash32Hex(st.PrevOpHash)
		if err != nil {
			authClient.Close()
			r.evict(networkID, cached)
			return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, controlplane.ErrInvalidChainHead)
		}
		prevHash = h
	} else if st.PrevOpHash != "" {
		authClient.Close()
		r.evict(networkID, cached)
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, controlplane.ErrInvalidChainHead)
	}

	signer, err := controlplane.NewSigner(del, st.LastSeq, prevHash)
	if err != nil {
		authClient.Close()
		r.evict(networkID, cached)
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	submitter, err := controlplane.NewSubmitter(signer, r.store, authClient, r.clock)
	if err != nil {
		authClient.Close()
		r.evict(networkID, cached)
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}

	entry := &cachedSubmitter{
		keyID:       st.KeyID,
		keyRole:     st.KeyRole,
		incarnation: st.Incarnation,
		peersDigest: peersDigest,
		trustHead:   head,
		notAfter:    notAfter,
		client:      authClient,
		submitter:   submitter,
	}

	r.mu.Lock()
	if existing, ok := r.cache[networkID]; ok {
		if existing.keyID == entry.keyID &&
			existing.keyRole == entry.keyRole &&
			existing.incarnation == entry.incarnation &&
			existing.peersDigest == entry.peersDigest &&
			existing.trustHead == entry.trustHead {
			r.mu.Unlock()
			authClient.Close()
			return existing.submitter, nil
		}
		existing.client.Close()
	}
	r.cache[networkID] = entry
	r.mu.Unlock()

	return submitter, nil
}

func digestPeers(peers []controlplane.AuthorityPeer) ([32]byte, error) {
	if peers == nil {
		peers = []controlplane.AuthorityPeer{}
	}
	b, err := json.Marshal(peers)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}
