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

	"meshvpn.local/admin-api/internal/adapter/authorityclient"
	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/seats"
	"meshvpn.local/admin-api/internal/domain/signing"
	"meshvpn.local/core/chain"
	meshcrypto "meshvpn.local/core/crypto"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

const (
	// EnvMasterKey is the environment variable carrying the 32-byte KEK used
	// to seal and open delegated signer private keys stored in network_signers.
	EnvMasterKey = "SIGNER_MASTER_KEY"

	// MasterKeySize is the required decoded length of the sealing master key.
	MasterKeySize = 32

	resLeaseScope = "res:lease"
	maxChainAUMs  = 4096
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
		if bytes.Equal(cursor, dig.NextCursor) {
			return nil, chain.Hash{}, fmt.Errorf("%w: stalled digest cursor", ErrChainSyncFailed)
		}
		cursor = bytes.Clone(dig.NextCursor)
	}

	if len(aumIDs) == 0 {
		return nil, chain.Hash{}, fmt.Errorf("%w: authority returned no AUMs", ErrChainSyncFailed)
	}

	var rawAUMs [][]byte
	for start := 0; start < len(aumIDs); start += sync.MaxSyncOpsAUMIDs {
		end := min(start+sync.MaxSyncOpsAUMIDs, len(aumIDs))
		batch := aumIDs[start:end]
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
			for _, raw := range resp.AUMs {
				rawAUMs = append(rawAUMs, bytes.Clone(raw))
			}
			if len(resp.NextCursor) == 0 {
				break
			}
			if bytes.Equal(opsCursor, resp.NextCursor) {
				return nil, chain.Hash{}, fmt.Errorf("%w: stalled sync ops cursor", ErrChainSyncFailed)
			}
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

// ValidateDelegatedSigner constructs a signing.DelegatedSigner and verifies
// that the key role matches expectedRole ("admin" or "service"), is neither
// root nor recovery, carries no chain:* or users:write scope, and holds
// res:lease (or res:lease@own).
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
	if !kd.HasScope(resLeaseScope) && !kd.HasScope(resLeaseScope+"@own") {
		return nil, fmt.Errorf("%w: need %q", signing.ErrMissingScope, resLeaseScope)
	}
	return del, nil
}

type cachedSubmitter struct {
	keyID       string
	incarnation uint64
	peersDigest [32]byte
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

// Resolve implements seats.SubmitterResolver. All configuration, decryption,
// pinning, and chain-policy failures fail closed with domain.ErrUnavailable.
func (r *Resolver) Resolve(ctx context.Context, networkID string) (seats.Submitter, error) {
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

	r.mu.Lock()
	if cached, ok := r.cache[networkID]; ok &&
		cached.keyID == st.KeyID &&
		cached.incarnation == st.Incarnation &&
		cached.peersDigest == peersDigest {
		sub := cached.submitter
		r.mu.Unlock()
		return sub, nil
	}
	r.mu.Unlock()

	priv, err := controlplane.OpenPrivateKey(kekCopy, netID, keyID, st.EncryptedPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}

	peers, err := ToClientPeers(st.AuthorityPeers)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	authClient, err := authorityclient.New(authorityclient.Config{
		ClientKey: priv,
		Peers:     peers,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}

	chainState, head, err := LoadChainState(ctx, authClient, netID)
	if err != nil {
		authClient.Close()
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}

	del, err := ValidateDelegatedSigner(chainState, netID, head, priv, st.KeyRole, st.Incarnation)
	if err != nil {
		authClient.Close()
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	gotKID := del.KeyID()
	if hex.EncodeToString(gotKID[:]) != st.KeyID {
		authClient.Close()
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, controlplane.ErrKeyIDMismatch)
	}

	var prevHash oplog.Hash
	if st.LastSeq > 0 {
		h, err := ParseHash32Hex(st.PrevOpHash)
		if err != nil {
			authClient.Close()
			return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, controlplane.ErrInvalidChainHead)
		}
		prevHash = h
	} else if st.PrevOpHash != "" {
		authClient.Close()
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, controlplane.ErrInvalidChainHead)
	}

	signer, err := controlplane.NewSigner(del, st.LastSeq, prevHash)
	if err != nil {
		authClient.Close()
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	submitter, err := controlplane.NewSubmitter(signer, r.store, authClient, r.clock)
	if err != nil {
		authClient.Close()
		return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}

	entry := &cachedSubmitter{
		keyID:       st.KeyID,
		incarnation: st.Incarnation,
		peersDigest: peersDigest,
		client:      authClient,
		submitter:   submitter,
	}

	r.mu.Lock()
	if existing, ok := r.cache[networkID]; ok {
		if existing.keyID == entry.keyID &&
			existing.incarnation == entry.incarnation &&
			existing.peersDigest == entry.peersDigest {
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
