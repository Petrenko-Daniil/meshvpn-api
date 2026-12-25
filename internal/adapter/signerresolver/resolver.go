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

	certRenewMargin = 24 * time.Hour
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
	c, head, err := controlplane.LoadChain(ctx, client, networkID)
	if err != nil {
		return nil, chain.Hash{}, fmt.Errorf("%w: %w", ErrChainSyncFailed, err)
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

type cachedClientEntry struct {
	keyID        string
	keyRole      string
	incarnation  uint64
	peersDigest  [32]byte
	trustHead    chain.Hash
	notAfter     uint64
	certNotAfter time.Time
	client       *authorityclient.Client
}

type cachedSubmitter struct {
	cachedClientEntry
	submitter *controlplane.Submitter
}

// Resolver lazily loads, verifies, and caches per-network delegated res:lease
// Submitters and pinned authority health clients from persisted network_signers rows.
type Resolver struct {
	masterKey    []byte
	masterKeyErr error
	store        controlplane.SignerStore
	clock        domain.Clock

	mu          gosync.Mutex
	cache       map[string]*cachedSubmitter
	healthCache map[string]*cachedClientEntry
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
		healthCache:  make(map[string]*cachedClientEntry),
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
	for k, entry := range r.healthCache {
		entry.client.Close()
		delete(r.healthCache, k)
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

func (r *Resolver) evictHealth(networkID string, target *cachedClientEntry) {
	if target == nil {
		return
	}
	r.mu.Lock()
	if cur, ok := r.healthCache[networkID]; ok && cur == target {
		delete(r.healthCache, networkID)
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

func needsCertRefresh(certNotAfter, now time.Time) bool {
	if certNotAfter.IsZero() {
		return false
	}
	return !now.UTC().Before(certNotAfter.UTC().Add(-certRenewMargin))
}

func (e *cachedClientEntry) matchesMetadata(st controlplane.SignerState, peersDigest [32]byte, now time.Time) bool {
	return e.keyID == st.KeyID &&
		e.keyRole == st.KeyRole &&
		e.incarnation == st.Incarnation &&
		e.peersDigest == peersDigest &&
		!needsCertRefresh(e.certNotAfter, now)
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

type signerLoadContext struct {
	netID       chain.Hash
	keyID       chain.KeyID
	state       controlplane.SignerState
	peersDigest [32]byte
	kek         []byte
}

func (r *Resolver) loadSignerContext(ctx context.Context, networkID string) (signerLoadContext, error) {
	if r.store == nil {
		return signerLoadContext{}, domain.ErrUnavailable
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
		return signerLoadContext{}, fmt.Errorf("%w: %w", domain.ErrUnavailable, keyErr)
	}

	netID, err := ParseHash32Hex(networkID)
	if err != nil {
		clear(kekCopy)
		return signerLoadContext{}, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	st, err := r.store.GetSigner(ctx, networkID)
	if err != nil {
		clear(kekCopy)
		if errors.Is(err, domain.ErrNotFound) {
			return signerLoadContext{}, domain.ErrUnavailable
		}
		return signerLoadContext{}, err
	}
	if _, err := ParseRole(st.KeyRole); err != nil {
		clear(kekCopy)
		return signerLoadContext{}, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	keyID, err := ParseHash32Hex(st.KeyID)
	if err != nil {
		clear(kekCopy)
		return signerLoadContext{}, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	peersDigest, err := digestPeers(st.AuthorityPeers)
	if err != nil {
		clear(kekCopy)
		return signerLoadContext{}, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	return signerLoadContext{
		netID:       netID,
		keyID:       keyID,
		state:       st,
		peersDigest: peersDigest,
		kek:         kekCopy,
	}, nil
}

func (r *Resolver) buildValidatedClient(ctx context.Context, lc signerLoadContext, now time.Time) (*authorityclient.Client, *signing.DelegatedSigner, chain.Hash, uint64, time.Time, error) {
	priv, err := controlplane.OpenPrivateKey(lc.kek, lc.netID, lc.keyID, lc.state.EncryptedPrivateKey)
	if err != nil {
		return nil, nil, chain.Hash{}, 0, time.Time{}, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	peers, err := ToClientPeers(lc.state.AuthorityPeers)
	if err != nil {
		return nil, nil, chain.Hash{}, 0, time.Time{}, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	authClient, err := authorityclient.New(authorityclient.Config{
		ClientKey:  priv,
		Peers:      peers,
		Now:        func() time.Time { return now },
		NowContext: r.clock.NowUTC,
	})
	if err != nil {
		return nil, nil, chain.Hash{}, 0, time.Time{}, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}

	chainState, head, err := LoadChainState(ctx, authClient, lc.netID)
	if err != nil {
		authClient.Close()
		return nil, nil, chain.Hash{}, 0, time.Time{}, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	del, err := ValidateDelegatedSigner(chainState, lc.netID, head, priv, lc.state.KeyRole, lc.state.Incarnation)
	if err != nil {
		authClient.Close()
		return nil, nil, chain.Hash{}, 0, time.Time{}, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	gotKID := del.KeyID()
	if hex.EncodeToString(gotKID[:]) != lc.state.KeyID {
		authClient.Close()
		return nil, nil, chain.Hash{}, 0, time.Time{}, fmt.Errorf("%w: %w", domain.ErrUnavailable, controlplane.ErrKeyIDMismatch)
	}
	notAfter := del.KeyDef().NotAfter
	if isKeyExpired(notAfter, now) {
		authClient.Close()
		return nil, nil, chain.Hash{}, 0, time.Time{}, fmt.Errorf("%w: %w", domain.ErrUnavailable, signing.ErrKeyExpired)
	}
	return authClient, del, head, notAfter, authClient.CertNotAfter(), nil
}

// ResolveSubmitter returns the validated, cached *controlplane.Submitter for
// networkID. All configuration, decryption, pinning, and chain-policy failures
// fail closed with domain.ErrUnavailable. Cached entries are revalidated
// against the pinned authority's current chain head, key expiration, and mTLS
// certificate lifetime on every call.
func (r *Resolver) ResolveSubmitter(ctx context.Context, networkID string) (*controlplane.Submitter, error) {
	lc, err := r.loadSignerContext(ctx, networkID)
	if err != nil {
		return nil, err
	}
	defer clear(lc.kek)
	netID, st, peersDigest := lc.netID, lc.state, lc.peersDigest
	now := r.clock.NowUTC(ctx)

	var cached, stale *cachedSubmitter
	r.mu.Lock()
	if entry, ok := r.cache[networkID]; ok {
		if entry.matchesMetadata(st, peersDigest, now) {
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
		if isKeyExpired(cached.notAfter, now) {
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

	authClient, del, head, notAfter, certNotAfter, err := r.buildValidatedClient(ctx, lc, now)
	if err != nil {
		r.evict(networkID, cached)
		return nil, err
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
		cachedClientEntry: cachedClientEntry{
			keyID:        st.KeyID,
			keyRole:      st.KeyRole,
			incarnation:  st.Incarnation,
			peersDigest:  peersDigest,
			trustHead:    head,
			notAfter:     notAfter,
			certNotAfter: certNotAfter,
			client:       authClient,
		},
		submitter: submitter,
	}

	r.mu.Lock()
	if existing, ok := r.cache[networkID]; ok {
		if existing.matchesMetadata(st, peersDigest, now) && existing.trustHead == entry.trustHead {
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

// ResolveHealthClient returns a validated, cached pinned TLS 1.3 mTLS
// *authorityclient.Client for querying GET /v1/health across enabled peers of
// networkID. It applies the same chain state, delegated-key, role, expiration,
// and mTLS certificate lifetime checks as ResolveSubmitter.
func (r *Resolver) ResolveHealthClient(ctx context.Context, networkID string) (*authorityclient.Client, error) {
	lc, err := r.loadSignerContext(ctx, networkID)
	if err != nil {
		return nil, err
	}
	defer clear(lc.kek)
	netID, st, peersDigest := lc.netID, lc.state, lc.peersDigest
	now := r.clock.NowUTC(ctx)

	var cached, stale *cachedClientEntry
	r.mu.Lock()
	if entry, ok := r.healthCache[networkID]; ok {
		if entry.matchesMetadata(st, peersDigest, now) {
			cached = entry
		} else {
			stale = entry
			delete(r.healthCache, networkID)
		}
	}
	r.mu.Unlock()
	if stale != nil {
		stale.client.Close()
	}

	if cached != nil {
		if isKeyExpired(cached.notAfter, now) {
			r.evictHealth(networkID, cached)
			return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, signing.ErrKeyExpired)
		}
		head, err := fetchChainHead(ctx, cached.client, netID)
		if err != nil {
			r.evictHealth(networkID, cached)
			return nil, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
		}
		if head == cached.trustHead {
			return cached.client, nil
		}
		// Chain head changed: fall through to reload and revalidate the key.
	}

	authClient, _, head, notAfter, certNotAfter, err := r.buildValidatedClient(ctx, lc, now)
	if err != nil {
		r.evictHealth(networkID, cached)
		return nil, err
	}

	entry := &cachedClientEntry{
		keyID:        st.KeyID,
		keyRole:      st.KeyRole,
		incarnation:  st.Incarnation,
		peersDigest:  peersDigest,
		trustHead:    head,
		notAfter:     notAfter,
		certNotAfter: certNotAfter,
		client:       authClient,
	}
	r.mu.Lock()
	if existing, ok := r.healthCache[networkID]; ok {
		if existing.matchesMetadata(st, peersDigest, now) && existing.trustHead == entry.trustHead {
			r.mu.Unlock()
			authClient.Close()
			return existing.client, nil
		}
		existing.client.Close()
	}
	r.healthCache[networkID] = entry
	r.mu.Unlock()
	return authClient, nil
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
