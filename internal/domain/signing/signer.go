// Package signing signs MeshVPN oplog operations using delegated chain keys
// (RoleAdmin or RoleService) without holding a root key or chain:* scope.
//
// Per ADR-0034 section 4 and ADR-0037, delegated admin and service keys must
// not carry or sign users:write operations (users, devices, groups); those
// operations are reserved for people signing with root keys until a delegation
// ADR is accepted. res:lease remains permitted.
//
// This package is plain Go with no framework or engine imports (ADR-0034,
// ADR-0037). It touches no wall-clock time, randomness, filesystem, or network.
package signing

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"

	"meshvpn.local/core/chain"
	meshcrypto "meshvpn.local/core/crypto"
	"meshvpn.local/core/oplog"
)

const (
	// ownSuffix qualifies a res:* scope to entities the author owns.
	ownSuffix = "@own"
	// chainScopePrefix forbids both chain:* and any hypothetical chain sub-scope.
	chainScopePrefix = "chain:"
	// usersWriteScope is reserved for people signing with root keys (ADR-0034 §4, ADR-0037).
	usersWriteScope = "users:write"
)

// Errors returned when constructing a DelegatedSigner or signing an operation.
var (
	ErrNilState              = errors.New("signing: chain state is required")
	ErrNilOp                 = errors.New("signing: operation is required")
	ErrInvalidKey            = errors.New("signing: invalid private key")
	ErrKeyNotActive          = errors.New("signing: key is not active in chain state")
	ErrKeyRevoked            = errors.New("signing: key is revoked in chain state")
	ErrKeyMismatch           = errors.New("signing: private key does not match chain key definition")
	ErrKeyExpired            = errors.New("signing: key is expired at operation time")
	ErrForbiddenRole         = errors.New("signing: key role is not permitted for delegated signing")
	ErrForbiddenScope        = errors.New("signing: key scope is not permitted for delegated signing")
	ErrUnsupportedOp         = errors.New("signing: unsupported entity or action")
	ErrMissingScope          = errors.New("signing: key lacks required scope")
	ErrWrongNetwork          = errors.New("signing: operation network does not match signer network")
	ErrInvalidTrustHead      = errors.New("signing: operation trust head does not match signer trust head")
	ErrInvalidAuthor         = errors.New("signing: operation author does not match signer key")
	ErrDelegationUnsupported = errors.New("signing: operation delegation field is not supported")
)

// requiredScopes mirrors the unexported scope table in core/oplog/log.go.
var requiredScopes = map[[2]uint8]string{
	{oplog.EntityNetwork, oplog.ActionPut}:                "network:write",
	{oplog.EntityNode, oplog.ActionPut}:                   "nodes:write",
	{oplog.EntityNode, oplog.ActionTombstone}:             "nodes:write",
	{oplog.EntityNode, oplog.ActionRevoke}:                "nodes:revoke",
	{oplog.EntityTransportProfile, oplog.ActionPut}:       "nodes:write",
	{oplog.EntityTransportProfile, oplog.ActionTombstone}: "nodes:write",
	{oplog.EntityUser, oplog.ActionPut}:                   "users:write",
	{oplog.EntityUser, oplog.ActionTombstone}:             "users:write",
	{oplog.EntityDevice, oplog.ActionPut}:                 "users:write",
	{oplog.EntityDevice, oplog.ActionTombstone}:           "users:write",
	{oplog.EntityDevice, oplog.ActionRevoke}:              "users:write",
	{oplog.EntityAwgLease, oplog.ActionPut}:               "awg:lease",
	{oplog.EntityAwgLease, oplog.ActionTombstone}:         "awg:lease",
	{oplog.EntityResource, oplog.ActionPut}:               "res:write",
	{oplog.EntityResource, oplog.ActionTombstone}:         "res:write",
	{oplog.EntityResource, oplog.ActionRevoke}:            "res:write",
	{oplog.EntitySeatLease, oplog.ActionPut}:              "res:lease",
	{oplog.EntitySeatLease, oplog.ActionTombstone}:        "res:lease",
	{oplog.EntityGroup, oplog.ActionPut}:                  "users:write",
	{oplog.EntityGroup, oplog.ActionTombstone}:            "users:write",
	{oplog.EntityResourcePolicy, oplog.ActionPut}:         "res:policy",
	{oplog.EntityResourcePolicy, oplog.ActionTombstone}:   "res:policy",
	{oplog.EntityQuotaPool, oplog.ActionPut}:              "res:policy",
	{oplog.EntityQuotaPool, oplog.ActionTombstone}:        "res:policy",
}

// RequiredScope returns the oplog scope required for (entityType, action).
func RequiredScope(entityType, action uint8) (string, bool) {
	scope, ok := requiredScopes[[2]uint8{entityType, action}]
	return scope, ok
}

// DelegatedSigner signs oplog.Op records using an active RoleAdmin or
// RoleService key that carries no chain:* scope.
type DelegatedSigner struct {
	key         meshcrypto.PrivateKey
	keyID       chain.KeyID
	keyDef      chain.KeyDef
	networkID   chain.Hash
	trustHead   chain.Hash
	incarnation uint64
}

// NewDelegatedSigner validates key against state and returns a signer bound to
// (networkID, trustHead, incarnation). Keys with RoleRoot, RoleRecovery, any
// unknown role, any chain:* scope, or users:write are strictly rejected.
func NewDelegatedSigner(
	state *chain.State,
	networkID, trustHead chain.Hash,
	key meshcrypto.PrivateKey,
	incarnation uint64,
) (*DelegatedSigner, error) {
	if state == nil {
		return nil, ErrNilState
	}
	if len(key.Seed()) == 0 {
		return nil, ErrInvalidKey
	}

	pub := key.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])

	if _, revoked := state.Revoked(kid); revoked {
		return nil, ErrKeyRevoked
	}
	kd, ok := state.Key(kid)
	if !ok {
		return nil, ErrKeyNotActive
	}
	if kd.Type != chain.KeyTypeEd25519 || !bytes.Equal(kd.Public, pub[:]) {
		return nil, ErrKeyMismatch
	}
	if kd.Role != chain.RoleAdmin && kd.Role != chain.RoleService {
		return nil, fmt.Errorf("%w: %d", ErrForbiddenRole, kd.Role)
	}
	for _, scope := range kd.Scopes {
		if scope == chain.ScopeChain || strings.HasPrefix(scope, chainScopePrefix) || scope == usersWriteScope {
			return nil, fmt.Errorf("%w: %q", ErrForbiddenScope, scope)
		}
	}

	return &DelegatedSigner{
		key:         key,
		keyID:       kid,
		keyDef:      cloneKeyDef(kd),
		networkID:   networkID,
		trustHead:   trustHead,
		incarnation: incarnation,
	}, nil
}

// KeyID returns the chain key identifier of the signer key.
func (s *DelegatedSigner) KeyID() chain.KeyID { return s.keyID }

// KeyDef returns a defensive copy of the signer key definition from chain state.
func (s *DelegatedSigner) KeyDef() chain.KeyDef { return cloneKeyDef(s.keyDef) }

// NetworkID returns the network id the signer is bound to.
func (s *DelegatedSigner) NetworkID() chain.Hash { return s.networkID }

// TrustHead returns the chain head hash the signer is bound to.
func (s *DelegatedSigner) TrustHead() chain.Hash { return s.trustHead }

// Incarnation returns the signer author incarnation.
func (s *DelegatedSigner) Incarnation() uint64 { return s.incarnation }

// SignOp validates op against the signer's role, scopes, expiration, and binding
// metadata, populates empty Network/TrustHead/Author fields, and appends the
// Ed25519 signature via core/oplog. On error, op is not modified.
func (s *DelegatedSigner) SignOp(op *oplog.Op) error {
	if s == nil {
		return ErrInvalidKey
	}
	if op == nil {
		return ErrNilOp
	}
	if op.Delegation != nil {
		return ErrDelegationUnsupported
	}
	if len(op.Network) != 0 && !bytes.Equal(op.Network, s.networkID[:]) {
		return ErrWrongNetwork
	}
	if len(op.TrustHead) != 0 && !bytes.Equal(op.TrustHead, s.trustHead[:]) {
		return ErrInvalidTrustHead
	}
	if len(op.Author.Key) != 0 && !bytes.Equal(op.Author.Key, s.keyID[:]) {
		return ErrInvalidAuthor
	}
	if len(op.Author.Key) != 0 && op.Author.Incarnation != s.incarnation {
		return ErrInvalidAuthor
	}
	if s.keyDef.NotAfter != 0 && op.Time > s.keyDef.NotAfter {
		return ErrKeyExpired
	}

	scope, ok := RequiredScope(op.Body.Entity.Type, op.Body.Action)
	if !ok {
		return fmt.Errorf("%w: entity=%d action=%d", ErrUnsupportedOp, op.Body.Entity.Type, op.Body.Action)
	}
	if scope == usersWriteScope {
		return fmt.Errorf("%w: %q is reserved for root keys until a delegation ADR is accepted", ErrForbiddenScope, scope)
	}
	if !hasScope(&s.keyDef, scope) {
		return fmt.Errorf("%w: need %q", ErrMissingScope, scope)
	}

	// Sign a shallow copy so any error leaves the caller's op unchanged.
	candidate := *op
	if len(candidate.Network) == 0 {
		candidate.Network = bytes.Clone(s.networkID[:])
	}
	if len(candidate.TrustHead) == 0 {
		candidate.TrustHead = bytes.Clone(s.trustHead[:])
	}
	if len(candidate.Author.Key) == 0 {
		candidate.Author = oplog.SignerID{
			Key:         bytes.Clone(s.keyID[:]),
			Incarnation: s.incarnation,
		}
	}
	candidate.Signatures = slices.Clone(op.Signatures)
	if err := candidate.Sign(s.key); err != nil {
		return err
	}
	*op = candidate
	return nil
}

func hasScope(kd *chain.KeyDef, scope string) bool {
	if kd.HasScope(scope) {
		return true
	}
	return strings.HasPrefix(scope, "res:") && kd.HasScope(scope+ownSuffix)
}

func cloneKeyDef(kd chain.KeyDef) chain.KeyDef {
	kd.Public = bytes.Clone(kd.Public)
	kd.Scopes = slices.Clone(kd.Scopes)
	return kd
}
