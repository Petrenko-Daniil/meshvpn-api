// Package controlplane implements delegated oplog operation building (res:lease,
// users:create, and non-root admin users:write), author-chain signing, encrypted
// delegated-key storage helpers, and narrow ports for persisted signer state
// and the authority client.
//
// Per ADR-0034 §4, ADR-0037 §3, and ADR-0041 (with its 2026-12-24 addendum),
// the backend never holds root or recovery keys and never accepts users:write
// on RoleService keys; hosted service keys use users:create and res:lease.
//
// EntityNode signing (nodes:write / nodes:revoke) is intentionally omitted
// until the project lead decides whether delegated keys on the hosted backend
// may hold node scopes.
//
// This package is plain Go with no go.laravel.com or engine imports and does
// not read wall-clock time, global randomness, filesystem, or network.
package controlplane

import (
	"context"
	"errors"
	"time"

	"meshvpn.local/core/sync"
)

var (
	// ErrAmbiguousSubmit indicates a SubmitOp request may have reached an
	// authority without a definitive accepted, duplicate, stored, or rejected
	// outcome. Callers must keep the reserved chain slot and retry only with
	// the exact same signed op bytes.
	ErrAmbiguousSubmit = errors.New("controlplane: submit outcome is ambiguous; retry identical signed op bytes only")
	// ErrPendingOpExists indicates a signed operation already reserves the
	// current author-chain slot and has not yet reached a definitive outcome.
	ErrPendingOpExists = errors.New("controlplane: pending op already reserved; retry or resolve it before signing another op")
	// ErrReservationRolledBack guarantees the signed bytes were never published.
	ErrReservationRolledBack = errors.New("controlplane: pending reservation rolled back")
	// ErrNoPendingOp indicates there is no reserved pending op to retry.
	ErrNoPendingOp = errors.New("controlplane: no pending op to retry")
	// ErrChainConflict indicates the persisted signer state does not match the
	// expected incarnation, sequence number, or pending op hash.
	ErrChainConflict = errors.New("controlplane: signer chain state conflict")
)

// AuthorityPeer describes a pinned authority endpoint stored alongside signer
// state. At least one of NodeID or SignKey must be set so TLS verification
// fails closed.
type AuthorityPeer struct {
	URL      string `json:"url"`
	NodeID   string `json:"node_id,omitempty"`
	SignKey  string `json:"sign_key,omitempty"`
	Enabled  bool   `json:"enabled"`
	Priority int    `json:"priority"`
}

// PendingOp holds a signed operation whose author-chain slot
// (Incarnation, Seq, PrevOpHash) is reserved in durable storage before any
// network submit. While PendingOp is present, no different op may be signed
// for the same incarnation; retries must resend the exact Op bytes.
type PendingOp struct {
	Incarnation uint64
	Seq         uint64
	OpHash      string // 64 lowercase hex chars
	Op          []byte // exact canonical CBOR bytes of the signed op
	CreatedAt   time.Time
}

// SignerState holds the persisted author-chain cursor, optional reserved
// pending op, encrypted delegated private key, and authority peer list for a
// single network.
type SignerState struct {
	NetworkID           string
	KeyID               string
	KeyRole             string // "admin" or "service"; never "root" or "recovery"
	Incarnation         uint64
	LastSeq             uint64
	PrevOpHash          string // empty when LastSeq == 0; 64 lowercase hex chars otherwise
	PendingOp           *PendingOp
	EncryptedPrivateKey []byte
	AuthorityPeers      []AuthorityPeer
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

// SignerStore persists delegated signer metadata and reserves/advances the
// author-chain cursor atomically so Seq/PrevByAuthor remain continuous across
// restarts and ambiguous submits never cause chain forks.
type SignerStore interface {
	GetSigner(ctx context.Context, networkID string) (SignerState, error)
	SaveSigner(ctx context.Context, st SignerState) error
	// A store must return ErrAmbiguousSubmit if a failed write could still
	// become visible after a subsequent GetSigner.
	ReservePendingOp(ctx context.Context, networkID string, incarnation, expectedLastSeq uint64, pending PendingOp) error
	CommitPendingOp(ctx context.Context, networkID string, incarnation, seq uint64, opHash string, updatedAt time.Time) error
	ClearPendingOp(ctx context.Context, networkID string, incarnation, seq uint64, opHash string, updatedAt time.Time) error
	UpdateChainHead(ctx context.Context, networkID string, incarnation, expectedLastSeq, newSeq uint64, prevOpHash string, updatedAt time.Time) error
	StartNewIncarnation(ctx context.Context, networkID string, incarnation uint64, updatedAt time.Time) error
}

// AuthorityClient submits signed operations and performs digest/op sync
// against pinned authorities over TLS 1.3 mTLS + canonical CBOR (ADR-0031).
type AuthorityClient interface {
	SubmitOp(ctx context.Context, req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error)
	SyncDigest(ctx context.Context, req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error)
	SyncOps(ctx context.Context, req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error)
}
