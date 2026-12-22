// Package controlplane implements delegated res:lease operation building,
// author-chain signing, encrypted delegated-key storage helpers, and narrow
// ports for persisted signer state and the authority client.
//
// Per ADR-0034 §4 and ADR-0037 §3, the hosted admin backend never holds root
// keys and never signs users:write operations (users, devices, groups). This
// package reuses api/internal/domain/signing and restricts signing to
// res:lease (EntitySeatLease) operations.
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
	"time"

	"meshvpn.local/core/sync"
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

// SignerState holds the persisted author-chain cursor, encrypted delegated
// private key, and authority peer list for a single network.
type SignerState struct {
	NetworkID           string
	KeyID               string
	KeyRole             string // "admin" or "service"; never "root" or "recovery"
	Incarnation         uint64
	LastSeq             uint64
	PrevOpHash          string // empty when LastSeq == 0; 64 lowercase hex chars otherwise
	EncryptedPrivateKey []byte
	AuthorityPeers      []AuthorityPeer
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

// SignerStore persists delegated signer metadata and advances the author-chain
// cursor atomically so Seq/PrevByAuthor remain continuous across restarts.
type SignerStore interface {
	GetSigner(ctx context.Context, networkID string) (SignerState, error)
	SaveSigner(ctx context.Context, st SignerState) error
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
