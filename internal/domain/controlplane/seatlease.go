package controlplane

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	gosync "sync"

	"meshvpn.local/admin-api/internal/domain/signing"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/oplog"
)

const (
	maxOplogInt     = math.MaxInt64
	maxSeatIdx      = 65534
	resourceIDLen   = 16
	beneficiaryLen  = 16
	nodeHolderIDLen = 32
	minProfileLen   = 40
)

var (
	// ErrNilSigner indicates a nil delegated signer was supplied.
	ErrNilSigner = errors.New("controlplane: delegated signer is required")
	// ErrInvalidKey indicates a zero or malformed private key.
	ErrInvalidKey = errors.New("controlplane: invalid private key")
	// ErrInvalidChainHead indicates inconsistent (lastSeq, prevOpHash) state.
	ErrInvalidChainHead = errors.New("controlplane: inconsistent last_seq and prev_op_hash")
	// ErrInvalidSeatLease indicates a SeatLease input violates oplog rules.
	ErrInvalidSeatLease = errors.New("controlplane: invalid seat lease")
	// ErrInvalidTime indicates a missing or invalid HLC timestamp.
	ErrInvalidTime = errors.New("controlplane: operation time must be non-zero")
	// ErrInvalidDeps indicates deps are not strictly ascending or unique.
	ErrInvalidDeps = errors.New("controlplane: deps must be strictly ascending without duplicates")
)

// SeatLeasePut describes an EntitySeatLease Put operation (scope res:lease).
// Pointer fields distinguish omitted optional values from explicit zero.
type SeatLeasePut struct {
	ResourceID    []byte
	SeatIdx       uint64
	Epoch         uint64
	HolderKind    uint64 // 0 = omitted, oplog.HolderDevice (1), or oplog.HolderNode (2)
	HolderID      []byte
	Slot          uint64 // encoded iff HolderKind == oplog.HolderDevice
	State         uint8  // 0 = omitted (only valid when HolderKind == 0), else oplog.Seat* (1..4)
	CooldownUntil *uint64
	ProfileSealed []byte // must be paired with SecretGen and len >= 40
	SecretGen     *uint64
	Beneficiary   []byte // optional, 16 bytes
	SourceGen     *uint64
	NotAfter      *uint64
	LoanOfEpoch   *uint64 // optional; must be < Epoch
	Deps          []oplog.Hash
	Time          uint64
}

// SeatLeaseTombstone describes an EntitySeatLease Tombstone operation (scope res:lease).
type SeatLeaseTombstone struct {
	ResourceID []byte
	SeatIdx    uint64
	Epoch      uint64
	Deps       []oplog.Hash
	Time       uint64
}

// Signer wraps a signing.DelegatedSigner and tracks the sequential author-chain
// cursor (LastSeq, PrevOpHash) in memory. It only builds and signs res:lease
// (EntitySeatLease) operations.
//
// Callers must persist (Incarnation, LastSeq, PrevOpHash) via SignerStore so
// the author chain does not fork or restart at seq 1 after process restarts.
type Signer struct {
	mu         gosync.Mutex
	delegated  *signing.DelegatedSigner
	lastSeq    uint64
	prevOpHash oplog.Hash
}

// NewSigner constructs a Signer backed by delegated (which already rejects
// RoleRoot, RoleRecovery, chain:*, and users:write). lastSeq and prevOpHash
// must be consistent: both zero for a fresh incarnation, or lastSeq > 0 with a
// non-zero prevOpHash when resuming an existing incarnation.
func NewSigner(delegated *signing.DelegatedSigner, lastSeq uint64, prevOpHash oplog.Hash) (*Signer, error) {
	if delegated == nil {
		return nil, ErrNilSigner
	}
	if (lastSeq == 0) != prevOpHash.IsZero() {
		return nil, ErrInvalidChainHead
	}
	return &Signer{
		delegated:  delegated,
		lastSeq:    lastSeq,
		prevOpHash: prevOpHash,
	}, nil
}

// KeyID returns the delegated signer's chain key identifier.
func (s *Signer) KeyID() chain.KeyID { return s.delegated.KeyID() }

// KeyDef returns a copy of the delegated signer's chain key definition.
func (s *Signer) KeyDef() chain.KeyDef { return s.delegated.KeyDef() }

// NetworkID returns the bound network identifier.
func (s *Signer) NetworkID() chain.Hash { return s.delegated.NetworkID() }

// TrustHead returns the bound trust-chain head hash.
func (s *Signer) TrustHead() chain.Hash { return s.delegated.TrustHead() }

// Incarnation returns the signer's author incarnation.
func (s *Signer) Incarnation() uint64 { return s.delegated.Incarnation() }

// LastSeq returns the last signed sequence number for this incarnation.
func (s *Signer) LastSeq() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastSeq
}

// PrevOpHash returns the hash of the last signed operation (zero if none).
func (s *Signer) PrevOpHash() oplog.Hash {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.prevOpHash
}

// SignSeatLeasePut builds, signs, and chains an EntitySeatLease Put op.
// On error, the signer's sequence cursor is not advanced.
func (s *Signer) SignSeatLeasePut(in SeatLeasePut) (*oplog.Op, oplog.Hash, error) {
	op, err := BuildSeatLeasePutOp(in)
	if err != nil {
		return nil, oplog.Hash{}, err
	}
	return s.signAndAdvance(&op)
}

// SignSeatLeasePutAt builds and signs an EntitySeatLease Put op for chain slot
// (lastSeq + 1, prevOpHash) without mutating the signer's in-memory cursor.
func (s *Signer) SignSeatLeasePutAt(in SeatLeasePut, lastSeq uint64, prevOpHash oplog.Hash) (*oplog.Op, oplog.Hash, []byte, error) {
	op, err := BuildSeatLeasePutOp(in)
	if err != nil {
		return nil, oplog.Hash{}, nil, err
	}
	return s.signAt(&op, lastSeq, prevOpHash)
}

// SignSeatLeaseTombstone builds, signs, and chains an EntitySeatLease Tombstone op.
// On error, the signer's sequence cursor is not advanced.
func (s *Signer) SignSeatLeaseTombstone(in SeatLeaseTombstone) (*oplog.Op, oplog.Hash, error) {
	op, err := BuildSeatLeaseTombstoneOp(in)
	if err != nil {
		return nil, oplog.Hash{}, err
	}
	return s.signAndAdvance(&op)
}

// SignSeatLeaseTombstoneAt builds and signs an EntitySeatLease Tombstone op for
// chain slot (lastSeq + 1, prevOpHash) without mutating the signer's cursor.
func (s *Signer) SignSeatLeaseTombstoneAt(in SeatLeaseTombstone, lastSeq uint64, prevOpHash oplog.Hash) (*oplog.Op, oplog.Hash, []byte, error) {
	op, err := BuildSeatLeaseTombstoneOp(in)
	if err != nil {
		return nil, oplog.Hash{}, nil, err
	}
	return s.signAt(&op, lastSeq, prevOpHash)
}

func (s *Signer) signAt(op *oplog.Op, lastSeq uint64, prevOpHash oplog.Hash) (*oplog.Op, oplog.Hash, []byte, error) {
	if (lastSeq == 0) != prevOpHash.IsZero() {
		return nil, oplog.Hash{}, nil, ErrInvalidChainHead
	}
	op.Seq = lastSeq + 1
	if lastSeq > 0 {
		op.PrevByAuthor = bytes.Clone(prevOpHash[:])
	} else {
		op.PrevByAuthor = nil
	}
	if err := s.delegated.SignOp(op); err != nil {
		return nil, oplog.Hash{}, nil, err
	}
	h, err := op.Hash()
	if err != nil {
		return nil, oplog.Hash{}, nil, err
	}
	raw, err := op.Encode()
	if err != nil {
		return nil, oplog.Hash{}, nil, err
	}
	return op, h, raw, nil
}

func (s *Signer) signAndAdvance(op *oplog.Op) (*oplog.Op, oplog.Hash, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	op.Seq = s.lastSeq + 1
	if s.lastSeq > 0 {
		op.PrevByAuthor = bytes.Clone(s.prevOpHash[:])
	} else {
		op.PrevByAuthor = nil
	}

	if err := s.delegated.SignOp(op); err != nil {
		return nil, oplog.Hash{}, err
	}
	h, err := op.Hash()
	if err != nil {
		return nil, oplog.Hash{}, err
	}
	s.lastSeq = op.Seq
	s.prevOpHash = h
	return op, h, nil
}

// BuildSeatLeasePutOp constructs an unsigned EntitySeatLease Put op validated
// against core/oplog field and identity invariants.
func BuildSeatLeasePutOp(in SeatLeasePut) (oplog.Op, error) {
	if err := validateSeatIdentity(in.ResourceID, in.SeatIdx, in.Epoch); err != nil {
		return oplog.Op{}, err
	}
	if in.Time == 0 {
		return oplog.Op{}, ErrInvalidTime
	}
	deps, err := validateDeps(in.Deps)
	if err != nil {
		return oplog.Op{}, err
	}

	if in.HolderKind == 0 {
		if len(in.HolderID) != 0 {
			return oplog.Op{}, fmt.Errorf("%w: holder_id requires holder_kind", ErrInvalidSeatLease)
		}
		if in.State != 0 && (in.State < oplog.SeatActive || in.State > oplog.SeatDraining) {
			return oplog.Op{}, fmt.Errorf("%w: state %d out of range 1..4", ErrInvalidSeatLease, in.State)
		}
	} else {
		if in.HolderKind != oplog.HolderDevice && in.HolderKind != oplog.HolderNode {
			return oplog.Op{}, fmt.Errorf("%w: invalid holder_kind %d", ErrInvalidSeatLease, in.HolderKind)
		}
		if len(in.HolderID) == 0 || len(in.HolderID) > nodeHolderIDLen {
			return oplog.Op{}, fmt.Errorf("%w: invalid holder_id length %d", ErrInvalidSeatLease, len(in.HolderID))
		}
		if in.HolderKind == oplog.HolderNode && len(in.HolderID) != nodeHolderIDLen {
			return oplog.Op{}, fmt.Errorf("%w: node holder_id must be 32 bytes", ErrInvalidSeatLease)
		}
		if in.State < oplog.SeatActive || in.State > oplog.SeatDraining {
			return oplog.Op{}, fmt.Errorf("%w: state %d required in 1..4 when holder is set", ErrInvalidSeatLease, in.State)
		}
		if in.HolderKind == oplog.HolderDevice && in.Slot > maxOplogInt {
			return oplog.Op{}, fmt.Errorf("%w: slot exceeds 2^63-1", ErrInvalidSeatLease)
		}
	}

	hasProfile := len(in.ProfileSealed) > 0
	hasSecretGen := in.SecretGen != nil
	if hasProfile != hasSecretGen {
		return oplog.Op{}, fmt.Errorf("%w: profile_sealed and secret_gen must be set together", ErrInvalidSeatLease)
	}
	if hasProfile && len(in.ProfileSealed) < minProfileLen {
		return oplog.Op{}, fmt.Errorf("%w: profile_sealed must be at least %d bytes", ErrInvalidSeatLease, minProfileLen)
	}
	if hasSecretGen && *in.SecretGen > maxOplogInt {
		return oplog.Op{}, fmt.Errorf("%w: secret_gen exceeds 2^63-1", ErrInvalidSeatLease)
	}
	if len(in.Beneficiary) != 0 && len(in.Beneficiary) != beneficiaryLen {
		return oplog.Op{}, fmt.Errorf("%w: beneficiary must be %d bytes", ErrInvalidSeatLease, beneficiaryLen)
	}
	if in.CooldownUntil != nil && *in.CooldownUntil > maxOplogInt {
		return oplog.Op{}, fmt.Errorf("%w: cooldown_until exceeds 2^63-1", ErrInvalidSeatLease)
	}
	if in.SourceGen != nil && *in.SourceGen > maxOplogInt {
		return oplog.Op{}, fmt.Errorf("%w: source_gen exceeds 2^63-1", ErrInvalidSeatLease)
	}
	if in.NotAfter != nil && *in.NotAfter > maxOplogInt {
		return oplog.Op{}, fmt.Errorf("%w: not_after exceeds 2^63-1", ErrInvalidSeatLease)
	}
	if in.LoanOfEpoch != nil && *in.LoanOfEpoch >= in.Epoch {
		return oplog.Op{}, fmt.Errorf("%w: loan_of_epoch must be less than epoch", ErrInvalidSeatLease)
	}

	fields := make(map[uint64]cbor.RawMessage, 12)
	set := func(k uint64, v any) error {
		raw, err := cbor.Marshal(v)
		if err != nil {
			return fmt.Errorf("%w: marshal field %d: %v", ErrInvalidSeatLease, k, err)
		}
		fields[k] = raw
		return nil
	}
	if err := set(oplog.SeatResource, bytes.Clone(in.ResourceID)); err != nil {
		return oplog.Op{}, err
	}
	if err := set(oplog.SeatIdx, in.SeatIdx); err != nil {
		return oplog.Op{}, err
	}
	if err := set(oplog.SeatEpoch, in.Epoch); err != nil {
		return oplog.Op{}, err
	}
	if in.HolderKind != 0 {
		if err := set(oplog.SeatHolderKind, in.HolderKind); err != nil {
			return oplog.Op{}, err
		}
		if err := set(oplog.SeatHolderID, bytes.Clone(in.HolderID)); err != nil {
			return oplog.Op{}, err
		}
		if in.HolderKind == oplog.HolderDevice {
			if err := set(oplog.SeatSlot, in.Slot); err != nil {
				return oplog.Op{}, err
			}
		}
	}
	if in.State != 0 {
		if err := set(oplog.SeatState, uint64(in.State)); err != nil {
			return oplog.Op{}, err
		}
	}
	if in.CooldownUntil != nil {
		if err := set(oplog.SeatCooldownUntil, *in.CooldownUntil); err != nil {
			return oplog.Op{}, err
		}
	}
	if hasProfile {
		if err := set(oplog.SeatProfileSealed, bytes.Clone(in.ProfileSealed)); err != nil {
			return oplog.Op{}, err
		}
		if err := set(oplog.SeatSecretGen, *in.SecretGen); err != nil {
			return oplog.Op{}, err
		}
	}
	if len(in.Beneficiary) != 0 {
		if err := set(oplog.SeatBeneficiary, bytes.Clone(in.Beneficiary)); err != nil {
			return oplog.Op{}, err
		}
	}
	if in.SourceGen != nil {
		if err := set(oplog.SeatSourceGen, *in.SourceGen); err != nil {
			return oplog.Op{}, err
		}
	}
	if in.NotAfter != nil {
		if err := set(oplog.SeatNotAfter, *in.NotAfter); err != nil {
			return oplog.Op{}, err
		}
	}
	if in.LoanOfEpoch != nil {
		if err := set(oplog.SeatLoanOfEpoch, *in.LoanOfEpoch); err != nil {
			return oplog.Op{}, err
		}
	}

	leaseID := oplog.SeatLeaseID(in.ResourceID, in.SeatIdx, in.Epoch)
	return oplog.Op{
		Version: 1,
		Time:    in.Time,
		Deps:    deps,
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntitySeatLease, ID: bytes.Clone(leaseID[:])},
			Action: oplog.ActionPut,
			Fields: fields,
		},
	}, nil
}

// BuildSeatLeaseTombstoneOp constructs an unsigned EntitySeatLease Tombstone
// op validated against core/oplog rules.
func BuildSeatLeaseTombstoneOp(in SeatLeaseTombstone) (oplog.Op, error) {
	if err := validateSeatIdentity(in.ResourceID, in.SeatIdx, in.Epoch); err != nil {
		return oplog.Op{}, err
	}
	if in.Time == 0 {
		return oplog.Op{}, ErrInvalidTime
	}
	deps, err := validateDeps(in.Deps)
	if err != nil {
		return oplog.Op{}, err
	}
	leaseID := oplog.SeatLeaseID(in.ResourceID, in.SeatIdx, in.Epoch)
	return oplog.Op{
		Version: 1,
		Time:    in.Time,
		Deps:    deps,
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntitySeatLease, ID: bytes.Clone(leaseID[:])},
			Action: oplog.ActionTombstone,
		},
	}, nil
}

func validateSeatIdentity(resourceID []byte, seatIdx, epoch uint64) error {
	if len(resourceID) != resourceIDLen {
		return fmt.Errorf("%w: resource_id must be %d bytes", ErrInvalidSeatLease, resourceIDLen)
	}
	if seatIdx > maxSeatIdx {
		return fmt.Errorf("%w: seat_idx %d exceeds %d", ErrInvalidSeatLease, seatIdx, maxSeatIdx)
	}
	if epoch > maxOplogInt {
		return fmt.Errorf("%w: epoch exceeds 2^63-1", ErrInvalidSeatLease)
	}
	return nil
}

func validateDeps(in []oplog.Hash) ([][]byte, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([][]byte, len(in))
	for i := range in {
		if i > 0 && bytes.Compare(in[i-1][:], in[i][:]) >= 0 {
			return nil, ErrInvalidDeps
		}
		out[i] = bytes.Clone(in[i][:])
	}
	return out, nil
}
