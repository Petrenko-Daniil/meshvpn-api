package controlplane

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/oplog"
)

const (
	maxEntityIDLen = 32
	groupIDLen     = 16
	creatorKeyLen  = 32
	idNonceLen     = 16
	boxKeyLen      = 32

	// UserStatusActive matches spec/oplog User field 2 for an active user.
	UserStatusActive uint64 = 1
	// UserStatusSuspended matches spec/oplog User field 2 for a suspended user.
	UserStatusSuspended uint64 = 2

	// DeviceKindAndroid matches spec/oplog Device field 3 for Android devices.
	DeviceKindAndroid uint64 = 1
	// DeviceKindWindows matches spec/oplog Device field 3 for Windows devices.
	DeviceKindWindows uint64 = 2
	// DeviceKindLinux matches spec/oplog Device field 3 for Linux devices.
	DeviceKindLinux uint64 = 3
	// DeviceKindOpenWrt matches spec/oplog Device field 3 for OpenWrt devices.
	DeviceKindOpenWrt uint64 = 4
)

var (
	// ErrInvalidUser indicates a User input violates core/oplog rules.
	ErrInvalidUser = errors.New("controlplane: invalid user")
	// ErrInvalidDevice indicates a Device input violates core/oplog rules.
	ErrInvalidDevice = errors.New("controlplane: invalid device")
)

// UserPut describes an EntityUser Put operation (scope users:write or users:create).
type UserPut struct {
	UserID      []byte
	DisplayName *string
	Status      uint64 // 0 = omitted, UserStatusActive (1), or UserStatusSuspended (2)
	CredGen     *uint64
	CredGrace   *uint64 // only valid when CredGen != nil
	SetGroups   bool
	Groups      [][]byte // 16-byte group IDs, strictly ascending
	SetTags     bool
	Tags        []string // tags matching [a-z0-9._:-]{1,64}, strictly ascending
	CreatorKey  []byte   // optional 32-byte key_id, paired with IDNonce
	IDNonce     []byte   // optional 16-byte nonce, paired with CreatorKey
	Deps        []oplog.Hash
	Time        uint64
}

// UserTombstone describes an EntityUser Tombstone operation (scope users:write).
type UserTombstone struct {
	UserID []byte
	Deps   []oplog.Hash
	Time   uint64
}

// DevicePut describes an EntityDevice Put operation (scope users:write or users:create).
type DevicePut struct {
	DeviceID   []byte
	UserID     []byte // optional on partial updates, 1..32 bytes
	BoxKey     []byte // optional 32-byte X25519 key; forbidden when Manual is true
	Kind       uint64 // 0 = omitted, else DeviceKind* (1..4)
	Label      *string
	Slot       *uint64
	SlotGen    *uint64
	Manual     *bool
	SlotGrace  *uint64 // only valid when SlotGen != nil
	CreatorKey []byte  // optional 32-byte key_id, paired with IDNonce
	IDNonce    []byte  // optional 16-byte nonce, paired with CreatorKey
	Deps       []oplog.Hash
	Time       uint64
}

// DeviceTombstone describes an EntityDevice Tombstone operation (scope users:write).
type DeviceTombstone struct {
	DeviceID []byte
	Deps     []oplog.Hash
	Time     uint64
}

// DeviceRevoke describes an EntityDevice Revoke operation (scope users:write, permanent).
type DeviceRevoke struct {
	DeviceID []byte
	Deps     []oplog.Hash
	Time     uint64
}

// SignUserPut builds, signs, and chains an EntityUser Put op.
func (s *Signer) SignUserPut(in UserPut) (*oplog.Op, oplog.Hash, error) {
	op, err := BuildUserPutOp(in)
	if err != nil {
		return nil, oplog.Hash{}, err
	}
	return s.signAndAdvance(&op)
}

// SignUserPutAt builds and signs an EntityUser Put op for chain slot
// (lastSeq + 1, prevOpHash) without mutating the signer's in-memory cursor.
func (s *Signer) SignUserPutAt(in UserPut, lastSeq uint64, prevOpHash oplog.Hash) (*oplog.Op, oplog.Hash, []byte, error) {
	op, err := BuildUserPutOp(in)
	if err != nil {
		return nil, oplog.Hash{}, nil, err
	}
	return s.signAt(&op, lastSeq, prevOpHash)
}

// SignUserTombstone builds, signs, and chains an EntityUser Tombstone op.
func (s *Signer) SignUserTombstone(in UserTombstone) (*oplog.Op, oplog.Hash, error) {
	op, err := BuildUserTombstoneOp(in)
	if err != nil {
		return nil, oplog.Hash{}, err
	}
	return s.signAndAdvance(&op)
}

// SignUserTombstoneAt builds and signs an EntityUser Tombstone op for chain slot
// (lastSeq + 1, prevOpHash) without mutating the signer's cursor.
func (s *Signer) SignUserTombstoneAt(in UserTombstone, lastSeq uint64, prevOpHash oplog.Hash) (*oplog.Op, oplog.Hash, []byte, error) {
	op, err := BuildUserTombstoneOp(in)
	if err != nil {
		return nil, oplog.Hash{}, nil, err
	}
	return s.signAt(&op, lastSeq, prevOpHash)
}

// SignDevicePut builds, signs, and chains an EntityDevice Put op.
func (s *Signer) SignDevicePut(in DevicePut) (*oplog.Op, oplog.Hash, error) {
	op, err := BuildDevicePutOp(in)
	if err != nil {
		return nil, oplog.Hash{}, err
	}
	return s.signAndAdvance(&op)
}

// SignDevicePutAt builds and signs an EntityDevice Put op for chain slot
// (lastSeq + 1, prevOpHash) without mutating the signer's cursor.
func (s *Signer) SignDevicePutAt(in DevicePut, lastSeq uint64, prevOpHash oplog.Hash) (*oplog.Op, oplog.Hash, []byte, error) {
	op, err := BuildDevicePutOp(in)
	if err != nil {
		return nil, oplog.Hash{}, nil, err
	}
	return s.signAt(&op, lastSeq, prevOpHash)
}

// SignDeviceTombstone builds, signs, and chains an EntityDevice Tombstone op.
func (s *Signer) SignDeviceTombstone(in DeviceTombstone) (*oplog.Op, oplog.Hash, error) {
	op, err := BuildDeviceTombstoneOp(in)
	if err != nil {
		return nil, oplog.Hash{}, err
	}
	return s.signAndAdvance(&op)
}

// SignDeviceTombstoneAt builds and signs an EntityDevice Tombstone op for chain slot
// (lastSeq + 1, prevOpHash) without mutating the signer's cursor.
func (s *Signer) SignDeviceTombstoneAt(in DeviceTombstone, lastSeq uint64, prevOpHash oplog.Hash) (*oplog.Op, oplog.Hash, []byte, error) {
	op, err := BuildDeviceTombstoneOp(in)
	if err != nil {
		return nil, oplog.Hash{}, nil, err
	}
	return s.signAt(&op, lastSeq, prevOpHash)
}

// SignDeviceRevoke builds, signs, and chains an EntityDevice Revoke op.
func (s *Signer) SignDeviceRevoke(in DeviceRevoke) (*oplog.Op, oplog.Hash, error) {
	op, err := BuildDeviceRevokeOp(in)
	if err != nil {
		return nil, oplog.Hash{}, err
	}
	return s.signAndAdvance(&op)
}

// SignDeviceRevokeAt builds and signs an EntityDevice Revoke op for chain slot
// (lastSeq + 1, prevOpHash) without mutating the signer's cursor.
func (s *Signer) SignDeviceRevokeAt(in DeviceRevoke, lastSeq uint64, prevOpHash oplog.Hash) (*oplog.Op, oplog.Hash, []byte, error) {
	op, err := BuildDeviceRevokeOp(in)
	if err != nil {
		return nil, oplog.Hash{}, nil, err
	}
	return s.signAt(&op, lastSeq, prevOpHash)
}

// BuildUserPutOp constructs an unsigned EntityUser Put op validated against
// core/oplog field and creator-id invariants.
func BuildUserPutOp(in UserPut) (oplog.Op, error) {
	if len(in.UserID) == 0 || len(in.UserID) > maxEntityIDLen {
		return oplog.Op{}, fmt.Errorf("%w: user_id must be 1..%d bytes", ErrInvalidUser, maxEntityIDLen)
	}
	if in.Time == 0 {
		return oplog.Op{}, ErrInvalidTime
	}
	deps, err := validateDeps(in.Deps)
	if err != nil {
		return oplog.Op{}, err
	}
	if in.Status != 0 && in.Status != UserStatusActive && in.Status != UserStatusSuspended {
		return oplog.Op{}, fmt.Errorf("%w: status %d must be 1 (active) or 2 (suspended)", ErrInvalidUser, in.Status)
	}
	if in.CredGen != nil && *in.CredGen > maxOplogInt {
		return oplog.Op{}, fmt.Errorf("%w: cred_gen exceeds 2^63-1", ErrInvalidUser)
	}
	if in.CredGrace != nil {
		if in.CredGen == nil {
			return oplog.Op{}, fmt.Errorf("%w: cred_grace requires cred_gen", ErrInvalidUser)
		}
		if *in.CredGrace > maxOplogInt {
			return oplog.Op{}, fmt.Errorf("%w: cred_grace exceeds 2^63-1", ErrInvalidUser)
		}
	}
	if in.SetGroups {
		if err := validateGroupIDs(in.Groups); err != nil {
			return oplog.Op{}, fmt.Errorf("%w: %w", ErrInvalidUser, err)
		}
	}
	if in.SetTags {
		if err := validateTags(in.Tags); err != nil {
			return oplog.Op{}, fmt.Errorf("%w: %w", ErrInvalidUser, err)
		}
	}
	if err := validateCreatorPair(oplog.LabelUserID, in.UserID, in.CreatorKey, in.IDNonce, ErrInvalidUser); err != nil {
		return oplog.Op{}, err
	}

	fields := make(map[uint64]cbor.RawMessage, 8)
	set := func(k uint64, v any) error {
		raw, err := cbor.Marshal(v)
		if err != nil {
			return fmt.Errorf("%w: marshal field %d: %w", ErrInvalidUser, k, err)
		}
		fields[k] = raw
		return nil
	}
	if in.DisplayName != nil {
		if err := set(oplog.UserDisplayName, *in.DisplayName); err != nil {
			return oplog.Op{}, err
		}
	}
	if in.Status != 0 {
		if err := set(oplog.UserStatus, in.Status); err != nil {
			return oplog.Op{}, err
		}
	}
	if in.CredGen != nil {
		if err := set(oplog.UserCredGen, *in.CredGen); err != nil {
			return oplog.Op{}, err
		}
	}
	if in.CredGrace != nil {
		if err := set(oplog.UserCredGrace, *in.CredGrace); err != nil {
			return oplog.Op{}, err
		}
	}
	if in.SetGroups {
		cloned := make([][]byte, len(in.Groups))
		for i, g := range in.Groups {
			cloned[i] = bytes.Clone(g)
		}
		if err := set(oplog.UserGroups, cloned); err != nil {
			return oplog.Op{}, err
		}
	}
	if in.SetTags {
		tags := in.Tags
		if tags == nil {
			tags = []string{}
		}
		if err := set(oplog.UserTags, tags); err != nil {
			return oplog.Op{}, err
		}
	}
	if len(in.CreatorKey) > 0 {
		if err := set(oplog.UserCreatorKey, bytes.Clone(in.CreatorKey)); err != nil {
			return oplog.Op{}, err
		}
		if err := set(oplog.UserIDNonce, bytes.Clone(in.IDNonce)); err != nil {
			return oplog.Op{}, err
		}
	}
	if len(fields) == 0 {
		return oplog.Op{}, fmt.Errorf("%w: put requires at least one field", ErrInvalidUser)
	}

	return oplog.Op{
		Version: 1,
		Time:    in.Time,
		Deps:    deps,
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: bytes.Clone(in.UserID)},
			Action: oplog.ActionPut,
			Fields: fields,
		},
	}, nil
}

// BuildUserTombstoneOp constructs an unsigned EntityUser Tombstone op.
func BuildUserTombstoneOp(in UserTombstone) (oplog.Op, error) {
	if len(in.UserID) == 0 || len(in.UserID) > maxEntityIDLen {
		return oplog.Op{}, fmt.Errorf("%w: user_id must be 1..%d bytes", ErrInvalidUser, maxEntityIDLen)
	}
	if in.Time == 0 {
		return oplog.Op{}, ErrInvalidTime
	}
	deps, err := validateDeps(in.Deps)
	if err != nil {
		return oplog.Op{}, err
	}
	return oplog.Op{
		Version: 1,
		Time:    in.Time,
		Deps:    deps,
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: bytes.Clone(in.UserID)},
			Action: oplog.ActionTombstone,
		},
	}, nil
}

// BuildDevicePutOp constructs an unsigned EntityDevice Put op validated against
// core/oplog field and creator-id invariants.
func BuildDevicePutOp(in DevicePut) (oplog.Op, error) {
	if len(in.DeviceID) == 0 || len(in.DeviceID) > maxEntityIDLen {
		return oplog.Op{}, fmt.Errorf("%w: device_id must be 1..%d bytes", ErrInvalidDevice, maxEntityIDLen)
	}
	if in.Time == 0 {
		return oplog.Op{}, ErrInvalidTime
	}
	deps, err := validateDeps(in.Deps)
	if err != nil {
		return oplog.Op{}, err
	}
	if len(in.UserID) > maxEntityIDLen {
		return oplog.Op{}, fmt.Errorf("%w: user_id must be 1..%d bytes", ErrInvalidDevice, maxEntityIDLen)
	}
	if len(in.BoxKey) != 0 && len(in.BoxKey) != boxKeyLen {
		return oplog.Op{}, fmt.Errorf("%w: box_key must be %d bytes", ErrInvalidDevice, boxKeyLen)
	}
	if in.Manual != nil && *in.Manual && len(in.BoxKey) != 0 {
		return oplog.Op{}, fmt.Errorf("%w: box_key must be omitted when manual is true", ErrInvalidDevice)
	}
	if in.Kind != 0 && (in.Kind < DeviceKindAndroid || in.Kind > DeviceKindOpenWrt) {
		return oplog.Op{}, fmt.Errorf("%w: kind %d out of range 1..4", ErrInvalidDevice, in.Kind)
	}
	if in.Slot != nil && *in.Slot > maxOplogInt {
		return oplog.Op{}, fmt.Errorf("%w: slot exceeds 2^63-1", ErrInvalidDevice)
	}
	if in.SlotGen != nil && *in.SlotGen > maxOplogInt {
		return oplog.Op{}, fmt.Errorf("%w: slot_gen exceeds 2^63-1", ErrInvalidDevice)
	}
	if in.SlotGrace != nil {
		if in.SlotGen == nil {
			return oplog.Op{}, fmt.Errorf("%w: slot_grace requires slot_gen", ErrInvalidDevice)
		}
		if *in.SlotGrace > maxOplogInt {
			return oplog.Op{}, fmt.Errorf("%w: slot_grace exceeds 2^63-1", ErrInvalidDevice)
		}
	}
	if err := validateCreatorPair(oplog.LabelDeviceID, in.DeviceID, in.CreatorKey, in.IDNonce, ErrInvalidDevice); err != nil {
		return oplog.Op{}, err
	}

	fields := make(map[uint64]cbor.RawMessage, 10)
	set := func(k uint64, v any) error {
		raw, err := cbor.Marshal(v)
		if err != nil {
			return fmt.Errorf("%w: marshal field %d: %w", ErrInvalidDevice, k, err)
		}
		fields[k] = raw
		return nil
	}
	if len(in.UserID) > 0 {
		if err := set(oplog.DeviceUser, bytes.Clone(in.UserID)); err != nil {
			return oplog.Op{}, err
		}
	}
	if len(in.BoxKey) > 0 {
		if err := set(oplog.DeviceBoxKey, bytes.Clone(in.BoxKey)); err != nil {
			return oplog.Op{}, err
		}
	}
	if in.Kind != 0 {
		if err := set(oplog.DeviceKind, in.Kind); err != nil {
			return oplog.Op{}, err
		}
	}
	if in.Label != nil {
		if err := set(oplog.DeviceLabel, *in.Label); err != nil {
			return oplog.Op{}, err
		}
	}
	if in.Slot != nil {
		if err := set(oplog.DeviceSlot, *in.Slot); err != nil {
			return oplog.Op{}, err
		}
	}
	if in.SlotGen != nil {
		if err := set(oplog.DeviceSlotGen, *in.SlotGen); err != nil {
			return oplog.Op{}, err
		}
	}
	if in.Manual != nil {
		if err := set(oplog.DeviceManual, *in.Manual); err != nil {
			return oplog.Op{}, err
		}
	}
	if in.SlotGrace != nil {
		if err := set(oplog.DeviceSlotGrace, *in.SlotGrace); err != nil {
			return oplog.Op{}, err
		}
	}
	if len(in.CreatorKey) > 0 {
		if err := set(oplog.DeviceCreatorKey, bytes.Clone(in.CreatorKey)); err != nil {
			return oplog.Op{}, err
		}
		if err := set(oplog.DeviceIDNonce, bytes.Clone(in.IDNonce)); err != nil {
			return oplog.Op{}, err
		}
	}
	if len(fields) == 0 {
		return oplog.Op{}, fmt.Errorf("%w: put requires at least one field", ErrInvalidDevice)
	}

	return oplog.Op{
		Version: 1,
		Time:    in.Time,
		Deps:    deps,
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityDevice, ID: bytes.Clone(in.DeviceID)},
			Action: oplog.ActionPut,
			Fields: fields,
		},
	}, nil
}

// BuildDeviceTombstoneOp constructs an unsigned EntityDevice Tombstone op.
func BuildDeviceTombstoneOp(in DeviceTombstone) (oplog.Op, error) {
	if len(in.DeviceID) == 0 || len(in.DeviceID) > maxEntityIDLen {
		return oplog.Op{}, fmt.Errorf("%w: device_id must be 1..%d bytes", ErrInvalidDevice, maxEntityIDLen)
	}
	if in.Time == 0 {
		return oplog.Op{}, ErrInvalidTime
	}
	deps, err := validateDeps(in.Deps)
	if err != nil {
		return oplog.Op{}, err
	}
	return oplog.Op{
		Version: 1,
		Time:    in.Time,
		Deps:    deps,
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityDevice, ID: bytes.Clone(in.DeviceID)},
			Action: oplog.ActionTombstone,
		},
	}, nil
}

// BuildDeviceRevokeOp constructs an unsigned EntityDevice Revoke op (permanent).
func BuildDeviceRevokeOp(in DeviceRevoke) (oplog.Op, error) {
	if len(in.DeviceID) == 0 || len(in.DeviceID) > maxEntityIDLen {
		return oplog.Op{}, fmt.Errorf("%w: device_id must be 1..%d bytes", ErrInvalidDevice, maxEntityIDLen)
	}
	if in.Time == 0 {
		return oplog.Op{}, ErrInvalidTime
	}
	deps, err := validateDeps(in.Deps)
	if err != nil {
		return oplog.Op{}, err
	}
	return oplog.Op{
		Version: 1,
		Time:    in.Time,
		Deps:    deps,
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: oplog.EntityDevice, ID: bytes.Clone(in.DeviceID)},
			Action: oplog.ActionRevoke,
		},
	}, nil
}

func validateCreatorPair(label string, entityID, creatorKey, idNonce []byte, baseErr error) error {
	hasKey := len(creatorKey) > 0
	hasNonce := len(idNonce) > 0
	if hasKey != hasNonce {
		return fmt.Errorf("%w: creator_key and id_nonce must be set together", baseErr)
	}
	if !hasKey {
		return nil
	}
	if len(creatorKey) != creatorKeyLen {
		return fmt.Errorf("%w: creator_key must be %d bytes", baseErr, creatorKeyLen)
	}
	if len(idNonce) != idNonceLen {
		return fmt.Errorf("%w: id_nonce must be %d bytes", baseErr, idNonceLen)
	}
	want := oplog.CreatorID(label, creatorKey, idNonce)
	if !bytes.Equal(entityID, want) {
		return fmt.Errorf("%w: entity_id does not match creator derivation", baseErr)
	}
	return nil
}

func validateGroupIDs(groups [][]byte) error {
	for i, g := range groups {
		if len(g) != groupIDLen {
			return fmt.Errorf("group id must be %d bytes", groupIDLen)
		}
		if i > 0 && bytes.Compare(groups[i-1], g) >= 0 {
			return errors.New("groups must be strictly ascending without duplicates")
		}
	}
	return nil
}

func validateTags(tags []string) error {
	for i, tag := range tags {
		if !isValidOplogTag(tag) {
			return fmt.Errorf("invalid tag %q", tag)
		}
		if i > 0 && tags[i-1] >= tag {
			return errors.New("tags must be strictly ascending without duplicates")
		}
	}
	return nil
}

// isValidOplogTag mirrors spec/oplog §5.3: [a-z0-9._:-]{1,64}.
func isValidOplogTag(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || strings.IndexByte("._:-", c) >= 0 {
			continue
		}
		return false
	}
	return true
}
