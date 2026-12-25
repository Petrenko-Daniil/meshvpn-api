package users

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	gosync "sync"
	"time"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/audit"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/signing"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

const (
	maxEntityIDLen   = 32
	groupIDLen       = 16
	boxKeyLen        = 32
	idNonceLen       = 16
	maxNameBytes     = 255
	usersWriteScope  = "users:write"
	usersCreateScope = "users:create"

	// DefaultReservationStaleAfter is the age after which a non-ambiguous
	// pending mutation reservation is treated as stale during lazy conflict
	// and periodic reconciliation.
	DefaultReservationStaleAfter = 30 * time.Second

	maxReserveAttempts = 4
)

// DeviceSlotReservation holds an atomically allocated per-user device slot
// while the EntityDevice Put op is being submitted to an authority.
type DeviceSlotReservation struct {
	DeviceID   string
	UserID     string
	Slot       uint64
	ReservedAt int64
}

// UserMutationReservation holds an atomically acquired per-user mutation lock
// and the authoritative user snapshot while an EntityUser Put or Tombstone op
// is being submitted and persisted.
type UserMutationReservation struct {
	ID               int64
	User             User
	Action           string
	ExpectedOpHash   string
	ExpectedOpTime   uint64
	PendingOpTime    uint64
	PendingAuthorKey string
	ReservedAt       int64
}

// DeviceMutationReservation holds an atomically acquired per-device mutation
// lock and the authoritative device snapshot while an EntityDevice Revoke or
// Tombstone op is being submitted and persisted.
type DeviceMutationReservation struct {
	ID               int64
	Device           Device
	Action           string
	ExpectedOpHash   string
	ExpectedOpTime   uint64
	PendingOpTime    uint64
	PendingAuthorKey string
	ReservedAt       int64
}

// Store persists read views and durable reservations for network users and devices.
type Store interface {
	ListUsers(ctx context.Context, networkID, statusFilter string) ([]User, error)
	GetUser(ctx context.Context, networkID, userID string) (User, error)
	SaveUser(ctx context.Context, networkID string, user User) error
	ReserveUserMutation(ctx context.Context, networkID, userID string, in ReserveMutationInput) (UserMutationReservation, error)
	CommitUserUpdate(ctx context.Context, networkID string, resv UserMutationReservation, user User) error
	CommitUserRevoke(ctx context.Context, networkID string, resv UserMutationReservation, opHash string, opTime uint64, updatedAt int64) error
	ReleaseUserMutationReservation(ctx context.Context, networkID, userID string, reservationID int64) error
	UpdateUser(ctx context.Context, networkID, expectedOpHash string, user User) error
	MarkUserRevoked(ctx context.Context, networkID, userID, expectedOpHash, opHash string, opTime uint64, updatedAt int64) error

	ListDevices(ctx context.Context, networkID, userID string) ([]Device, error)
	GetDevice(ctx context.Context, networkID, deviceID string) (Device, error)
	ReserveDeviceSlot(ctx context.Context, networkID, userID, deviceID string, reservedAt int64) (DeviceSlotReservation, error)
	CommitDeviceSlot(ctx context.Context, networkID string, dev Device) error
	ReleaseDeviceSlotReservation(ctx context.Context, networkID, deviceID string) error
	ReserveDeviceMutation(ctx context.Context, networkID, deviceID string, in ReserveMutationInput) (DeviceMutationReservation, error)
	CommitDeviceRevoke(ctx context.Context, networkID string, resv DeviceMutationReservation, opHash string, opTime uint64, updatedAt int64) error
	ReleaseDeviceMutationReservation(ctx context.Context, networkID, deviceID string, reservationID int64) error
	MarkDeviceRevoked(ctx context.Context, networkID, deviceID, expectedOpHash, opHash string, opTime uint64, updatedAt int64) error

	RecordMutationPendingOp(ctx context.Context, networkID string, reservationID int64, pending PendingMutationOp) error
	MarkMutationReservationAmbiguous(ctx context.Context, networkID string, reservationID int64, opHash string, updatedAt int64) error
	GetMutationReservation(ctx context.Context, networkID, entityType, entityID string) (MutationReservation, error)
	ListMutationReservations(ctx context.Context) ([]MutationReservation, error)
}

// AuditStore appends immutable audit records.
type AuditStore interface {
	AppendAudit(ctx context.Context, entry audit.Entry) error
}

// Submitter signs and durably submits EntityUser and EntityDevice operations
// via a delegated key (implemented by *controlplane.Submitter).
type Submitter interface {
	KeyID() chain.KeyID
	KeyDef() chain.KeyDef
	SubmitUserPut(ctx context.Context, in controlplane.UserPut) (*sync.SubmitOpResponse, oplog.Hash, error)
	SubmitUserTombstone(ctx context.Context, in controlplane.UserTombstone) (*sync.SubmitOpResponse, oplog.Hash, error)
	SubmitDevicePut(ctx context.Context, in controlplane.DevicePut) (*sync.SubmitOpResponse, oplog.Hash, error)
	SubmitDeviceTombstone(ctx context.Context, in controlplane.DeviceTombstone) (*sync.SubmitOpResponse, oplog.Hash, error)
	SubmitDeviceRevoke(ctx context.Context, in controlplane.DeviceRevoke) (*sync.SubmitOpResponse, oplog.Hash, error)
	LookupOp(ctx context.Context, q controlplane.OpLookupQuery) (controlplane.OpLookupResult, error)
}

// SubmitterResolver returns the delegated user/device Submitter for networkID.
type SubmitterResolver func(ctx context.Context, networkID string) (Submitter, error)

// Service implements authorized user and device reads and delegated oplog
// mutations with immutable audit logging.
type Service struct {
	store      Store
	auditor    AuditStore
	resolver   SubmitterResolver
	policy     *authz.Policy
	clock      domain.Clock
	rng        io.Reader
	staleAfter time.Duration

	hlcMu   gosync.Mutex
	lastHLC uint64

	inFlightMu gosync.Mutex
	inFlight   map[int64]struct{}
}

// NewService constructs a users Service. resolver may be nil; read endpoints
// continue to work while mutations fail closed with domain.ErrUnavailable.
func NewService(
	store Store,
	auditor AuditStore,
	resolver SubmitterResolver,
	policy *authz.Policy,
	clock domain.Clock,
	rng io.Reader,
) *Service {
	if clock == nil {
		clock = domain.SystemClock{}
	}
	if rng == nil {
		rng = rand.Reader
	}
	return &Service{
		store:      store,
		auditor:    auditor,
		resolver:   resolver,
		policy:     policy,
		clock:      clock,
		rng:        rng,
		staleAfter: DefaultReservationStaleAfter,
		inFlight:   make(map[int64]struct{}),
	}
}

// SetReservationStaleAfter overrides the staleness threshold for pending
// reservations during lazy conflict and periodic reconciliation.
func (s *Service) SetReservationStaleAfter(d time.Duration) {
	if d > 0 {
		s.staleAfter = d
	}
}

// ReconcileStartup reconciles all persisted mutation reservations on startup.
// Accepted ops are committed to the DB, unaccepted ops not actively in flight
// on this instance are released, and reservations whose authority is
// unreachable are preserved intact and reported in Deferred and Errors.
func (s *Service) ReconcileStartup(ctx context.Context) ReconcileReport {
	return s.reconcileAll(ctx, true)
}

// ReconcileStaleReservations reconciles persisted mutation reservations that
// have either been accepted by their authority, marked ambiguous, or exceeded
// the staleness threshold. Live fresh pending reservations not yet on the
// authority are left intact.
func (s *Service) ReconcileStaleReservations(ctx context.Context) ReconcileReport {
	return s.reconcileAll(ctx, false)
}

func (s *Service) reconcileAll(ctx context.Context, forceReleaseOnNotFound bool) ReconcileReport {
	var report ReconcileReport
	resvs, err := s.store.ListMutationReservations(ctx)
	if err != nil {
		report.Errors = append(report.Errors, err)
		return report
	}
	for _, resv := range resvs {
		if s.isInFlight(resv.ID) {
			continue
		}
		report.Checked++
		submitter, err := s.resolveSubmitter(ctx, resv.NetworkID)
		if err != nil {
			report.Deferred++
			report.Errors = append(report.Errors, fmt.Errorf("reconcile %s %s: %w", resv.EntityType, resv.EntityID, err))
			continue
		}
		outcome, err := s.reconcileOneReservation(ctx, resv, submitter, forceReleaseOnNotFound)
		if err != nil {
			report.Deferred++
			report.Errors = append(report.Errors, err)
			continue
		}
		switch outcome {
		case reconcileCommitted:
			report.Committed++
		case reconcileReleased:
			report.Released++
		default:
			report.Deferred++
		}
	}
	return report
}

// ListUsers returns users in networkID, optionally filtered by status.
func (s *Service) ListUsers(ctx context.Context, sub *authz.Subject, networkID, statusFilter string) (UserListResponse, error) {
	if err := s.policy.AuthorizeNetwork(sub, networkID, authz.PermUsersRead); err != nil {
		return UserListResponse{}, err
	}
	if statusFilter != "" && statusFilter != UserStatusActive && statusFilter != UserStatusSuspended {
		return UserListResponse{}, &domain.ValidationError{Field: "status", Message: "status must be active or suspended"}
	}
	items, err := s.store.ListUsers(ctx, networkID, statusFilter)
	if err != nil {
		return UserListResponse{}, err
	}
	if items == nil {
		items = []User{}
	}
	var newest int64
	for i := range items {
		if items[i].Groups == nil {
			items[i].Groups = []string{}
		}
		if items[i].Tags == nil {
			items[i].Tags = []string{}
		}
		if items[i].UpdatedAt > newest {
			newest = items[i].UpdatedAt
		}
	}
	return UserListResponse{Items: items, UpdatedAt: newest}, nil
}

// GetUser returns a single user in networkID.
func (s *Service) GetUser(ctx context.Context, sub *authz.Subject, networkID, userID string) (User, error) {
	if err := s.policy.AuthorizeNetwork(sub, networkID, authz.PermUsersRead); err != nil {
		return User{}, err
	}
	if _, err := decodeLowerHex(userID, 1, maxEntityIDLen, "userId"); err != nil {
		return User{}, err
	}
	u, err := s.store.GetUser(ctx, networkID, userID)
	if err != nil {
		return User{}, err
	}
	if u.Groups == nil {
		u.Groups = []string{}
	}
	if u.Tags == nil {
		u.Tags = []string{}
	}
	return u, nil
}

// CreateUser validates in, signs and submits a creator-derived EntityUser Put
// op via the delegated signer, persists the user view, and records an audit row.
func (s *Service) CreateUser(ctx context.Context, sub *authz.Subject, networkID string, in CreateUserInput, remoteIP string) (User, error) {
	if err := s.policy.AuthorizeNetwork(sub, networkID, authz.PermUsersCreate); err != nil {
		return User{}, err
	}
	displayName, statusStr, statusCode, groupBytes, groupHexes, tags, err := validateCreateUserInput(in)
	if err != nil {
		return User{}, err
	}
	submitter, err := s.resolveSubmitter(ctx, networkID)
	if err != nil {
		return User{}, err
	}
	kd := submitter.KeyDef()
	if !kd.HasScope(usersWriteScope) && !kd.HasScope(usersCreateScope) {
		return User{}, fmt.Errorf("%w: %w", domain.ErrUnavailable, signing.ErrMissingScope)
	}

	nonce := make([]byte, idNonceLen)
	if _, err := io.ReadFull(s.rng, nonce); err != nil {
		return User{}, err
	}
	kid := submitter.KeyID()
	userIDBytes := oplog.CreatorID(oplog.LabelUserID, kid[:], nonce)
	userIDHex := hex.EncodeToString(userIDBytes)
	creatorKeyHex := hex.EncodeToString(kid[:])
	nonceHex := hex.EncodeToString(nonce)

	now := s.clock.NowUTC(ctx)
	opTime := s.nextHLCAfter(now, 0)
	var credGen uint64
	put := controlplane.UserPut{
		UserID:      userIDBytes,
		DisplayName: &displayName,
		Status:      statusCode,
		CredGen:     &credGen,
		CreatorKey:  kid[:],
		IDNonce:     nonce,
		Time:        opTime,
	}
	if len(groupBytes) > 0 {
		put.SetGroups = true
		put.Groups = groupBytes
	}
	if len(tags) > 0 {
		put.SetTags = true
		put.Tags = tags
	}

	resp, opHash, err := submitter.SubmitUserPut(ctx, put)
	if err != nil {
		_ = s.appendAudit(ctx, sub, networkID, "user.created", audit.OutcomeFailure, "user", userIDHex, remoteIP, map[string]any{
			"user_id": userIDHex,
			"status":  statusStr,
		})
		return User{}, mapSubmitError(err)
	}
	if resp == nil {
		return User{}, fmt.Errorf("%w: empty submit response", domain.ErrUnavailable)
	}
	if resp.Status == sync.SubmitRejected {
		_ = s.appendAudit(ctx, sub, networkID, "user.created", audit.OutcomeFailure, "user", userIDHex, remoteIP, map[string]any{
			"user_id": userIDHex,
			"status":  statusStr,
			"reason":  resp.Reason,
		})
		return User{}, fmt.Errorf("%w: authority rejected user create", domain.ErrConflict)
	}

	opHashHex := hex.EncodeToString(opHash[:])
	user := User{
		ID:           userIDHex,
		DisplayName:  displayName,
		Status:       statusStr,
		CredGen:      0,
		Groups:       groupHexes,
		Tags:         tags,
		Revoked:      false,
		UpdatedAt:    now.UnixMilli(),
		CreatorKey:   creatorKeyHex,
		IDNonce:      nonceHex,
		CreateOpHash: opHashHex,
		OpHash:       opHashHex,
		OpTime:       opTime,
	}
	if err := s.store.SaveUser(ctx, networkID, user); err != nil {
		return User{}, err
	}
	if err := s.appendAudit(ctx, sub, networkID, "user.created", audit.OutcomeSuccess, "user", userIDHex, remoteIP, map[string]any{
		"user_id":       userIDHex,
		"status":        statusStr,
		"submit_status": resp.Status,
	}); err != nil {
		return User{}, err
	}
	return user, nil
}

// UpdateUser updates, suspends, activates, or rotates credentials for userID.
// With a users:create-only service key, amendments are restricted to users
// created by that same key (ADR-0041 addendum); with a delegated admin
// users:write key, any active user may be amended.
func (s *Service) UpdateUser(ctx context.Context, sub *authz.Subject, networkID, userID string, in UpdateUserInput, remoteIP string) (User, error) {
	if err := s.policy.AuthorizeNetwork(sub, networkID, authz.PermUsersUpdate); err != nil {
		return User{}, err
	}
	userIDBytes, err := decodeLowerHex(userID, 1, maxEntityIDLen, "userId")
	if err != nil {
		return User{}, err
	}
	parsed, err := validateUpdateUserInput(in)
	if err != nil {
		return User{}, err
	}
	// Unknown users answer 404 even if the signer is unavailable.
	existing, err := s.store.GetUser(ctx, networkID, userID)
	if err != nil {
		return User{}, err
	}
	if existing.Revoked {
		return User{}, domain.ErrConflict
	}

	submitter, err := s.resolveSubmitter(ctx, networkID)
	if err != nil {
		return User{}, err
	}
	kd := submitter.KeyDef()
	kid := submitter.KeyID()
	kidHex := hex.EncodeToString(kid[:])

	hasWrite := kd.HasScope(usersWriteScope)
	hasCreate := kd.HasScope(usersCreateScope)
	if !hasWrite && !hasCreate {
		return User{}, fmt.Errorf("%w: %w", domain.ErrUnavailable, signing.ErrMissingScope)
	}

	if !hasWrite {
		// users:create can only re-Put users created by this exact key (ADR-0041 addendum).
		if _, _, _, err := resolveCreateScopedUserMeta(existing, kid, kidHex); err != nil {
			return User{}, err
		}
	}

	now := s.clock.NowUTC(ctx)
	nowMs := now.UnixMilli()
	resv, err := s.reserveUserMutationWithReconcile(ctx, networkID, userID, MutationActionUpdate, existing, submitter, kidHex, now, false)
	if err != nil {
		return User{}, err
	}
	unmark := s.markInFlight(resv.ID)
	defer unmark()

	existing = resv.User
	if existing.Revoked {
		_ = s.store.ReleaseUserMutationReservation(ctx, networkID, userID, resv.ID)
		return User{}, domain.ErrConflict
	}

	var creatorKeyBytes, nonceBytes []byte
	var deps []oplog.Hash
	if !hasWrite {
		creatorKeyBytes, nonceBytes, deps, err = resolveCreateScopedUserMeta(existing, kid, kidHex)
		if err != nil {
			_ = s.store.ReleaseUserMutationReservation(ctx, networkID, userID, resv.ID)
			return User{}, err
		}
	}

	updated := existing
	if updated.Groups == nil {
		updated.Groups = []string{}
	}
	if updated.Tags == nil {
		updated.Tags = []string{}
	}

	opTime := resv.PendingOpTime
	if opTime == 0 {
		opTime = s.nextHLCAfter(now, minEntityHLC(existing.OpTime, existing.UpdatedAt))
	} else {
		s.advanceHLC(opTime)
	}
	put := controlplane.UserPut{
		UserID:     userIDBytes,
		CreatorKey: creatorKeyBytes,
		IDNonce:    nonceBytes,
		Deps:       deps,
		Time:       opTime,
	}
	if parsed.displayName != nil {
		put.DisplayName = parsed.displayName
		updated.DisplayName = *parsed.displayName
	}
	if parsed.statusStr != "" {
		put.Status = parsed.statusCode
		updated.Status = parsed.statusStr
	}
	if parsed.bumpCredGen {
		if existing.CredGen >= math.MaxInt64 {
			_ = s.store.ReleaseUserMutationReservation(ctx, networkID, userID, resv.ID)
			return User{}, domain.ErrConflict
		}
		nextGen := existing.CredGen + 1
		put.CredGen = &nextGen
		updated.CredGen = nextGen
		if parsed.credGrace != nil {
			put.CredGrace = parsed.credGrace
			v := int64(*parsed.credGrace)
			updated.CredGraceSec = &v
		} else {
			updated.CredGraceSec = nil
		}
	}
	if parsed.setGroups {
		put.SetGroups = true
		put.Groups = parsed.groupBytes
		updated.Groups = parsed.groupHexes
	}
	if parsed.setTags {
		put.SetTags = true
		put.Tags = parsed.tags
		updated.Tags = parsed.tags
	}

	action := "user.updated"
	if parsed.statusStr == UserStatusSuspended && existing.Status != UserStatusSuspended {
		action = "user.suspended"
	} else if parsed.statusStr == UserStatusActive && existing.Status != UserStatusActive {
		action = "user.activated"
	}

	// Persist op identity and target state onto the reservation BEFORE submit so
	// crash/conflict reconciliation can commit or release deterministically.
	pendingState := pendingUserUpdateFromUser(updated)
	if err := s.store.RecordMutationPendingOp(ctx, networkID, resv.ID, PendingMutationOp{
		OpTime:    opTime,
		AuthorKey: kidHex,
		UpdatedAt: nowMs,
		UserState: &pendingState,
	}); err != nil {
		if !errors.Is(err, domain.ErrConflict) {
			_ = s.store.ReleaseUserMutationReservation(ctx, networkID, userID, resv.ID)
		}
		return User{}, err
	}

	submitCtx := controlplane.WithBeforeSubmit(ctx, func(bCtx context.Context, opHash oplog.Hash) error {
		return s.store.RecordMutationPendingOp(bCtx, networkID, resv.ID, PendingMutationOp{
			OpHash:    hex.EncodeToString(opHash[:]),
			UpdatedAt: nowMs,
		})
	})

	resp, opHash, err := submitter.SubmitUserPut(submitCtx, put)
	if err != nil {
		if shouldReleaseReservation(err, opHash) {
			_ = s.store.ReleaseUserMutationReservation(context.WithoutCancel(ctx), networkID, userID, resv.ID)
		} else {
			_ = s.store.MarkMutationReservationAmbiguous(context.WithoutCancel(ctx), networkID, resv.ID, hashHexOrEmpty(opHash), nowMs)
		}
		_ = s.appendAudit(ctx, sub, networkID, action, audit.OutcomeFailure, "user", userID, remoteIP, map[string]any{
			"user_id": userID,
			"status":  updated.Status,
		})
		return User{}, mapSubmitError(err)
	}
	if resp == nil {
		_ = s.store.MarkMutationReservationAmbiguous(context.WithoutCancel(ctx), networkID, resv.ID, hashHexOrEmpty(opHash), nowMs)
		return User{}, fmt.Errorf("%w: empty submit response", domain.ErrUnavailable)
	}
	if resp.Status == sync.SubmitRejected {
		_ = s.store.ReleaseUserMutationReservation(ctx, networkID, userID, resv.ID)
		_ = s.appendAudit(ctx, sub, networkID, action, audit.OutcomeFailure, "user", userID, remoteIP, map[string]any{
			"user_id": userID,
			"status":  updated.Status,
			"reason":  resp.Reason,
		})
		return User{}, fmt.Errorf("%w: authority rejected user update", domain.ErrConflict)
	}

	updated.OpHash = hex.EncodeToString(opHash[:])
	updated.OpTime = opTime
	updated.UpdatedAt = nowMs
	if err := s.store.CommitUserUpdate(ctx, networkID, resv, updated); err != nil {
		if !errors.Is(err, domain.ErrConflict) {
			_ = s.store.MarkMutationReservationAmbiguous(context.WithoutCancel(ctx), networkID, resv.ID, updated.OpHash, nowMs)
		}
		return User{}, err
	}
	if err := s.appendAudit(ctx, sub, networkID, action, audit.OutcomeSuccess, "user", userID, remoteIP, map[string]any{
		"user_id":       userID,
		"status":        updated.Status,
		"cred_gen":      updated.CredGen,
		"submit_status": resp.Status,
	}); err != nil {
		return User{}, err
	}
	return updated, nil
}

// RevokeUser submits an EntityUser Tombstone op (requires users:write on a
// delegated admin key; fails closed on users:create-only keys), marks the user
// revoked, and records an audit entry.
func (s *Service) RevokeUser(ctx context.Context, sub *authz.Subject, networkID, userID, remoteIP string) error {
	if err := s.policy.AuthorizeNetwork(sub, networkID, authz.PermUsersRevoke); err != nil {
		return err
	}
	userIDBytes, err := decodeLowerHex(userID, 1, maxEntityIDLen, "userId")
	if err != nil {
		return err
	}
	existing, err := s.store.GetUser(ctx, networkID, userID)
	if err != nil {
		return err
	}
	if existing.Revoked {
		return domain.ErrConflict
	}

	submitter, err := s.resolveSubmitter(ctx, networkID)
	if err != nil {
		return err
	}
	kd := submitter.KeyDef()
	if !kd.HasScope(usersWriteScope) {
		return fmt.Errorf("%w: %w: need %q", domain.ErrUnavailable, signing.ErrMissingScope, usersWriteScope)
	}

	kid := submitter.KeyID()
	kidHex := hex.EncodeToString(kid[:])

	now := s.clock.NowUTC(ctx)
	nowMs := now.UnixMilli()
	resv, err := s.reserveUserMutationWithReconcile(ctx, networkID, userID, MutationActionRevoke, existing, submitter, kidHex, now, true)
	if err != nil {
		return err
	}
	unmark := s.markInFlight(resv.ID)
	defer unmark()

	existing = resv.User
	if existing.Revoked {
		_ = s.store.ReleaseUserMutationReservation(ctx, networkID, userID, resv.ID)
		return domain.ErrConflict
	}

	opTime := resv.PendingOpTime
	if opTime == 0 {
		opTime = s.nextHLCAfter(now, minEntityHLC(existing.OpTime, existing.UpdatedAt))
	} else {
		s.advanceHLC(opTime)
	}
	tomb := controlplane.UserTombstone{
		UserID: userIDBytes,
		Time:   opTime,
	}
	if existing.OpHash != "" {
		if raw, decErr := hex.DecodeString(existing.OpHash); decErr == nil && len(raw) == 32 {
			tomb.Deps = []oplog.Hash{oplog.Hash(raw)}
		}
	}

	if err := s.store.RecordMutationPendingOp(ctx, networkID, resv.ID, PendingMutationOp{
		OpTime:    opTime,
		AuthorKey: kidHex,
		UpdatedAt: nowMs,
	}); err != nil {
		if !errors.Is(err, domain.ErrConflict) {
			_ = s.store.ReleaseUserMutationReservation(ctx, networkID, userID, resv.ID)
		}
		return err
	}

	submitCtx := controlplane.WithBeforeSubmit(ctx, func(bCtx context.Context, opHash oplog.Hash) error {
		return s.store.RecordMutationPendingOp(bCtx, networkID, resv.ID, PendingMutationOp{
			OpHash:    hex.EncodeToString(opHash[:]),
			UpdatedAt: nowMs,
		})
	})

	resp, opHash, err := submitter.SubmitUserTombstone(submitCtx, tomb)
	if err != nil {
		if shouldReleaseReservation(err, opHash) {
			_ = s.store.ReleaseUserMutationReservation(context.WithoutCancel(ctx), networkID, userID, resv.ID)
		} else {
			_ = s.store.MarkMutationReservationAmbiguous(context.WithoutCancel(ctx), networkID, resv.ID, hashHexOrEmpty(opHash), nowMs)
		}
		_ = s.appendAudit(ctx, sub, networkID, "user.revoked", audit.OutcomeFailure, "user", userID, remoteIP, map[string]any{
			"user_id": userID,
		})
		return mapSubmitError(err)
	}
	if resp == nil {
		_ = s.store.MarkMutationReservationAmbiguous(context.WithoutCancel(ctx), networkID, resv.ID, hashHexOrEmpty(opHash), nowMs)
		return fmt.Errorf("%w: empty submit response", domain.ErrUnavailable)
	}
	if resp.Status == sync.SubmitRejected {
		_ = s.store.ReleaseUserMutationReservation(ctx, networkID, userID, resv.ID)
		_ = s.appendAudit(ctx, sub, networkID, "user.revoked", audit.OutcomeFailure, "user", userID, remoteIP, map[string]any{
			"user_id": userID,
			"reason":  resp.Reason,
		})
		return fmt.Errorf("%w: authority rejected user revocation", domain.ErrConflict)
	}

	opHashHex := hex.EncodeToString(opHash[:])
	if err := s.store.CommitUserRevoke(ctx, networkID, resv, opHashHex, opTime, nowMs); err != nil {
		if !errors.Is(err, domain.ErrConflict) {
			_ = s.store.MarkMutationReservationAmbiguous(context.WithoutCancel(ctx), networkID, resv.ID, opHashHex, nowMs)
		}
		return err
	}
	return s.appendAudit(ctx, sub, networkID, "user.revoked", audit.OutcomeSuccess, "user", userID, remoteIP, map[string]any{
		"user_id":       userID,
		"submit_status": resp.Status,
	})
}

// ListDevices returns all devices registered to userID in networkID.
func (s *Service) ListDevices(ctx context.Context, sub *authz.Subject, networkID, userID string) (DeviceListResponse, error) {
	if err := s.policy.AuthorizeNetwork(sub, networkID, authz.PermDevicesRead); err != nil {
		return DeviceListResponse{}, err
	}
	if _, err := decodeLowerHex(userID, 1, maxEntityIDLen, "userId"); err != nil {
		return DeviceListResponse{}, err
	}
	if _, err := s.store.GetUser(ctx, networkID, userID); err != nil {
		return DeviceListResponse{}, err
	}
	items, err := s.store.ListDevices(ctx, networkID, userID)
	if err != nil {
		return DeviceListResponse{}, err
	}
	if items == nil {
		items = []Device{}
	}
	var newest int64
	for i := range items {
		if items[i].UpdatedAt > newest {
			newest = items[i].UpdatedAt
		}
	}
	return DeviceListResponse{Items: items, UpdatedAt: newest}, nil
}

// CreateDevice validates in (enforcing ADR-0036 box_key vs manual rules),
// atomically allocates the next per-user slot, signs and submits a
// creator-derived EntityDevice Put op, persists the device, and records an
// audit entry.
func (s *Service) CreateDevice(ctx context.Context, sub *authz.Subject, networkID, userID string, in CreateDeviceInput, remoteIP string) (Device, error) {
	if err := s.policy.AuthorizeNetwork(sub, networkID, authz.PermDevicesCreate); err != nil {
		return Device{}, err
	}
	userIDBytes, err := decodeLowerHex(userID, 1, maxEntityIDLen, "userId")
	if err != nil {
		return Device{}, err
	}
	kindCode, label, boxKeyBytes, boxKeyHex, err := validateCreateDeviceInput(in)
	if err != nil {
		return Device{}, err
	}
	// Unknown users answer 404 even if the signer is unavailable.
	existingUser, err := s.store.GetUser(ctx, networkID, userID)
	if err != nil {
		return Device{}, err
	}
	if existingUser.Revoked {
		return Device{}, domain.ErrConflict
	}

	submitter, err := s.resolveSubmitter(ctx, networkID)
	if err != nil {
		return Device{}, err
	}
	kd := submitter.KeyDef()
	kid := submitter.KeyID()
	kidHex := hex.EncodeToString(kid[:])

	hasWrite := kd.HasScope(usersWriteScope)
	hasCreate := kd.HasScope(usersCreateScope)
	if !hasWrite && !hasCreate {
		return Device{}, fmt.Errorf("%w: %w", domain.ErrUnavailable, signing.ErrMissingScope)
	}

	var deps []oplog.Hash
	if existingUser.CreateOpHash != "" {
		if raw, decErr := hex.DecodeString(existingUser.CreateOpHash); decErr == nil && len(raw) == 32 {
			deps = []oplog.Hash{oplog.Hash(raw)}
		}
	}
	if !hasWrite {
		// Under users:create (ADR-0041 addendum), Device Put MUST depend on a
		// User creation Put signed by this exact key.
		if existingUser.CreatorKey != kidHex || len(deps) == 0 {
			return Device{}, fmt.Errorf("%w: %w: users:create key cannot add device to user created by another key", domain.ErrUnavailable, signing.ErrMissingScope)
		}
	}

	nonce := make([]byte, idNonceLen)
	if _, err := io.ReadFull(s.rng, nonce); err != nil {
		return Device{}, err
	}
	deviceIDBytes := oplog.CreatorID(oplog.LabelDeviceID, kid[:], nonce)
	deviceIDHex := hex.EncodeToString(deviceIDBytes)
	nonceHex := hex.EncodeToString(nonce)

	now := s.clock.NowUTC(ctx)
	resv, existingUser, err := s.reserveDeviceSlotWithReconcile(ctx, networkID, userID, deviceIDHex, existingUser, submitter, now.UnixMilli())
	if err != nil {
		return Device{}, err
	}

	slot := resv.Slot
	var slotGen uint64
	manual := in.Manual
	opTime := s.nextHLCAfter(now, minEntityHLC(existingUser.OpTime, existingUser.UpdatedAt))
	put := controlplane.DevicePut{
		DeviceID:   deviceIDBytes,
		UserID:     userIDBytes,
		BoxKey:     boxKeyBytes,
		Kind:       kindCode,
		Label:      &label,
		Slot:       &slot,
		SlotGen:    &slotGen,
		Manual:     &manual,
		CreatorKey: kid[:],
		IDNonce:    nonce,
		Deps:       deps,
		Time:       opTime,
	}

	resp, opHash, err := submitter.SubmitDevicePut(ctx, put)
	if err != nil {
		if shouldReleaseReservation(err, opHash) {
			_ = s.store.ReleaseDeviceSlotReservation(ctx, networkID, deviceIDHex)
		}
		_ = s.appendAudit(ctx, sub, networkID, "device.created", audit.OutcomeFailure, "device", deviceIDHex, remoteIP, map[string]any{
			"user_id":   userID,
			"device_id": deviceIDHex,
			"kind":      in.Kind,
			"slot":      slot,
			"manual":    in.Manual,
		})
		return Device{}, mapSubmitError(err)
	}
	if resp == nil {
		return Device{}, fmt.Errorf("%w: empty submit response", domain.ErrUnavailable)
	}
	if resp.Status == sync.SubmitRejected {
		_ = s.store.ReleaseDeviceSlotReservation(ctx, networkID, deviceIDHex)
		_ = s.appendAudit(ctx, sub, networkID, "device.created", audit.OutcomeFailure, "device", deviceIDHex, remoteIP, map[string]any{
			"user_id":   userID,
			"device_id": deviceIDHex,
			"kind":      in.Kind,
			"slot":      slot,
			"reason":    resp.Reason,
		})
		return Device{}, fmt.Errorf("%w: authority rejected device create", domain.ErrConflict)
	}

	dev := Device{
		ID:         deviceIDHex,
		UserID:     userID,
		Kind:       in.Kind,
		Label:      label,
		BoxKey:     boxKeyHex,
		Slot:       slot,
		SlotGen:    0,
		Manual:     in.Manual,
		Revoked:    false,
		UpdatedAt:  now.UnixMilli(),
		CreatorKey: kidHex,
		IDNonce:    nonceHex,
		OpHash:     hex.EncodeToString(opHash[:]),
		OpTime:     opTime,
	}
	if err := s.store.CommitDeviceSlot(ctx, networkID, dev); err != nil {
		return Device{}, err
	}
	if err := s.appendAudit(ctx, sub, networkID, "device.created", audit.OutcomeSuccess, "device", deviceIDHex, remoteIP, map[string]any{
		"user_id":       userID,
		"device_id":     deviceIDHex,
		"kind":          in.Kind,
		"slot":          slot,
		"manual":        in.Manual,
		"submit_status": resp.Status,
	}); err != nil {
		return Device{}, err
	}
	return dev, nil
}

// RevokeDevice revokes (permanent) or tombstones deviceID in networkID.
// Requires users:write on a delegated admin key; fails closed on
// users:create-only keys (ADR-0041 addendum).
func (s *Service) RevokeDevice(ctx context.Context, sub *authz.Subject, networkID, deviceID string, in RevokeDeviceInput, remoteIP string) error {
	if err := s.policy.AuthorizeNetwork(sub, networkID, authz.PermDevicesRevoke); err != nil {
		return err
	}
	deviceIDBytes, err := decodeLowerHex(deviceID, 1, maxEntityIDLen, "deviceId")
	if err != nil {
		return err
	}
	mode := in.Mode
	if mode == "" {
		mode = RevokeModeRevoke
	}
	if mode != RevokeModeRevoke && mode != RevokeModeTombstone {
		return &domain.ValidationError{Field: "mode", Message: "mode must be revoke or tombstone"}
	}
	existing, err := s.store.GetDevice(ctx, networkID, deviceID)
	if err != nil {
		return err
	}
	if existing.Revoked {
		return domain.ErrConflict
	}

	submitter, err := s.resolveSubmitter(ctx, networkID)
	if err != nil {
		return err
	}
	kd := submitter.KeyDef()
	if !kd.HasScope(usersWriteScope) {
		return fmt.Errorf("%w: %w: need %q", domain.ErrUnavailable, signing.ErrMissingScope, usersWriteScope)
	}

	kid := submitter.KeyID()
	kidHex := hex.EncodeToString(kid[:])

	action := MutationActionRevoke
	if mode == RevokeModeTombstone {
		action = MutationActionTombstone
	}
	now := s.clock.NowUTC(ctx)
	nowMs := now.UnixMilli()
	resv, err := s.reserveDeviceMutationWithReconcile(ctx, networkID, deviceID, action, existing, submitter, kidHex, now)
	if err != nil {
		return err
	}
	unmark := s.markInFlight(resv.ID)
	defer unmark()

	existing = resv.Device
	if existing.Revoked {
		_ = s.store.ReleaseDeviceMutationReservation(ctx, networkID, deviceID, resv.ID)
		return domain.ErrConflict
	}

	var deps []oplog.Hash
	if existing.OpHash != "" {
		if raw, decErr := hex.DecodeString(existing.OpHash); decErr == nil && len(raw) == 32 {
			deps = []oplog.Hash{oplog.Hash(raw)}
		}
	}

	opTime := resv.PendingOpTime
	if opTime == 0 {
		opTime = s.nextHLCAfter(now, minEntityHLC(existing.OpTime, existing.UpdatedAt))
	} else {
		s.advanceHLC(opTime)
	}

	if err := s.store.RecordMutationPendingOp(ctx, networkID, resv.ID, PendingMutationOp{
		OpTime:    opTime,
		AuthorKey: kidHex,
		UpdatedAt: nowMs,
	}); err != nil {
		if !errors.Is(err, domain.ErrConflict) {
			_ = s.store.ReleaseDeviceMutationReservation(ctx, networkID, deviceID, resv.ID)
		}
		return err
	}

	submitCtx := controlplane.WithBeforeSubmit(ctx, func(bCtx context.Context, opHash oplog.Hash) error {
		return s.store.RecordMutationPendingOp(bCtx, networkID, resv.ID, PendingMutationOp{
			OpHash:    hex.EncodeToString(opHash[:]),
			UpdatedAt: nowMs,
		})
	})

	var (
		resp   *sync.SubmitOpResponse
		opHash oplog.Hash
	)
	if mode == RevokeModeTombstone {
		resp, opHash, err = submitter.SubmitDeviceTombstone(submitCtx, controlplane.DeviceTombstone{
			DeviceID: deviceIDBytes,
			Deps:     deps,
			Time:     opTime,
		})
	} else {
		resp, opHash, err = submitter.SubmitDeviceRevoke(submitCtx, controlplane.DeviceRevoke{
			DeviceID: deviceIDBytes,
			Deps:     deps,
			Time:     opTime,
		})
	}
	if err != nil {
		if shouldReleaseReservation(err, opHash) {
			_ = s.store.ReleaseDeviceMutationReservation(context.WithoutCancel(ctx), networkID, deviceID, resv.ID)
		} else {
			_ = s.store.MarkMutationReservationAmbiguous(context.WithoutCancel(ctx), networkID, resv.ID, hashHexOrEmpty(opHash), nowMs)
		}
		_ = s.appendAudit(ctx, sub, networkID, "device.revoked", audit.OutcomeFailure, "device", deviceID, remoteIP, map[string]any{
			"user_id":   existing.UserID,
			"device_id": deviceID,
			"mode":      mode,
		})
		return mapSubmitError(err)
	}
	if resp == nil {
		_ = s.store.MarkMutationReservationAmbiguous(context.WithoutCancel(ctx), networkID, resv.ID, hashHexOrEmpty(opHash), nowMs)
		return fmt.Errorf("%w: empty submit response", domain.ErrUnavailable)
	}
	if resp.Status == sync.SubmitRejected {
		_ = s.store.ReleaseDeviceMutationReservation(ctx, networkID, deviceID, resv.ID)
		_ = s.appendAudit(ctx, sub, networkID, "device.revoked", audit.OutcomeFailure, "device", deviceID, remoteIP, map[string]any{
			"user_id":   existing.UserID,
			"device_id": deviceID,
			"mode":      mode,
			"reason":    resp.Reason,
		})
		return fmt.Errorf("%w: authority rejected device revocation", domain.ErrConflict)
	}

	opHashHex := hex.EncodeToString(opHash[:])
	if err := s.store.CommitDeviceRevoke(ctx, networkID, resv, opHashHex, opTime, nowMs); err != nil {
		if !errors.Is(err, domain.ErrConflict) {
			_ = s.store.MarkMutationReservationAmbiguous(context.WithoutCancel(ctx), networkID, resv.ID, opHashHex, nowMs)
		}
		return err
	}
	return s.appendAudit(ctx, sub, networkID, "device.revoked", audit.OutcomeSuccess, "device", deviceID, remoteIP, map[string]any{
		"user_id":       existing.UserID,
		"device_id":     deviceID,
		"mode":          mode,
		"submit_status": resp.Status,
	})
}

func resolveCreateScopedUserMeta(existing User, kid chain.KeyID, kidHex string) (creatorKeyBytes, nonceBytes []byte, deps []oplog.Hash, err error) {
	if existing.CreatorKey != kidHex || len(existing.IDNonce) != idNonceLen*2 {
		return nil, nil, nil, fmt.Errorf("%w: %w: users:create key cannot amend user created by another key", domain.ErrUnavailable, signing.ErrMissingScope)
	}
	nb, err := hex.DecodeString(existing.IDNonce)
	if err != nil || len(nb) != idNonceLen {
		return nil, nil, nil, fmt.Errorf("%w: invalid stored id_nonce", domain.ErrUnavailable)
	}
	if existing.CreateOpHash != "" {
		if raw, decErr := hex.DecodeString(existing.CreateOpHash); decErr == nil && len(raw) == 32 {
			deps = []oplog.Hash{oplog.Hash(raw)}
		}
	}
	return kid[:], nb, deps, nil
}

func (s *Service) resolveSubmitter(ctx context.Context, networkID string) (Submitter, error) {
	if s.resolver == nil {
		return nil, domain.ErrUnavailable
	}
	sub, err := s.resolver(ctx, networkID)
	if err != nil {
		return nil, err
	}
	if sub == nil {
		return nil, domain.ErrUnavailable
	}
	return sub, nil
}

func (s *Service) nextHLCAfter(now time.Time, minHLC uint64) uint64 {
	s.hlcMu.Lock()
	defer s.hlcMu.Unlock()

	ms := max(now.UnixMilli(), int64(1))
	candidate := hlc.New(ms, 0).Uint64()
	floor := max(s.lastHLC, minHLC)
	if candidate <= floor {
		candidate = floor + 1
	}
	s.lastHLC = candidate
	return candidate
}

func (s *Service) advanceHLC(opTime uint64) {
	if opTime == 0 {
		return
	}
	s.hlcMu.Lock()
	if opTime > s.lastHLC {
		s.lastHLC = opTime
	}
	s.hlcMu.Unlock()
}

func (s *Service) markInFlight(reservationID int64) func() {
	s.inFlightMu.Lock()
	s.inFlight[reservationID] = struct{}{}
	s.inFlightMu.Unlock()
	return func() {
		s.inFlightMu.Lock()
		delete(s.inFlight, reservationID)
		s.inFlightMu.Unlock()
	}
}

func (s *Service) isInFlight(reservationID int64) bool {
	s.inFlightMu.Lock()
	_, ok := s.inFlight[reservationID]
	s.inFlightMu.Unlock()
	return ok
}

type reconcileOutcome uint8

const (
	reconcileKept reconcileOutcome = iota
	reconcileCommitted
	reconcileReleased
)

func (s *Service) reserveUserMutationWithReconcile(
	ctx context.Context,
	networkID, userID, action string,
	existing User,
	submitter Submitter,
	authorKeyHex string,
	now time.Time,
	allowSupersedeUpdate bool,
) (UserMutationReservation, error) {
	nowMs := now.UnixMilli()
	cur := existing
	for attempt := 0; attempt < maxReserveAttempts; attempt++ {
		candidate := s.nextHLCAfter(now, minEntityHLC(cur.OpTime, cur.UpdatedAt))
		resv, err := s.store.ReserveUserMutation(ctx, networkID, userID, ReserveMutationInput{
			Action:          action,
			CandidateOpTime: candidate,
			AuthorKey:       authorKeyHex,
			ReservedAt:      nowMs,
		})
		if err == nil {
			return resv, nil
		}
		if !errors.Is(err, domain.ErrConflict) {
			return UserMutationReservation{}, err
		}

		refreshed, gErr := s.store.GetUser(ctx, networkID, userID)
		if gErr != nil {
			return UserMutationReservation{}, gErr
		}
		if refreshed.Revoked {
			return UserMutationReservation{}, domain.ErrConflict
		}
		cur = refreshed

		held, hErr := s.store.GetMutationReservation(ctx, networkID, EntityTypeUser, userID)
		if errors.Is(hErr, domain.ErrNotFound) {
			continue
		}
		if hErr != nil {
			return UserMutationReservation{}, hErr
		}

		outcome, rErr := s.reconcileOneReservation(ctx, held, submitter, false)
		if rErr != nil {
			return UserMutationReservation{}, rErr
		}
		if outcome == reconcileCommitted || outcome == reconcileReleased {
			refreshed, gErr = s.store.GetUser(ctx, networkID, userID)
			if gErr != nil {
				return UserMutationReservation{}, gErr
			}
			if refreshed.Revoked {
				return UserMutationReservation{}, domain.ErrConflict
			}
			cur = refreshed
			continue
		}

		// Live fresh pending reservation not yet accepted on authority.
		if allowSupersedeUpdate && held.Action == MutationActionUpdate {
			floor := max(minEntityHLC(cur.OpTime, cur.UpdatedAt), held.PendingOpTime)
			supersedeCandidate := s.nextHLCAfter(now, floor)
			resv, err = s.store.ReserveUserMutation(ctx, networkID, userID, ReserveMutationInput{
				Action:                action,
				CandidateOpTime:       supersedeCandidate,
				AuthorKey:             authorKeyHex,
				ReservedAt:            nowMs,
				SupersedeUpdateResvID: held.ID,
			})
			if err == nil {
				return resv, nil
			}
			if errors.Is(err, domain.ErrConflict) {
				continue
			}
			return UserMutationReservation{}, err
		}
		return UserMutationReservation{}, domain.ErrConflict
	}
	return UserMutationReservation{}, domain.ErrConflict
}

func (s *Service) reserveDeviceSlotWithReconcile(
	ctx context.Context,
	networkID, userID, deviceID string,
	existingUser User,
	submitter Submitter,
	reservedAt int64,
) (DeviceSlotReservation, User, error) {
	cur := existingUser
	for attempt := 0; attempt < maxReserveAttempts; attempt++ {
		resv, err := s.store.ReserveDeviceSlot(ctx, networkID, userID, deviceID, reservedAt)
		if err == nil {
			return resv, cur, nil
		}
		if !errors.Is(err, domain.ErrConflict) {
			return DeviceSlotReservation{}, User{}, err
		}

		refreshed, gErr := s.store.GetUser(ctx, networkID, userID)
		if gErr != nil {
			return DeviceSlotReservation{}, User{}, gErr
		}
		if refreshed.Revoked {
			return DeviceSlotReservation{}, User{}, domain.ErrConflict
		}
		cur = refreshed

		held, hErr := s.store.GetMutationReservation(ctx, networkID, EntityTypeUser, userID)
		if errors.Is(hErr, domain.ErrNotFound) {
			continue
		}
		if hErr != nil {
			return DeviceSlotReservation{}, User{}, hErr
		}

		outcome, rErr := s.reconcileOneReservation(ctx, held, submitter, false)
		if rErr != nil {
			return DeviceSlotReservation{}, User{}, rErr
		}
		if outcome == reconcileCommitted || outcome == reconcileReleased {
			refreshed, gErr = s.store.GetUser(ctx, networkID, userID)
			if gErr != nil {
				return DeviceSlotReservation{}, User{}, gErr
			}
			if refreshed.Revoked {
				return DeviceSlotReservation{}, User{}, domain.ErrConflict
			}
			cur = refreshed
			continue
		}
		return DeviceSlotReservation{}, User{}, domain.ErrConflict
	}
	return DeviceSlotReservation{}, User{}, domain.ErrConflict
}

func (s *Service) reserveDeviceMutationWithReconcile(
	ctx context.Context,
	networkID, deviceID, action string,
	existing Device,
	submitter Submitter,
	authorKeyHex string,
	now time.Time,
) (DeviceMutationReservation, error) {
	nowMs := now.UnixMilli()
	cur := existing
	for attempt := 0; attempt < maxReserveAttempts; attempt++ {
		candidate := s.nextHLCAfter(now, minEntityHLC(cur.OpTime, cur.UpdatedAt))
		resv, err := s.store.ReserveDeviceMutation(ctx, networkID, deviceID, ReserveMutationInput{
			Action:          action,
			CandidateOpTime: candidate,
			AuthorKey:       authorKeyHex,
			ReservedAt:      nowMs,
		})
		if err == nil {
			return resv, nil
		}
		if !errors.Is(err, domain.ErrConflict) {
			return DeviceMutationReservation{}, err
		}

		refreshed, gErr := s.store.GetDevice(ctx, networkID, deviceID)
		if gErr != nil {
			return DeviceMutationReservation{}, gErr
		}
		if refreshed.Revoked {
			return DeviceMutationReservation{}, domain.ErrConflict
		}
		cur = refreshed

		held, hErr := s.store.GetMutationReservation(ctx, networkID, EntityTypeDevice, deviceID)
		if errors.Is(hErr, domain.ErrNotFound) {
			continue
		}
		if hErr != nil {
			return DeviceMutationReservation{}, hErr
		}

		outcome, rErr := s.reconcileOneReservation(ctx, held, submitter, false)
		if rErr != nil {
			return DeviceMutationReservation{}, rErr
		}
		if outcome == reconcileCommitted || outcome == reconcileReleased {
			refreshed, gErr = s.store.GetDevice(ctx, networkID, deviceID)
			if gErr != nil {
				return DeviceMutationReservation{}, gErr
			}
			if refreshed.Revoked {
				return DeviceMutationReservation{}, domain.ErrConflict
			}
			cur = refreshed
			continue
		}

		// Revoke/tombstone supersedes any live pending update reservation on the device.
		if held.Action == MutationActionUpdate {
			floor := max(minEntityHLC(cur.OpTime, cur.UpdatedAt), held.PendingOpTime)
			supersedeCandidate := s.nextHLCAfter(now, floor)
			resv, err = s.store.ReserveDeviceMutation(ctx, networkID, deviceID, ReserveMutationInput{
				Action:                action,
				CandidateOpTime:       supersedeCandidate,
				AuthorKey:             authorKeyHex,
				ReservedAt:            nowMs,
				SupersedeUpdateResvID: held.ID,
			})
			if err == nil {
				return resv, nil
			}
			if errors.Is(err, domain.ErrConflict) {
				continue
			}
			return DeviceMutationReservation{}, err
		}
		return DeviceMutationReservation{}, domain.ErrConflict
	}
	return DeviceMutationReservation{}, domain.ErrConflict
}

func (s *Service) reconcileOneReservation(
	ctx context.Context,
	resv MutationReservation,
	submitter Submitter,
	forceReleaseOnNotFound bool,
) (reconcileOutcome, error) {
	query, hasLookup, err := buildLookupQuery(resv)
	if err != nil {
		return reconcileKept, err
	}

	var lookupRes controlplane.OpLookupResult
	if hasLookup {
		lookupRes, err = submitter.LookupOp(ctx, query)
		if err != nil {
			return reconcileKept, fmt.Errorf("%w: reconcile %s %s: %w", domain.ErrUnavailable, resv.EntityType, resv.EntityID, err)
		}
	}

	if lookupRes.Found {
		if err := s.commitReconciledReservation(ctx, resv, lookupRes); err != nil {
			return reconcileKept, err
		}
		return reconcileCommitted, nil
	}

	nowMs := s.clock.NowUTC(ctx).UnixMilli()
	isStale := s.staleAfter <= 0 || (nowMs-resv.UpdatedAt) >= s.staleAfter.Milliseconds()
	if !forceReleaseOnNotFound && resv.State != ReservationStateAmbiguous && !isStale {
		return reconcileKept, nil
	}

	if resv.EntityType == EntityTypeUser {
		if err := s.store.ReleaseUserMutationReservation(ctx, resv.NetworkID, resv.EntityID, resv.ID); err != nil {
			return reconcileKept, err
		}
	} else {
		if err := s.store.ReleaseDeviceMutationReservation(ctx, resv.NetworkID, resv.EntityID, resv.ID); err != nil {
			return reconcileKept, err
		}
	}
	return reconcileReleased, nil
}

func buildLookupQuery(resv MutationReservation) (controlplane.OpLookupQuery, bool, error) {
	entityIDBytes, err := hex.DecodeString(resv.EntityID)
	if err != nil || len(entityIDBytes) == 0 {
		return controlplane.OpLookupQuery{}, false, fmt.Errorf("%w: invalid reserved entity_id %q", domain.ErrConflict, resv.EntityID)
	}
	var entityType uint8
	switch resv.EntityType {
	case EntityTypeUser:
		entityType = oplog.EntityUser
	case EntityTypeDevice:
		entityType = oplog.EntityDevice
	default:
		return controlplane.OpLookupQuery{}, false, fmt.Errorf("%w: invalid reserved entity_type %q", domain.ErrConflict, resv.EntityType)
	}
	var action uint8
	switch resv.Action {
	case MutationActionUpdate:
		action = oplog.ActionPut
	case MutationActionTombstone:
		action = oplog.ActionTombstone
	case MutationActionRevoke:
		if entityType == oplog.EntityUser {
			action = oplog.ActionTombstone
		} else {
			action = oplog.ActionRevoke
		}
	default:
		return controlplane.OpLookupQuery{}, false, fmt.Errorf("%w: invalid reserved action %q", domain.ErrConflict, resv.Action)
	}
	var authorKey []byte
	if resv.PendingAuthorKey != "" {
		b, decErr := hex.DecodeString(resv.PendingAuthorKey)
		if decErr != nil || len(b) != 32 {
			return controlplane.OpLookupQuery{}, false, fmt.Errorf("%w: invalid reserved author_key", domain.ErrConflict)
		}
		authorKey = b
	}
	if resv.PendingOpHash == "" && resv.PendingOpTime == 0 {
		return controlplane.OpLookupQuery{}, false, nil
	}
	return controlplane.OpLookupQuery{
		OpHash:     resv.PendingOpHash,
		EntityType: entityType,
		EntityID:   entityIDBytes,
		Action:     action,
		AuthorKey:  authorKey,
		OpTime:     resv.PendingOpTime,
	}, true, nil
}

func (s *Service) commitReconciledReservation(ctx context.Context, resv MutationReservation, lookup controlplane.OpLookupResult) error {
	opHashHex := resv.PendingOpHash
	if lookup.OpHash != (oplog.Hash{}) {
		opHashHex = hex.EncodeToString(lookup.OpHash[:])
	}
	opTime := resv.PendingOpTime
	if lookup.Op != nil && lookup.Op.Time > 0 {
		opTime = lookup.Op.Time
	}
	if opTime <= resv.ExpectedOpTime {
		opTime = resv.ExpectedOpTime + 1
	}
	s.advanceHLC(opTime)

	updatedAt := resv.PendingUpdatedAt
	if updatedAt <= 0 {
		if phys := hlc.FromUint64(opTime).Physical(); phys > 0 {
			updatedAt = phys
		} else {
			updatedAt = s.clock.NowUTC(ctx).UnixMilli()
		}
	}

	switch resv.EntityType {
	case EntityTypeUser:
		cur, err := s.store.GetUser(ctx, resv.NetworkID, resv.EntityID)
		if errors.Is(err, domain.ErrNotFound) {
			return s.store.ReleaseUserMutationReservation(ctx, resv.NetworkID, resv.EntityID, resv.ID)
		}
		if err != nil {
			return err
		}
		uResv := UserMutationReservation{
			ID:               resv.ID,
			User:             cur,
			Action:           resv.Action,
			ExpectedOpHash:   resv.ExpectedOpHash,
			ExpectedOpTime:   resv.ExpectedOpTime,
			PendingOpTime:    opTime,
			PendingAuthorKey: resv.PendingAuthorKey,
			ReservedAt:       resv.CreatedAt,
		}
		if resv.Action == MutationActionRevoke {
			if err := s.store.CommitUserRevoke(ctx, resv.NetworkID, uResv, opHashHex, opTime, updatedAt); err != nil && !errors.Is(err, domain.ErrConflict) {
				return err
			}
			return nil
		}
		committed := cur
		if resv.PendingUserState != nil {
			applyPendingUserUpdate(&committed, resv.PendingUserState)
		} else if lookup.Op != nil {
			if err := applyUserPutOp(&committed, lookup.Op); err != nil {
				return err
			}
		}
		committed.OpHash = opHashHex
		committed.OpTime = opTime
		committed.UpdatedAt = updatedAt
		if err := s.store.CommitUserUpdate(ctx, resv.NetworkID, uResv, committed); err != nil && !errors.Is(err, domain.ErrConflict) {
			return err
		}
		return nil

	case EntityTypeDevice:
		cur, err := s.store.GetDevice(ctx, resv.NetworkID, resv.EntityID)
		if errors.Is(err, domain.ErrNotFound) {
			return s.store.ReleaseDeviceMutationReservation(ctx, resv.NetworkID, resv.EntityID, resv.ID)
		}
		if err != nil {
			return err
		}
		dResv := DeviceMutationReservation{
			ID:               resv.ID,
			Device:           cur,
			Action:           resv.Action,
			ExpectedOpHash:   resv.ExpectedOpHash,
			ExpectedOpTime:   resv.ExpectedOpTime,
			PendingOpTime:    opTime,
			PendingAuthorKey: resv.PendingAuthorKey,
			ReservedAt:       resv.CreatedAt,
		}
		if err := s.store.CommitDeviceRevoke(ctx, resv.NetworkID, dResv, opHashHex, opTime, updatedAt); err != nil && !errors.Is(err, domain.ErrConflict) {
			return err
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported reserved entity type %q", domain.ErrConflict, resv.EntityType)
	}
}

func pendingUserUpdateFromUser(u User) PendingUserUpdate {
	groups := slices.Clone(u.Groups)
	if groups == nil {
		groups = []string{}
	}
	tags := slices.Clone(u.Tags)
	if tags == nil {
		tags = []string{}
	}
	var grace *int64
	if u.CredGraceSec != nil {
		v := *u.CredGraceSec
		grace = &v
	}
	return PendingUserUpdate{
		DisplayName:  u.DisplayName,
		Status:       u.Status,
		CredGen:      u.CredGen,
		CredGraceSec: grace,
		Groups:       groups,
		Tags:         tags,
	}
}

func applyPendingUserUpdate(dst *User, p *PendingUserUpdate) {
	dst.DisplayName = p.DisplayName
	dst.Status = p.Status
	dst.CredGen = p.CredGen
	if p.CredGraceSec != nil {
		v := *p.CredGraceSec
		dst.CredGraceSec = &v
	} else {
		dst.CredGraceSec = nil
	}
	if p.Groups != nil {
		dst.Groups = slices.Clone(p.Groups)
	} else {
		dst.Groups = []string{}
	}
	if p.Tags != nil {
		dst.Tags = slices.Clone(p.Tags)
	} else {
		dst.Tags = []string{}
	}
}

func applyUserPutOp(dst *User, op *oplog.Op) error {
	if op == nil {
		return nil
	}
	if raw, ok := op.Body.Fields[oplog.UserDisplayName]; ok {
		var name string
		if err := cbor.Unmarshal(raw, &name); err != nil {
			return err
		}
		dst.DisplayName = name
	}
	if raw, ok := op.Body.Fields[oplog.UserStatus]; ok {
		var code uint64
		if err := cbor.Unmarshal(raw, &code); err != nil {
			return err
		}
		switch code {
		case controlplane.UserStatusActive:
			dst.Status = UserStatusActive
		case controlplane.UserStatusSuspended:
			dst.Status = UserStatusSuspended
		}
	}
	if raw, ok := op.Body.Fields[oplog.UserCredGen]; ok {
		var cg uint64
		if err := cbor.Unmarshal(raw, &cg); err != nil {
			return err
		}
		dst.CredGen = cg
		if graceRaw, hasGrace := op.Body.Fields[oplog.UserCredGrace]; hasGrace {
			var g uint64
			if err := cbor.Unmarshal(graceRaw, &g); err != nil {
				return err
			}
			if g <= math.MaxInt64 {
				v := int64(g)
				dst.CredGraceSec = &v
			}
		} else {
			dst.CredGraceSec = nil
		}
	}
	if raw, ok := op.Body.Fields[oplog.UserGroups]; ok {
		var gs [][]byte
		if err := cbor.Unmarshal(raw, &gs); err != nil {
			return err
		}
		out := make([]string, len(gs))
		for i, g := range gs {
			out[i] = hex.EncodeToString(g)
		}
		dst.Groups = out
	}
	if raw, ok := op.Body.Fields[oplog.UserTags]; ok {
		var tags []string
		if err := cbor.Unmarshal(raw, &tags); err != nil {
			return err
		}
		if tags == nil {
			tags = []string{}
		}
		dst.Tags = tags
	}
	return nil
}

func hashHexOrEmpty(h oplog.Hash) string {
	if h == (oplog.Hash{}) {
		return ""
	}
	return hex.EncodeToString(h[:])
}

func minEntityHLC(opTime uint64, updatedAtMs int64) uint64 {
	if opTime > 0 {
		return opTime
	}
	if updatedAtMs > 0 && updatedAtMs <= hlc.MaxPhysical {
		return hlc.New(updatedAtMs, 0).Uint64()
	}
	return 0
}

func (s *Service) appendAudit(
	ctx context.Context,
	sub *authz.Subject,
	networkID, action, outcome, targetType, targetID, remoteIP string,
	details map[string]any,
) error {
	if s.auditor == nil {
		return nil
	}
	actorID := sub.OperatorID
	var ipPtr *string
	if remoteIP != "" {
		ip := remoteIP
		ipPtr = &ip
	}
	netCopy := networkID
	typeCopy := targetType
	targetCopy := targetID
	return s.auditor.AppendAudit(ctx, audit.Entry{
		OccurredAt:      s.clock.NowUTC(ctx),
		ActorOperatorID: &actorID,
		ActorHandle:     sub.Handle,
		Action:          action,
		Outcome:         outcome,
		NetworkID:       &netCopy,
		TargetType:      &typeCopy,
		TargetID:        &targetCopy,
		RemoteIP:        ipPtr,
		Details:         details,
	})
}

func validateCreateUserInput(in CreateUserInput) (displayName, statusStr string, statusCode uint64, groupBytes [][]byte, groupHexes, tags []string, err error) {
	displayName = strings.TrimSpace(in.DisplayName)
	if len(displayName) == 0 || len(displayName) > maxNameBytes {
		return "", "", 0, nil, nil, nil, &domain.ValidationError{Field: "displayName", Message: "displayName must be 1..255 bytes"}
	}
	statusStr = in.Status
	if statusStr == "" {
		statusStr = UserStatusActive
	}
	statusCode, ok := parseUserStatus(statusStr)
	if !ok {
		return "", "", 0, nil, nil, nil, &domain.ValidationError{Field: "status", Message: "status must be active or suspended"}
	}
	groupBytes, groupHexes, err = validateGroups(in.Groups)
	if err != nil {
		return "", "", 0, nil, nil, nil, err
	}
	tags, err = validateTags(in.Tags)
	if err != nil {
		return "", "", 0, nil, nil, nil, err
	}
	return displayName, statusStr, statusCode, groupBytes, groupHexes, tags, nil
}

type parsedUserUpdate struct {
	displayName *string
	statusStr   string
	statusCode  uint64
	bumpCredGen bool
	credGrace   *uint64
	setGroups   bool
	groupBytes  [][]byte
	groupHexes  []string
	setTags     bool
	tags        []string
}

func validateUpdateUserInput(in UpdateUserInput) (parsedUserUpdate, error) {
	var out parsedUserUpdate
	changed := false

	if in.DisplayName != nil {
		name := strings.TrimSpace(*in.DisplayName)
		if len(name) == 0 || len(name) > maxNameBytes {
			return out, &domain.ValidationError{Field: "displayName", Message: "displayName must be 1..255 bytes"}
		}
		out.displayName = &name
		changed = true
	}
	if in.Status != nil {
		code, ok := parseUserStatus(*in.Status)
		if !ok {
			return out, &domain.ValidationError{Field: "status", Message: "status must be active or suspended"}
		}
		out.statusStr = *in.Status
		out.statusCode = code
		changed = true
	}
	if in.BumpCredGen != nil && *in.BumpCredGen {
		out.bumpCredGen = true
		changed = true
	}
	if in.CredGraceSec != nil {
		if !out.bumpCredGen {
			return out, &domain.ValidationError{Field: "credGraceSec", Message: "credGraceSec is valid only when bumpCredGen is true"}
		}
		if *in.CredGraceSec > math.MaxInt64 {
			return out, &domain.ValidationError{Field: "credGraceSec", Message: "credGraceSec exceeds maximum allowed value"}
		}
		v := *in.CredGraceSec
		out.credGrace = &v
	}
	if in.Groups != nil {
		gb, gh, err := validateGroups(*in.Groups)
		if err != nil {
			return out, err
		}
		out.setGroups = true
		out.groupBytes = gb
		out.groupHexes = gh
		changed = true
	}
	if in.Tags != nil {
		tags, err := validateTags(*in.Tags)
		if err != nil {
			return out, err
		}
		out.setTags = true
		out.tags = tags
		changed = true
	}
	if !changed {
		return out, &domain.ValidationError{Message: "at least one updatable field is required"}
	}
	return out, nil
}

func validateCreateDeviceInput(in CreateDeviceInput) (kindCode uint64, label string, boxKeyBytes []byte, boxKeyHex *string, err error) {
	kindCode, ok := parseDeviceKind(in.Kind)
	if !ok {
		return 0, "", nil, nil, &domain.ValidationError{Field: "kind", Message: "kind must be android, windows, linux, or openwrt"}
	}
	label = strings.TrimSpace(in.Label)
	if len(label) == 0 || len(label) > maxNameBytes {
		return 0, "", nil, nil, &domain.ValidationError{Field: "label", Message: "label must be 1..255 bytes"}
	}
	if in.Manual {
		if in.BoxKey != nil && *in.BoxKey != "" {
			return 0, "", nil, nil, &domain.ValidationError{Field: "boxKey", Message: "boxKey must be omitted when manual is true"}
		}
		return kindCode, label, nil, nil, nil
	}
	if in.BoxKey == nil || *in.BoxKey == "" {
		return 0, "", nil, nil, &domain.ValidationError{Field: "boxKey", Message: "boxKey is required when manual is false"}
	}
	boxKeyBytes, err = decodeLowerHex(*in.BoxKey, boxKeyLen, boxKeyLen, "boxKey")
	if err != nil {
		return 0, "", nil, nil, err
	}
	if bytes.Equal(boxKeyBytes, make([]byte, boxKeyLen)) {
		return 0, "", nil, nil, &domain.ValidationError{Field: "boxKey", Message: "boxKey must not be all zeroes"}
	}
	bk := *in.BoxKey
	return kindCode, label, boxKeyBytes, &bk, nil
}

func parseUserStatus(s string) (uint64, bool) {
	switch s {
	case UserStatusActive:
		return controlplane.UserStatusActive, true
	case UserStatusSuspended:
		return controlplane.UserStatusSuspended, true
	default:
		return 0, false
	}
}

func parseDeviceKind(k string) (uint64, bool) {
	switch k {
	case DeviceKindAndroid:
		return controlplane.DeviceKindAndroid, true
	case DeviceKindWindows:
		return controlplane.DeviceKindWindows, true
	case DeviceKindLinux:
		return controlplane.DeviceKindLinux, true
	case DeviceKindOpenWrt:
		return controlplane.DeviceKindOpenWrt, true
	default:
		return 0, false
	}
}

func validateGroups(in []string) ([][]byte, []string, error) {
	if len(in) == 0 {
		return nil, []string{}, nil
	}
	hexes := make([]string, len(in))
	copy(hexes, in)
	slices.Sort(hexes)
	outBytes := make([][]byte, len(hexes))
	for i, g := range hexes {
		b, err := decodeLowerHex(g, groupIDLen, groupIDLen, "groups")
		if err != nil {
			return nil, nil, err
		}
		if i > 0 && hexes[i-1] == g {
			return nil, nil, &domain.ValidationError{Field: "groups", Message: "groups must not contain duplicates"}
		}
		outBytes[i] = b
	}
	return outBytes, hexes, nil
}

func validateTags(in []string) ([]string, error) {
	if len(in) == 0 {
		return []string{}, nil
	}
	tags := make([]string, len(in))
	copy(tags, in)
	slices.Sort(tags)
	for i, t := range tags {
		if !isValidTag(t) {
			return nil, &domain.ValidationError{Field: "tags", Message: "tags must match [a-z0-9._:-]{1,64}"}
		}
		if i > 0 && tags[i-1] == t {
			return nil, &domain.ValidationError{Field: "tags", Message: "tags must not contain duplicates"}
		}
	}
	return tags, nil
}

func isValidTag(s string) bool {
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

func decodeLowerHex(s string, minBytes, maxBytes int, field string) ([]byte, error) {
	if len(s) == 0 || len(s)%2 != 0 {
		return nil, &domain.ValidationError{Field: field, Message: fmt.Sprintf("%s must be lowercase hex", field)}
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return nil, &domain.ValidationError{Field: field, Message: fmt.Sprintf("%s must be lowercase hex", field)}
		}
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) < minBytes || len(b) > maxBytes {
		return nil, &domain.ValidationError{Field: field, Message: fmt.Sprintf("%s has invalid byte length", field)}
	}
	return b, nil
}

func shouldReleaseReservation(err error, opHash oplog.Hash) bool {
	if opHash != (oplog.Hash{}) {
		return false
	}
	if errors.Is(err, controlplane.ErrAmbiguousSubmit) {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	return true
}

func mapSubmitError(err error) error {
	if errors.Is(err, controlplane.ErrPendingOpExists) || errors.Is(err, controlplane.ErrChainConflict) {
		return fmt.Errorf("%w: %w", domain.ErrConflict, err)
	}
	if errors.Is(err, controlplane.ErrAmbiguousSubmit) ||
		errors.Is(err, signing.ErrMissingScope) ||
		errors.Is(err, signing.ErrForbiddenScope) ||
		errors.Is(err, signing.ErrKeyExpired) {
		return fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	return err
}
