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
	"meshvpn.local/core/chain"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

const (
	maxEntityIDLen           = 32
	groupIDLen               = 16
	boxKeyLen                = 32
	idNonceLen               = 16
	maxNameBytes             = 255
	usersWriteScope          = "users:write"
	usersCreateScope         = "users:create"
	maxProjectionAttempts    = 5
	projectionRetryBaseDelay = 2 * time.Millisecond
	projectionRetryMaxDelay  = 32 * time.Millisecond
)

// ErrOutcomeUnconfirmed indicates the authority accepted the operation, but
// its final outcome could not be confirmed from a fresh authority snapshot.
var ErrOutcomeUnconfirmed = fmt.Errorf("users: operation accepted by authority, outcome unconfirmed: %w", domain.ErrUnavailable)

// DeviceSlotReservation holds an atomically allocated per-user device slot
// while the EntityDevice Put op is being submitted to an authority.
type DeviceSlotReservation struct {
	DeviceID   string
	UserID     string
	Slot       uint64
	ReservedAt int64
}

// Store persists the projected read view of network users and devices derived
// from core/oplog.Evaluator, plus safe per-user device slot reservations.
type Store interface {
	ListUsers(ctx context.Context, networkID, statusFilter string) ([]User, error)
	GetUser(ctx context.Context, networkID, userID string) (User, error)
	ListDevices(ctx context.Context, networkID, userID string) ([]Device, error)
	GetDevice(ctx context.Context, networkID, deviceID string) (Device, error)

	// GetProjectionWatermark returns the last applied oplog watermark for
	// networkID, or (nil, nil) if no projection has been applied yet.
	GetProjectionWatermark(ctx context.Context, networkID string) (*controlplane.ProjectionWatermark, error)

	// ApplyProjection atomically replaces the projected users and devices rows
	// for networkID with proj. It rejects any projection that does not cover
	// the persisted watermark or would turn a revoked row back to active.
	// It is idempotent and clears device slot reservations whose device is now
	// projected or whose user is revoked.
	ApplyProjection(ctx context.Context, networkID string, proj *Projection) error

	ReserveDeviceSlot(ctx context.Context, networkID, userID, deviceID string, reservedAt int64) (DeviceSlotReservation, error)
	ReleaseDeviceSlotReservation(ctx context.Context, networkID, deviceID string) error
}

// AuditStore appends immutable audit records.
type AuditStore interface {
	AppendAudit(ctx context.Context, entry audit.Entry) error
}

// Submitter signs and durably submits EntityUser and EntityDevice operations
// via a delegated key and syncs the authoritative oplog (implemented by
// *controlplane.Submitter).
type Submitter interface {
	KeyID() chain.KeyID
	KeyDef() chain.KeyDef
	SyncOplog(ctx context.Context) (*controlplane.OplogSnapshot, error)
	SubmitUserPut(ctx context.Context, in controlplane.UserPut) (*sync.SubmitOpResponse, oplog.Hash, error)
	SubmitUserTombstone(ctx context.Context, in controlplane.UserTombstone) (*sync.SubmitOpResponse, oplog.Hash, error)
	SubmitDevicePut(ctx context.Context, in controlplane.DevicePut) (*sync.SubmitOpResponse, oplog.Hash, error)
	SubmitDeviceTombstone(ctx context.Context, in controlplane.DeviceTombstone) (*sync.SubmitOpResponse, oplog.Hash, error)
	SubmitDeviceRevoke(ctx context.Context, in controlplane.DeviceRevoke) (*sync.SubmitOpResponse, oplog.Hash, error)
}

// SubmitterResolver returns the delegated user/device Submitter for networkID.
type SubmitterResolver func(ctx context.Context, networkID string) (Submitter, error)

// NetworkLister lists network IDs that have a configured authority signer.
type NetworkLister func(ctx context.Context) ([]string, error)

// Service implements authorized user and device reads and delegated oplog
// mutations. The authority oplog is the only source of truth; mutating
// handlers project evaluated oplog state into Store and never write state
// that core/oplog.Evaluator did not produce.
type Service struct {
	store         Store
	auditor       AuditStore
	resolver      SubmitterResolver
	networkLister NetworkLister
	policy        *authz.Policy
	clock         domain.Clock
	rng           io.Reader

	hlcMu     gosync.Mutex
	lastHLC   uint64
	waitRetry func(ctx context.Context, attempt int, delay time.Duration) error
}

// NewService constructs a users Service. resolver may be nil; read endpoints
// continue to serve the last projected DB state while mutations and sync fail
// closed with domain.ErrUnavailable.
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
		store:    store,
		auditor:  auditor,
		resolver: resolver,
		policy:   policy,
		clock:    clock,
		rng:      rng,
	}
}

// SetNetworkLister configures the callback used by ProjectAllNetworks to
// discover networks with configured signers.
func (s *Service) SetNetworkLister(fn NetworkLister) {
	s.networkLister = fn
}

// ProjectNetwork syncs the trust chain and oplog for networkID from its
// authority, evaluates winner state with core/oplog.Evaluator, and applies the
// projection idempotently to the store.
func (s *Service) ProjectNetwork(ctx context.Context, networkID string) (*Projection, error) {
	submitter, err := s.resolveSubmitter(ctx, networkID)
	if err != nil {
		return nil, err
	}
	return s.projectFromSubmitter(ctx, networkID, submitter)
}

// ProjectAllNetworks projects every network returned by the configured
// NetworkLister. Unreachable authorities are recorded in Errors without
// modifying existing projected DB rows.
func (s *Service) ProjectAllNetworks(ctx context.Context) ProjectReport {
	var report ProjectReport
	if s.networkLister == nil {
		return report
	}
	networks, err := s.networkLister(ctx)
	if err != nil {
		report.Errors = append(report.Errors, err)
		return report
	}
	report.Networks = len(networks)
	for _, netID := range networks {
		if _, err := s.ProjectNetwork(ctx, netID); err != nil {
			report.Failed++
			report.Errors = append(report.Errors, fmt.Errorf("project network %s: %w", netID, err))
			continue
		}
		report.Projected++
	}
	return report
}

type watermarkSyncer interface {
	SyncOplogWithWatermark(ctx context.Context, minWatermark *controlplane.ProjectionWatermark) (*controlplane.OplogSnapshot, error)
}

func (s *Service) tryProjectFromSubmitter(ctx context.Context, networkID string, submitter Submitter) (applied *Projection, firstWM *controlplane.ProjectionWatermark, err error) {
	for attempt := range maxProjectionAttempts {
		if err := ctx.Err(); err != nil {
			return nil, firstWM, err
		}
		wm, err := s.store.GetProjectionWatermark(ctx, networkID)
		if err != nil {
			return nil, firstWM, err
		}
		if attempt == 0 {
			firstWM = wm
		}
		snap, err := s.syncSnapshot(ctx, submitter, wm)
		if err != nil {
			return nil, firstWM, fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
		}
		proj, err := EvaluateProjection(snap, s.clock.NowUTC(ctx))
		if err != nil {
			return nil, firstWM, err
		}
		err = s.store.ApplyProjection(ctx, networkID, proj)
		if err == nil {
			s.advanceHLC(proj.MaxHLC)
			return proj, firstWM, nil
		}
		if errors.Is(err, ErrStaleProjection) && attempt+1 < maxProjectionAttempts {
			if wErr := s.waitForRetry(ctx, attempt); wErr != nil {
				return nil, firstWM, wErr
			}
			continue
		}
		return nil, firstWM, err
	}
	return nil, firstWM, ErrStaleProjection
}

func (s *Service) syncSnapshot(ctx context.Context, submitter Submitter, wm *controlplane.ProjectionWatermark) (*controlplane.OplogSnapshot, error) {
	if ws, ok := submitter.(watermarkSyncer); ok {
		return ws.SyncOplogWithWatermark(ctx, wm)
	}
	return submitter.SyncOplog(ctx)
}

func (s *Service) waitForRetry(ctx context.Context, attempt int) error {
	delay := domain.BackoffDelay(attempt, projectionRetryBaseDelay, projectionRetryMaxDelay, s.rng)
	if s.waitRetry != nil {
		return s.waitRetry(ctx, attempt, delay)
	}
	return domain.SleepContext(ctx, delay)
}

func (s *Service) projectFromSubmitter(ctx context.Context, networkID string, submitter Submitter) (*Projection, error) {
	applied, _, err := s.tryProjectFromSubmitter(ctx, networkID, submitter)
	return applied, err
}

func (s *Service) projectForPrep(ctx context.Context, networkID string, submitter Submitter) (*Projection, error) {
	applied, firstWM, err := s.tryProjectFromSubmitter(ctx, networkID, submitter)
	if err == nil {
		return applied, nil
	}
	if errors.Is(err, ErrStaleProjection) {
		if curWM, wmErr := s.store.GetProjectionWatermark(ctx, networkID); wmErr == nil && curWM != nil && !watermarksEqual(firstWM, curWM) {
			s.advanceHLC(curWM.MaxHLC)
			return &Projection{MaxHLC: curWM.MaxHLC}, nil
		}
	}
	return nil, err
}

func watermarksEqual(a, b *controlplane.ProjectionWatermark) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.OpCount == b.OpCount &&
		a.MaxHLC == b.MaxHLC &&
		a.ChainHead == b.ChainHead &&
		bytes.Equal(a.OpsDigest, b.OpsDigest)
}

// ListUsers returns users in networkID from the projected store, optionally
// filtered by status.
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

// GetUser returns a single projected user in networkID.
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
// op via the delegated signer, projects the authoritative oplog, verifies the
// op took effect, and records an audit row.
func (s *Service) CreateUser(ctx context.Context, sub *authz.Subject, networkID string, in CreateUserInput, remoteIP string) (User, error) {
	if err := s.policy.AuthorizeNetwork(sub, networkID, authz.PermUsersCreate); err != nil {
		return User{}, domain.BeforeMutation(err)
	}
	displayName, statusStr, statusCode, groupBytes, _, tags, err := validateCreateUserInput(in)
	if err != nil {
		return User{}, domain.BeforeMutation(err)
	}
	submitter, err := s.resolveSubmitter(ctx, networkID)
	if err != nil {
		return User{}, domain.BeforeMutation(err)
	}
	kd := submitter.KeyDef()
	hasWrite := kd.HasScope(usersWriteScope)
	if !hasWrite && !kd.HasScope(usersCreateScope) {
		return User{}, domain.BeforeMutation(fmt.Errorf("%w: %w", domain.ErrUnavailable, signing.ErrMissingScope))
	}
	if !hasWrite {
		if err := rejectCreateOnlyUserFields(in.Groups != nil, in.Tags != nil); err != nil {
			return User{}, domain.BeforeMutation(err)
		}
	}

	preProj, err := s.projectForPrep(ctx, networkID, submitter)
	if err != nil {
		return User{}, domain.BeforeMutation(err)
	}

	nonce := make([]byte, idNonceLen)
	if _, err := io.ReadFull(s.rng, nonce); err != nil {
		return User{}, domain.BeforeMutation(err)
	}
	kid := submitter.KeyID()
	userIDBytes := oplog.CreatorID(oplog.LabelUserID, kid[:], nonce)
	userIDHex := hex.EncodeToString(userIDBytes)

	now := s.clock.NowUTC(ctx)
	opTime := s.nextHLCAfter(now, preProj.MaxHLC)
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
	if hasWrite && len(groupBytes) > 0 {
		put.SetGroups = true
		put.Groups = groupBytes
	}
	if hasWrite && len(tags) > 0 {
		put.SetTags = true
		put.Tags = tags
	}

	resp, opHash, err := submitter.SubmitUserPut(ctx, put)
	if err != nil {
		_ = s.appendAudit(ctx, sub, networkID, "user.created", audit.OutcomeFailure, "user", userIDHex, remoteIP, map[string]any{
			"user_id": userIDHex,
			"status":  statusStr,
		})
		failure := mapSubmitError(err)
		if controlplane.FailedBeforeSubmit(resp, opHash, err) {
			return User{}, domain.BeforeMutation(failure)
		}
		return User{}, failure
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
	proj, err := s.confirmProjection(ctx, networkID, submitter)
	var created User
	if err == nil {
		created, err = evalCreatedUser(proj, userIDHex, opHashHex)
	}
	if err != nil {
		_ = s.appendAudit(ctx, sub, networkID, "user.created", audit.OutcomeFailure, "user", userIDHex, remoteIP, map[string]any{
			"user_id": userIDHex,
			"status":  statusStr,
		})
		return User{}, err
	}
	if err := s.appendAudit(ctx, sub, networkID, "user.created", audit.OutcomeSuccess, "user", userIDHex, remoteIP, map[string]any{
		"user_id":       userIDHex,
		"status":        created.Status,
		"submit_status": resp.Status,
	}); err != nil {
		return User{}, err
	}
	return created, nil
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

	submitter, existing, preProj, err := s.syncAndGetUser(ctx, networkID, userID)
	if err != nil {
		return User{}, err
	}
	if existing.Revoked {
		return User{}, domain.ErrConflict
	}

	kd := submitter.KeyDef()
	kid := submitter.KeyID()
	kidHex := hex.EncodeToString(kid[:])

	hasWrite := kd.HasScope(usersWriteScope)
	hasCreate := kd.HasScope(usersCreateScope)
	if !hasWrite && !hasCreate {
		return User{}, fmt.Errorf("%w: %w", domain.ErrUnavailable, signing.ErrMissingScope)
	}

	var creatorKeyBytes, nonceBytes []byte
	var deps []oplog.Hash
	if !hasWrite {
		if err := rejectCreateOnlyUserFields(parsed.setGroups, parsed.setTags); err != nil {
			return User{}, domain.BeforeMutation(err)
		}
		creatorKeyBytes, nonceBytes, deps, err = resolveCreateScopedUserMeta(existing, kid, kidHex)
		if err != nil {
			return User{}, err
		}
	}

	now := s.clock.NowUTC(ctx)
	opTime := s.nextHLCAfter(now, max(existing.OpTime, preProj.MaxHLC))
	put := controlplane.UserPut{
		UserID:     userIDBytes,
		CreatorKey: creatorKeyBytes,
		IDNonce:    nonceBytes,
		Deps:       deps,
		Time:       opTime,
	}
	if parsed.displayName != nil {
		put.DisplayName = parsed.displayName
	}
	if parsed.statusStr != "" {
		put.Status = parsed.statusCode
	}
	if parsed.bumpCredGen {
		if existing.CredGen >= math.MaxInt64 {
			return User{}, domain.ErrConflict
		}
		nextGen := existing.CredGen + 1
		put.CredGen = &nextGen
		if parsed.credGrace != nil {
			put.CredGrace = parsed.credGrace
		}
	}
	if parsed.setGroups {
		put.SetGroups = true
		put.Groups = parsed.groupBytes
	}
	if parsed.setTags {
		put.SetTags = true
		put.Tags = parsed.tags
	}

	action := "user.updated"
	targetStatus := existing.Status
	if parsed.statusStr != "" {
		targetStatus = parsed.statusStr
	}
	if parsed.statusStr == UserStatusSuspended && existing.Status != UserStatusSuspended {
		action = "user.suspended"
	} else if parsed.statusStr == UserStatusActive && existing.Status != UserStatusActive {
		action = "user.activated"
	}

	resp, opHash, err := submitter.SubmitUserPut(ctx, put)
	if err != nil {
		_ = s.appendAudit(ctx, sub, networkID, action, audit.OutcomeFailure, "user", userID, remoteIP, map[string]any{
			"user_id": userID,
			"status":  targetStatus,
		})
		return User{}, mapSubmitError(err)
	}
	if resp == nil {
		return User{}, fmt.Errorf("%w: empty submit response", domain.ErrUnavailable)
	}
	if resp.Status == sync.SubmitRejected {
		_ = s.appendAudit(ctx, sub, networkID, action, audit.OutcomeFailure, "user", userID, remoteIP, map[string]any{
			"user_id": userID,
			"status":  targetStatus,
			"reason":  resp.Reason,
		})
		return User{}, fmt.Errorf("%w: authority rejected user update", domain.ErrConflict)
	}

	opHashHex := hex.EncodeToString(opHash[:])
	proj, err := s.confirmProjection(ctx, networkID, submitter)
	var projected User
	if err == nil {
		projected, err = evalUpdatedUser(proj, userID, opHashHex)
	}
	if err != nil {
		_ = s.appendAudit(ctx, sub, networkID, action, audit.OutcomeFailure, "user", userID, remoteIP, map[string]any{
			"user_id": userID,
			"status":  targetStatus,
		})
		return User{}, err
	}
	if err := s.appendAudit(ctx, sub, networkID, action, audit.OutcomeSuccess, "user", userID, remoteIP, map[string]any{
		"user_id":       userID,
		"status":        projected.Status,
		"cred_gen":      projected.CredGen,
		"submit_status": resp.Status,
	}); err != nil {
		return User{}, err
	}
	return projected, nil
}

// RevokeUser submits an EntityUser Tombstone op (requires users:write on a
// delegated admin key; fails closed on users:create-only keys), projects the
// authoritative oplog, verifies the user is revoked/tombstoned, and records an
// audit entry. Revoke is never blocked by local reservations.
func (s *Service) RevokeUser(ctx context.Context, sub *authz.Subject, networkID, userID, remoteIP string) error {
	if err := s.policy.AuthorizeNetwork(sub, networkID, authz.PermUsersRevoke); err != nil {
		return err
	}
	userIDBytes, err := decodeLowerHex(userID, 1, maxEntityIDLen, "userId")
	if err != nil {
		return err
	}

	submitter, existing, preProj, err := s.syncAndGetUser(ctx, networkID, userID)
	if err != nil {
		return err
	}
	if existing.Revoked {
		return domain.ErrConflict
	}

	kd := submitter.KeyDef()
	if !kd.HasScope(usersWriteScope) {
		return fmt.Errorf("%w: %w: need %q", domain.ErrUnavailable, signing.ErrMissingScope, usersWriteScope)
	}

	now := s.clock.NowUTC(ctx)
	opTime := s.nextHLCAfter(now, max(existing.OpTime, preProj.MaxHLC))
	tomb := controlplane.UserTombstone{
		UserID: userIDBytes,
		Time:   opTime,
	}
	if existing.OpHash != "" {
		if raw, decErr := hex.DecodeString(existing.OpHash); decErr == nil && len(raw) == 32 {
			tomb.Deps = []oplog.Hash{oplog.Hash(raw)}
		}
	}

	resp, opHash, err := submitter.SubmitUserTombstone(ctx, tomb)
	if err != nil {
		_ = s.appendAudit(ctx, sub, networkID, "user.revoked", audit.OutcomeFailure, "user", userID, remoteIP, map[string]any{
			"user_id": userID,
		})
		return mapSubmitError(err)
	}
	if resp == nil {
		return fmt.Errorf("%w: empty submit response", domain.ErrUnavailable)
	}
	if resp.Status == sync.SubmitRejected {
		_ = s.appendAudit(ctx, sub, networkID, "user.revoked", audit.OutcomeFailure, "user", userID, remoteIP, map[string]any{
			"user_id": userID,
			"reason":  resp.Reason,
		})
		return fmt.Errorf("%w: authority rejected user revocation", domain.ErrConflict)
	}

	opHashHex := hex.EncodeToString(opHash[:])
	proj, err := s.confirmProjection(ctx, networkID, submitter)
	if err == nil {
		err = evalRevokedUser(proj, userID, opHashHex)
	}
	if err != nil {
		_ = s.appendAudit(ctx, sub, networkID, "user.revoked", audit.OutcomeFailure, "user", userID, remoteIP, map[string]any{
			"user_id": userID,
		})
		return err
	}
	return s.appendAudit(ctx, sub, networkID, "user.revoked", audit.OutcomeSuccess, "user", userID, remoteIP, map[string]any{
		"user_id":       userID,
		"submit_status": resp.Status,
	})
}

// ListDevices returns all projected devices registered to userID in networkID.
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
// syncs the authoritative oplog, atomically allocates the next per-user slot,
// signs and submits a creator-derived EntityDevice Put op, projects the
// authoritative oplog, verifies the op took effect, and records an audit entry.
func (s *Service) CreateDevice(ctx context.Context, sub *authz.Subject, networkID, userID string, in CreateDeviceInput, remoteIP string) (Device, error) {
	if err := s.policy.AuthorizeNetwork(sub, networkID, authz.PermDevicesCreate); err != nil {
		return Device{}, domain.BeforeMutation(err)
	}
	userIDBytes, err := decodeLowerHex(userID, 1, maxEntityIDLen, "userId")
	if err != nil {
		return Device{}, domain.BeforeMutation(err)
	}
	kindCode, label, boxKeyBytes, _, err := validateCreateDeviceInput(in)
	if err != nil {
		return Device{}, domain.BeforeMutation(err)
	}

	submitter, existingUser, preProj, err := s.syncAndGetUser(ctx, networkID, userID)
	if err != nil {
		return Device{}, domain.BeforeMutation(err)
	}
	if existingUser.Revoked {
		return Device{}, domain.BeforeMutation(domain.ErrConflict)
	}

	kd := submitter.KeyDef()
	kid := submitter.KeyID()
	kidHex := hex.EncodeToString(kid[:])

	hasWrite := kd.HasScope(usersWriteScope)
	hasCreate := kd.HasScope(usersCreateScope)
	if !hasWrite && !hasCreate {
		return Device{}, domain.BeforeMutation(fmt.Errorf("%w: %w", domain.ErrUnavailable, signing.ErrMissingScope))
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
			return Device{}, domain.BeforeMutation(fmt.Errorf("%w: %w: users:create key cannot add device to user created by another key", domain.ErrUnavailable, signing.ErrMissingScope))
		}
	}

	nonce := make([]byte, idNonceLen)
	if _, err := io.ReadFull(s.rng, nonce); err != nil {
		return Device{}, domain.BeforeMutation(err)
	}
	deviceIDBytes := oplog.CreatorID(oplog.LabelDeviceID, kid[:], nonce)
	deviceIDHex := hex.EncodeToString(deviceIDBytes)

	now := s.clock.NowUTC(ctx)
	resv, err := s.store.ReserveDeviceSlot(ctx, networkID, userID, deviceIDHex, now.UnixMilli())
	if err != nil {
		if errors.Is(err, domain.ErrConflict) || errors.Is(err, domain.ErrNotFound) || errors.Is(err, domain.ErrInvalidInput) {
			return Device{}, domain.BeforeMutation(err)
		}
		return Device{}, err
	}

	slot := resv.Slot
	var slotGen uint64
	manual := in.Manual
	opTime := s.nextHLCAfter(now, max(existingUser.OpTime, preProj.MaxHLC))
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
		failure := mapSubmitError(err)
		if controlplane.FailedBeforeSubmit(resp, opHash, err) {
			if releaseErr := s.store.ReleaseDeviceSlotReservation(context.WithoutCancel(ctx), networkID, deviceIDHex); releaseErr != nil {
				failure = errors.Join(failure, releaseErr)
			} else {
				failure = domain.BeforeMutation(failure)
			}
		}
		_ = s.appendAudit(ctx, sub, networkID, "device.created", audit.OutcomeFailure, "device", deviceIDHex, remoteIP, map[string]any{
			"user_id":   userID,
			"device_id": deviceIDHex,
			"kind":      in.Kind,
			"slot":      slot,
			"manual":    in.Manual,
		})
		return Device{}, failure
	}
	if resp == nil {
		return Device{}, fmt.Errorf("%w: empty submit response", domain.ErrUnavailable)
	}
	if resp.Status == sync.SubmitRejected {
		_ = s.store.ReleaseDeviceSlotReservation(context.WithoutCancel(ctx), networkID, deviceIDHex)
		_ = s.appendAudit(ctx, sub, networkID, "device.created", audit.OutcomeFailure, "device", deviceIDHex, remoteIP, map[string]any{
			"user_id":   userID,
			"device_id": deviceIDHex,
			"kind":      in.Kind,
			"slot":      slot,
			"reason":    resp.Reason,
		})
		return Device{}, fmt.Errorf("%w: authority rejected device create", domain.ErrConflict)
	}

	opHashHex := hex.EncodeToString(opHash[:])
	proj, err := s.confirmProjection(ctx, networkID, submitter)
	var (
		dev         Device
		releaseSlot bool
	)
	if err == nil {
		dev, releaseSlot, err = evalCreatedDevice(proj, userID, deviceIDHex, opHashHex)
	}
	if err != nil {
		if releaseSlot {
			_ = s.store.ReleaseDeviceSlotReservation(context.WithoutCancel(ctx), networkID, deviceIDHex)
		}
		_ = s.appendAudit(ctx, sub, networkID, "device.created", audit.OutcomeFailure, "device", deviceIDHex, remoteIP, map[string]any{
			"user_id":   userID,
			"device_id": deviceIDHex,
			"kind":      in.Kind,
			"slot":      slot,
			"manual":    in.Manual,
		})
		return Device{}, err
	}
	if err := s.appendAudit(ctx, sub, networkID, "device.created", audit.OutcomeSuccess, "device", deviceIDHex, remoteIP, map[string]any{
		"user_id":       userID,
		"device_id":     deviceIDHex,
		"kind":          dev.Kind,
		"slot":          dev.Slot,
		"manual":        dev.Manual,
		"submit_status": resp.Status,
	}); err != nil {
		return Device{}, err
	}
	return dev, nil
}

// RevokeDevice revokes (permanent) or tombstones deviceID in networkID.
// Requires users:write on a delegated admin key; fails closed on
// users:create-only keys (ADR-0041 addendum). Revoke is never blocked by local
// reservations.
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

	submitter, existing, preProj, err := s.syncAndGetDevice(ctx, networkID, deviceID)
	if err != nil {
		return err
	}
	if existing.Revoked {
		return domain.ErrConflict
	}

	kd := submitter.KeyDef()
	if !kd.HasScope(usersWriteScope) {
		return fmt.Errorf("%w: %w: need %q", domain.ErrUnavailable, signing.ErrMissingScope, usersWriteScope)
	}

	var deps []oplog.Hash
	if existing.OpHash != "" {
		if raw, decErr := hex.DecodeString(existing.OpHash); decErr == nil && len(raw) == 32 {
			deps = []oplog.Hash{oplog.Hash(raw)}
		}
	}

	now := s.clock.NowUTC(ctx)
	opTime := s.nextHLCAfter(now, max(existing.OpTime, preProj.MaxHLC))

	var (
		resp   *sync.SubmitOpResponse
		opHash oplog.Hash
	)
	if mode == RevokeModeTombstone {
		resp, opHash, err = submitter.SubmitDeviceTombstone(ctx, controlplane.DeviceTombstone{
			DeviceID: deviceIDBytes,
			Deps:     deps,
			Time:     opTime,
		})
	} else {
		resp, opHash, err = submitter.SubmitDeviceRevoke(ctx, controlplane.DeviceRevoke{
			DeviceID: deviceIDBytes,
			Deps:     deps,
			Time:     opTime,
		})
	}
	if err != nil {
		_ = s.appendAudit(ctx, sub, networkID, "device.revoked", audit.OutcomeFailure, "device", deviceID, remoteIP, map[string]any{
			"user_id":   existing.UserID,
			"device_id": deviceID,
			"mode":      mode,
		})
		return mapSubmitError(err)
	}
	if resp == nil {
		return fmt.Errorf("%w: empty submit response", domain.ErrUnavailable)
	}
	if resp.Status == sync.SubmitRejected {
		_ = s.appendAudit(ctx, sub, networkID, "device.revoked", audit.OutcomeFailure, "device", deviceID, remoteIP, map[string]any{
			"user_id":   existing.UserID,
			"device_id": deviceID,
			"mode":      mode,
			"reason":    resp.Reason,
		})
		return fmt.Errorf("%w: authority rejected device revocation", domain.ErrConflict)
	}

	opHashHex := hex.EncodeToString(opHash[:])
	proj, err := s.confirmProjection(ctx, networkID, submitter)
	if err == nil {
		err = evalRevokedDevice(proj, deviceID, mode, opHashHex)
	}
	if err != nil {
		_ = s.appendAudit(ctx, sub, networkID, "device.revoked", audit.OutcomeFailure, "device", deviceID, remoteIP, map[string]any{
			"user_id":   existing.UserID,
			"device_id": deviceID,
			"mode":      mode,
		})
		return err
	}
	return s.appendAudit(ctx, sub, networkID, "device.revoked", audit.OutcomeSuccess, "device", deviceID, remoteIP, map[string]any{
		"user_id":       existing.UserID,
		"device_id":     deviceID,
		"mode":          mode,
		"submit_status": resp.Status,
	})
}

func (s *Service) confirmProjection(ctx context.Context, networkID string, submitter Submitter) (*Projection, error) {
	proj, err := s.projectFromSubmitter(ctx, networkID, submitter)
	if err == nil {
		return proj, nil
	}
	if !errors.Is(err, ErrStaleProjection) {
		return nil, unconfirmed(err)
	}
	// ApplyProjection lost a DB watermark race or refused an unrevoke; perform a
	// fresh authority sync without applying to DB and evaluate our op there.
	freshProj, syncErr := s.syncFreshProjection(ctx, networkID, submitter)
	if syncErr != nil {
		return nil, unconfirmed(syncErr)
	}
	s.advanceHLC(freshProj.MaxHLC)
	return freshProj, nil
}

// unconfirmed hides domain sentinels carried by cause, so that an accepted op is
// never reported as 404, 409 or 422. Context errors stay visible to callers.
func unconfirmed(cause error) error {
	for _, ctxErr := range []error{context.Canceled, context.DeadlineExceeded} {
		if errors.Is(cause, ctxErr) {
			return fmt.Errorf("%w: %w", ErrOutcomeUnconfirmed, ctxErr)
		}
	}
	return fmt.Errorf("%w: %v", ErrOutcomeUnconfirmed, cause) //nolint:errorlint // wrapping would expose cause sentinels
}

func (s *Service) syncFreshProjection(ctx context.Context, networkID string, submitter Submitter) (*Projection, error) {
	wm, err := s.store.GetProjectionWatermark(ctx, networkID)
	if err != nil {
		return nil, err
	}
	snap, err := s.syncSnapshot(ctx, submitter, wm)
	if err != nil {
		return nil, err
	}
	return EvaluateProjection(snap, s.clock.NowUTC(ctx))
}

func evalCreatedUser(proj *Projection, userIDHex, opHashHex string) (User, error) {
	if !proj.HasValidOp(opHashHex) {
		return User{}, fmt.Errorf("%w: user create op not yet visible in authority oplog", ErrOutcomeUnconfirmed)
	}
	if !proj.UserOpWon(userIDHex, opHashHex) {
		return User{}, fmt.Errorf("%w: user create op did not take effect", domain.ErrConflict)
	}
	created, ok := proj.ActiveUser(userIDHex)
	if !ok {
		return User{}, fmt.Errorf("%w: user create op did not take effect", domain.ErrConflict)
	}
	return created, nil
}

func evalUpdatedUser(proj *Projection, userID, opHashHex string) (User, error) {
	if !proj.HasValidOp(opHashHex) {
		return User{}, fmt.Errorf("%w: user update op not yet visible in authority oplog", ErrOutcomeUnconfirmed)
	}
	if !proj.UserOpWon(userID, opHashHex) {
		return User{}, fmt.Errorf("%w: user update op did not take effect", domain.ErrConflict)
	}
	projected, ok := proj.ActiveUser(userID)
	if !ok {
		return User{}, fmt.Errorf("%w: user update op did not take effect", domain.ErrConflict)
	}
	return projected, nil
}

func evalRevokedUser(proj *Projection, userID, opHashHex string) error {
	if !proj.HasValidOp(opHashHex) {
		return fmt.Errorf("%w: user revocation op not yet visible in authority oplog", ErrOutcomeUnconfirmed)
	}
	outcome, ok := proj.UserOutcome(userID)
	if !ok || outcome.Kind != OutcomeRevoked || outcome.OpHash != opHashHex {
		return fmt.Errorf("%w: user revocation op did not take effect", domain.ErrConflict)
	}
	return nil
}

func evalCreatedDevice(proj *Projection, userID, deviceIDHex, opHashHex string) (dev Device, releaseSlot bool, err error) {
	if !proj.HasValidOp(opHashHex) {
		return Device{}, false, fmt.Errorf("%w: device create op not yet visible in authority oplog", ErrOutcomeUnconfirmed)
	}
	userOutcome, uOK := proj.UserOutcome(userID)
	if !uOK || userOutcome.Kind != OutcomeActive || !proj.DeviceOpWon(deviceIDHex, opHashHex) {
		return Device{}, true, fmt.Errorf("%w: device create op did not take effect", domain.ErrConflict)
	}
	dev, ok := proj.ActiveDevice(deviceIDHex)
	if !ok {
		return Device{}, true, fmt.Errorf("%w: device create op did not take effect", domain.ErrConflict)
	}
	return dev, false, nil
}

func evalRevokedDevice(proj *Projection, deviceID, mode, opHashHex string) error {
	if !proj.HasValidOp(opHashHex) {
		return fmt.Errorf("%w: device revocation op not yet visible in authority oplog", ErrOutcomeUnconfirmed)
	}
	outcome, ok := proj.DeviceOutcome(deviceID)
	effective := ok && outcome.Kind == OutcomeRevoked && (mode == RevokeModeRevoke && outcome.Permanent || outcome.OpHash == opHashHex)
	if !effective {
		return fmt.Errorf("%w: device revocation op did not take effect", domain.ErrConflict)
	}
	return nil
}

func (s *Service) syncAndGetUser(ctx context.Context, networkID, userID string) (Submitter, User, *Projection, error) {
	submitter, err := s.resolveSubmitter(ctx, networkID)
	if err != nil {
		// Unknown users answer 404 even when the signer/authority is unavailable.
		if _, gErr := s.store.GetUser(ctx, networkID, userID); errors.Is(gErr, domain.ErrNotFound) {
			return nil, User{}, nil, domain.ErrNotFound
		}
		return nil, User{}, nil, err
	}
	proj, err := s.projectForPrep(ctx, networkID, submitter)
	if err != nil {
		if _, gErr := s.store.GetUser(ctx, networkID, userID); errors.Is(gErr, domain.ErrNotFound) {
			return nil, User{}, nil, domain.ErrNotFound
		}
		return nil, User{}, nil, err
	}
	u, err := s.store.GetUser(ctx, networkID, userID)
	if err != nil {
		return nil, User{}, nil, err
	}
	return submitter, u, proj, nil
}

func (s *Service) syncAndGetDevice(ctx context.Context, networkID, deviceID string) (Submitter, Device, *Projection, error) {
	submitter, err := s.resolveSubmitter(ctx, networkID)
	if err != nil {
		if _, gErr := s.store.GetDevice(ctx, networkID, deviceID); errors.Is(gErr, domain.ErrNotFound) {
			return nil, Device{}, nil, domain.ErrNotFound
		}
		return nil, Device{}, nil, err
	}
	proj, err := s.projectForPrep(ctx, networkID, submitter)
	if err != nil {
		if _, gErr := s.store.GetDevice(ctx, networkID, deviceID); errors.Is(gErr, domain.ErrNotFound) {
			return nil, Device{}, nil, domain.ErrNotFound
		}
		return nil, Device{}, nil, err
	}
	d, err := s.store.GetDevice(ctx, networkID, deviceID)
	if err != nil {
		return nil, Device{}, nil, err
	}
	return submitter, d, proj, nil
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

func rejectCreateOnlyUserFields(hasGroups, hasTags bool) error {
	if hasGroups {
		return &domain.ValidationError{Field: "groups", Message: "setting user groups requires the users:write scope"}
	}
	if hasTags {
		return &domain.ValidationError{Field: "tags", Message: "setting user tags requires the users:write scope"}
	}
	return nil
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

func mapSubmitError(err error) error {
	if errors.Is(err, controlplane.ErrPendingOpExists) || errors.Is(err, controlplane.ErrChainConflict) {
		return fmt.Errorf("%w: %w", domain.ErrConflict, err)
	}
	if errors.Is(err, controlplane.ErrAmbiguousSubmit) ||
		errors.Is(err, controlplane.ErrOplogSyncFailed) ||
		errors.Is(err, signing.ErrMissingScope) ||
		errors.Is(err, signing.ErrForbiddenScope) ||
		errors.Is(err, signing.ErrKeyExpired) {
		return fmt.Errorf("%w: %w", domain.ErrUnavailable, err)
	}
	return err
}
