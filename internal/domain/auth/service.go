package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/audit"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/fleet"
	"meshvpn.local/admin-api/internal/domain/realtime"
)

// Validation bounds for operator credentials, handles, and network IDs.
const (
	MinPasswordLen   = 12
	MaxPasswordBytes = 72
	MaxHandleLen     = 128
	MaxNetworkIDLen  = 128
)

var validHandle = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$`)

// TxRunner runs fn inside a database transaction.
type TxRunner interface {
	InTx(ctx context.Context, fn func(ctx context.Context) error) error
}

// PasswordHasher hides the concrete password hashing algorithm (Laravel bcrypt).
type PasswordHasher interface {
	Make(ctx context.Context, plain string) (string, error)
	Check(plain, hashed string) bool
	NeedsRehash(ctx context.Context, hashed string) bool
}

// LoginRateLimiter enforces independent account and IP rate limits on login.
type LoginRateLimiter interface {
	// CheckBlocked rejects permanently blocked addresses before any DB lookup.
	CheckBlocked(ipKey string) error
	// AllowDeviceToken enforces a strict per-cookie ceiling before querying
	// operator_devices for a server-signed device cookie.
	AllowDeviceToken(ctx context.Context, tokenHash string) error
	// AllowLogin enforces blocked addresses, the per-IP ceiling, per-(account,
	// source) pair limit, and per-account limit for callers without a valid
	// device cookie.
	AllowLogin(ctx context.Context, accountKey, ipKey string) error
	// AllowAccountLogin enforces the per-(account, source) and per-account
	// buckets without consuming or being blocked by login:ip.
	AllowAccountLogin(ctx context.Context, accountKey, ipKey string) error
	ClearAccount(ctx context.Context, accountKey string) error
	// AllowDeviceBucket enforces the strict per-account device bucket for a
	// request presenting a valid device cookie of the handle, independent of
	// strangers exhausting the shared per-IP bucket behind a NAT or IPv6 /64.
	AllowDeviceBucket(ctx context.Context, accountKey string) error
}

// Store persists operators, sessions, grants, and audit log rows.
type Store interface {
	FindOperatorByHandle(ctx context.Context, handle string) (Operator, error)
	FindOperatorByID(ctx context.Context, id int64) (Operator, error)
	// LockOperator reads the operator inside a transaction and blocks
	// concurrent updates of it until that transaction ends.
	LockOperator(ctx context.Context, id int64) (Operator, error)
	CreateOperator(ctx context.Context, op *Operator) error
	UpdateOperatorPasswordHash(ctx context.Context, operatorID int64, passwordHash string, updatedAt time.Time) error
	// DisableOperator marks operatorID disabled; an already disabled operator
	// keeps its original timestamp.
	DisableOperator(ctx context.Context, operatorID int64, disabledAt time.Time) error
	ListOperatorNetworkGrants(ctx context.Context, operatorID int64) (map[string]authz.Role, error)
	GetNetworkForOperator(ctx context.Context, operatorID int64, networkID string) (fleet.Network, error)
	GrantNetworkAccess(ctx context.Context, operatorID int64, networkID string, role authz.Role, createdAt time.Time) error
	CreateSession(ctx context.Context, sess *Session) error
	FindSessionByTokenHash(ctx context.Context, tokenHash string) (Session, error)
	FindSessionByID(ctx context.Context, sessionID int64) (Session, error)
	RevokeSession(ctx context.Context, sessionID int64, revokedAt time.Time) error
	// ListActiveOperatorSessions returns up to limit sessions of operatorID that
	// are neither revoked nor expired at now, newest first.
	ListActiveOperatorSessions(ctx context.Context, operatorID int64, now time.Time, limit int) ([]Session, error)
	// ListActiveOperatorSessionsForNetworks returns up to limit active sessions
	// of operatorID restricted to networkIDs, newest first.
	ListActiveOperatorSessionsForNetworks(ctx context.Context, operatorID int64, networkIDs []string, now time.Time, limit int) ([]Session, error)
	AppendAudit(ctx context.Context, entry audit.Entry) error
	CreateDevice(ctx context.Context, dev *Device) error
	FindDeviceByTokenHash(ctx context.Context, tokenHash string) (Device, error)
	TouchDevice(ctx context.Context, deviceID int64, usedAt time.Time) error
	// PruneOperatorDevices deletes the revoked and expired devices of
	// operatorID and all but the keep most recently used live ones.
	PruneOperatorDevices(ctx context.Context, operatorID int64, now time.Time, keep int) error
	// RevokeOperatorDevices revokes every active device of operatorID.
	RevokeOperatorDevices(ctx context.Context, operatorID int64, revokedAt time.Time) error
	// RevokeOperatorSessions revokes every session of operatorID that is not
	// revoked yet, so a later re-enable cannot revive them.
	RevokeOperatorSessions(ctx context.Context, operatorID int64, revokedAt time.Time) error
}

// DefaultRealtimeMaxTTL bounds how long a realtime WebSocket subscription may
// remain open before the client must re-authorize with a live session token.
const DefaultRealtimeMaxTTL = 1 * time.Hour

type realtimeLease struct {
	SessionID    int64
	OperatorID   int64
	NetworkID    string
	AuthorizedAt time.Time
}

// Service implements operator authentication, session lifecycle, and creation.
type Service struct {
	tx             TxRunner
	store          Store
	hasher         PasswordHasher
	limiter        LoginRateLimiter
	policy         *authz.Policy
	clock          domain.Clock
	sessionTTL     time.Duration
	deviceTTL      time.Duration
	terminator     realtime.SessionTerminator
	realtimeMaxTTL time.Duration

	realtimeMu       sync.Mutex
	realtimeSessions map[int64]realtimeLease
	pendingTerminate map[int64]struct{}

	tokenKeyMu sync.RWMutex
	tokenKeys  [][]byte

	dummyMu   sync.Mutex
	dummyHash string
}

// NewService constructs an auth Service.
func NewService(
	tx TxRunner,
	store Store,
	hasher PasswordHasher,
	limiter LoginRateLimiter,
	policy *authz.Policy,
	clock domain.Clock,
	sessionTTL time.Duration,
) *Service {
	if clock == nil {
		clock = domain.SystemClock{}
	}
	if sessionTTL <= 0 {
		sessionTTL = 12 * time.Hour
	}
	ephemeralKey := make([]byte, 32)
	_, _ = rand.Read(ephemeralKey)
	return &Service{
		tx:               tx,
		store:            store,
		hasher:           hasher,
		limiter:          limiter,
		policy:           policy,
		clock:            clock,
		sessionTTL:       sessionTTL,
		deviceTTL:        DefaultDeviceTTL,
		realtimeMaxTTL:   DefaultRealtimeMaxTTL,
		realtimeSessions: map[int64]realtimeLease{},
		pendingTerminate: map[int64]struct{}{},
		tokenKeys:        [][]byte{ephemeralKey},
	}
}

// SetTokenMACKeys configures the primary (signing + verifying) and optional
// previous (verifying-only, for key rotation) HMAC keys used to authenticate
// opaque session and device tokens before querying the database.
func (s *Service) SetTokenMACKeys(primary []byte, previous ...[]byte) {
	if len(primary) == 0 {
		return
	}
	keys := make([][]byte, 0, 1+len(previous))
	keys = append(keys, append([]byte(nil), primary...))
	for _, k := range previous {
		if len(k) > 0 {
			keys = append(keys, append([]byte(nil), k...))
		}
	}
	s.tokenKeyMu.Lock()
	s.tokenKeys = keys
	s.tokenKeyMu.Unlock()
}

func (s *Service) signTokenValue(purpose, payload string) string {
	s.tokenKeyMu.RLock()
	key := s.tokenKeys[0]
	s.tokenKeyMu.RUnlock()
	return signToken(key, purpose, payload)
}

func (s *Service) verifyTokenValue(purpose, raw string) bool {
	s.tokenKeyMu.RLock()
	keys := s.tokenKeys
	s.tokenKeyMu.RUnlock()
	return verifyToken(keys, purpose, raw)
}

// VerifySessionTokenSignature reports whether rawToken carries a valid server
// MAC for a session bearer token without querying the database.
func (s *Service) VerifySessionTokenSignature(rawToken string) bool {
	return s.verifyTokenValue(tokenPurposeSession, rawToken)
}

// VerifyDeviceTokenSignature reports whether rawToken carries a valid server
// MAC for a trusted-browser device cookie without querying the database.
func (s *Service) VerifyDeviceTokenSignature(rawToken string) bool {
	return s.verifyTokenValue(tokenPurposeDevice, rawToken)
}

// SetRealtimeTerminator configures active WebSocket termination and the maximum
// lifetime of a realtime channel authorization before re-authorization is forced.
func (s *Service) SetRealtimeTerminator(terminator realtime.SessionTerminator, maxTTL time.Duration) {
	s.realtimeMu.Lock()
	defer s.realtimeMu.Unlock()
	s.terminator = terminator
	if maxTTL > 0 {
		s.realtimeMaxTTL = maxTTL
	}
}

// TrackRealtimeSession records that principal was authorized to subscribe to
// networkID so expiry, grant removal, and max connection TTL can terminate it.
func (s *Service) TrackRealtimeSession(ctx context.Context, principal *Principal, networkID string) {
	if principal == nil || principal.SessionID <= 0 {
		return
	}
	now := s.clock.NowUTC(ctx)
	s.realtimeMu.Lock()
	defer s.realtimeMu.Unlock()
	if s.realtimeSessions == nil {
		s.realtimeSessions = map[int64]realtimeLease{}
	}
	s.realtimeSessions[principal.SessionID] = realtimeLease{
		SessionID:    principal.SessionID,
		OperatorID:   principal.Subject.OperatorID,
		NetworkID:    networkID,
		AuthorizedAt: now,
	}
}

func (s *Service) terminateSession(ctx context.Context, sessionID int64) {
	if sessionID <= 0 {
		return
	}
	s.realtimeMu.Lock()
	delete(s.realtimeSessions, sessionID)
	term := s.terminator
	s.realtimeMu.Unlock()
	if term == nil {
		return
	}
	if err := term.TerminateSession(ctx, sessionID); err != nil {
		s.realtimeMu.Lock()
		if s.pendingTerminate == nil {
			s.pendingTerminate = map[int64]struct{}{}
		}
		s.pendingTerminate[sessionID] = struct{}{}
		s.realtimeMu.Unlock()
	}
}

func (s *Service) trackedSessionsForOperator(operatorID int64) []int64 {
	s.realtimeMu.Lock()
	defer s.realtimeMu.Unlock()
	var ids []int64
	for id, lease := range s.realtimeSessions {
		if lease.OperatorID == operatorID {
			ids = append(ids, id)
		}
	}
	return ids
}

// SweepRealtimeSessions terminates any tracked realtime session whose backing
// operator session was revoked or expired, whose operator was disabled, whose
// network grant or subscribe permission was removed, or whose WebSocket
// authorization exceeded realtimeMaxTTL. It also retries pending terminations.
func (s *Service) SweepRealtimeSessions(ctx context.Context) error {
	now := s.clock.NowUTC(ctx)
	s.realtimeMu.Lock()
	term := s.terminator
	maxTTL := s.realtimeMaxTTL
	pending := make([]int64, 0, len(s.pendingTerminate))
	for id := range s.pendingTerminate {
		pending = append(pending, id)
	}
	leases := make([]realtimeLease, 0, len(s.realtimeSessions))
	for _, lease := range s.realtimeSessions {
		leases = append(leases, lease)
	}
	s.realtimeMu.Unlock()

	if term == nil {
		return nil
	}

	var errs []error
	for _, id := range pending {
		if err := term.TerminateSession(ctx, id); err != nil {
			errs = append(errs, err)
			continue
		}
		s.realtimeMu.Lock()
		delete(s.pendingTerminate, id)
		s.realtimeMu.Unlock()
	}

	for _, lease := range leases {
		revoke, err := s.shouldTerminateLease(ctx, lease, now, maxTTL)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !revoke {
			continue
		}
		if err := term.TerminateSession(ctx, lease.SessionID); err != nil {
			errs = append(errs, err)
			continue
		}
		s.realtimeMu.Lock()
		if current, ok := s.realtimeSessions[lease.SessionID]; ok && current.AuthorizedAt.Equal(lease.AuthorizedAt) {
			delete(s.realtimeSessions, lease.SessionID)
		}
		delete(s.pendingTerminate, lease.SessionID)
		s.realtimeMu.Unlock()
	}
	return errors.Join(errs...)
}

func (s *Service) shouldTerminateLease(ctx context.Context, lease realtimeLease, now time.Time, maxTTL time.Duration) (bool, error) {
	if maxTTL > 0 && !now.Before(lease.AuthorizedAt.Add(maxTTL)) {
		return true, nil
	}
	sess, err := s.store.FindSessionByID(ctx, lease.SessionID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return true, nil
		}
		return false, err
	}
	if sess.RevokedAt != nil || !sess.ExpiresAt.After(now) {
		return true, nil
	}
	op, err := s.store.FindOperatorByID(ctx, sess.OperatorID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return true, nil
		}
		return false, err
	}
	if op.DisabledAt != nil {
		return true, nil
	}
	grants, err := s.store.ListOperatorNetworkGrants(ctx, op.ID)
	if err != nil {
		return false, err
	}
	if _, stillBound := grants[sess.NetworkID]; !stillBound {
		return true, nil
	}
	sub := authz.Subject{
		OperatorID:   op.ID,
		Handle:       op.Handle,
		GlobalRole:   op.Role,
		NetworkRoles: grants,
	}
	if err := s.policy.AuthorizeNetwork(&sub, lease.NetworkID, authz.PermRealtimeSubscribe); err != nil {
		return true, nil
	}
	return false, nil
}

// Login authenticates an operator into networkID, rate-limiting by account and
// IP, performing constant-work password checking even for unknown handles, and
// recording an audit row for every attempt.
func (s *Service) Login(ctx context.Context, in LoginInput) (LoginResult, error) {
	networkID := strings.TrimSpace(in.NetworkID)
	handle := strings.TrimSpace(in.Handle)
	remoteIP := strings.TrimSpace(in.RemoteIP)

	if networkID == "" {
		return LoginResult{}, &domain.ValidationError{Field: "networkId", Message: "networkId is required"}
	}
	if len(networkID) > MaxNetworkIDLen {
		return LoginResult{}, &domain.ValidationError{Field: "networkId", Message: fmt.Sprintf("networkId must not exceed %d characters", MaxNetworkIDLen)}
	}
	if handle == "" {
		return LoginResult{}, &domain.ValidationError{Field: "handle", Message: "handle is required"}
	}
	if len(handle) > MaxHandleLen {
		return LoginResult{}, &domain.ValidationError{Field: "handle", Message: fmt.Sprintf("handle must not exceed %d characters", MaxHandleLen)}
	}
	if in.Credential == "" {
		return LoginResult{}, &domain.ValidationError{Field: "credential", Message: "credential is required"}
	}
	if len([]byte(in.Credential)) > MaxPasswordBytes {
		return LoginResult{}, &domain.ValidationError{Field: "credential", Message: fmt.Sprintf("credential must not exceed %d bytes", MaxPasswordBytes)}
	}

	now := s.clock.NowUTC(ctx)
	accountKey := strings.ToLower(handle)

	if s.limiter != nil {
		// Always reject operator-blocked addresses before any DB lookup.
		if err := s.limiter.CheckBlocked(remoteIP); err != nil {
			return LoginResult{}, err
		}
	}

	var known *Device
	if in.DeviceToken != "" && len(in.DeviceToken) <= 128 && s.VerifyDeviceTokenSignature(in.DeviceToken) {
		// Server-signed device cookie: bound DB lookups and handle-probing
		// strictly per cookie hash before hitting operator_devices.
		if s.limiter != nil {
			if err := s.limiter.AllowDeviceToken(ctx, HashToken(in.DeviceToken)); err != nil {
				return LoginResult{}, err
			}
		}
		dev, matchesHandle, err := s.lookupDevice(ctx, handle, in.DeviceToken, now)
		if err != nil {
			return LoginResult{}, err
		}
		if s.limiter != nil {
			var limitErr error
			switch {
			case dev == nil:
				// Revoked/expired/unknown cookie falls back to full stranger limits.
				limitErr = s.limiter.AllowLogin(ctx, accountKey, remoteIP)
			case matchesHandle:
				// Trusted browser of this handle: immune to strangers exhausting
				// login:ip behind a shared NAT or IPv6 /64.
				known = dev
				limitErr = s.limiter.AllowDeviceBucket(ctx, accountKey)
			default:
				// Live cookie presented with a non-matching/disabled handle:
				// keep account/pair limits (so foreign cookies cannot bypass
				// another account's bucket) without tripping login:ip (avoiding
				// a 401-vs-429 handle-enumeration oracle after IP exhaustion).
				limitErr = s.limiter.AllowAccountLogin(ctx, accountKey, remoteIP)
			}
			if limitErr != nil {
				return LoginResult{}, limitErr
			}
		} else if dev != nil && matchesHandle {
			known = dev
		}
	} else if s.limiter != nil {
		// Empty or forged/unsigned cookie: zero DB lookup on operator_devices.
		if err := s.limiter.AllowLogin(ctx, accountKey, remoteIP); err != nil {
			return LoginResult{}, err
		}
	}

	op, findErr := s.store.FindOperatorByHandle(ctx, handle)
	operatorFound := false
	if findErr == nil {
		operatorFound = true
	} else if !errors.Is(findErr, domain.ErrNotFound) {
		return LoginResult{}, findErr
	}

	// Always run the password hasher with the active cost factor so unknown
	// accounts and wrong passwords take comparable time.
	hashToCheck := op.PasswordHash
	if !operatorFound {
		dummy, err := s.getOrCreateDummyHash(ctx)
		if err != nil {
			return LoginResult{}, err
		}
		hashToCheck = dummy
	}

	passwordOK := s.hasher.Check(in.Credential, hashToCheck)

	var failureReason string
	var actorID *int64
	if operatorFound {
		actorID = &op.ID
	}

	var boundNetwork fleet.Network
	switch {
	case !operatorFound:
		failureReason = "unknown_operator"
	case op.DisabledAt != nil:
		failureReason = "operator_disabled"
	case !passwordOK:
		failureReason = "invalid_password"
	default:
		netCtx, err := s.store.GetNetworkForOperator(ctx, op.ID, networkID)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				failureReason = "network_not_granted"
			} else {
				return LoginResult{}, err
			}
		} else {
			boundNetwork = netCtx
		}
	}

	if failureReason != "" {
		if err := s.recordAuditInTx(ctx, audit.Entry{
			OccurredAt:      now,
			ActorOperatorID: actorID,
			ActorHandle:     handle,
			Action:          "auth.login.failed",
			Outcome:         audit.OutcomeFailure,
			NetworkID:       strPtr(networkID),
			RemoteIP:        optStrPtr(remoteIP),
			Details:         map[string]any{"reason": failureReason},
		}); err != nil {
			return LoginResult{}, err
		}
		return LoginResult{}, domain.ErrInvalidCredentials
	}

	rawOpaque, err := GenerateOpaqueToken()
	if err != nil {
		return LoginResult{}, fmt.Errorf("generate session token: %w", err)
	}
	rawToken := s.signTokenValue(tokenPurposeSession, rawOpaque)
	tokenHash := HashToken(rawToken)
	expiresAt := now.Add(s.sessionTTL).UTC()

	var rehashed string
	if s.hasher.NeedsRehash(ctx, op.PasswordHash) {
		rehashed, err = s.hasher.Make(ctx, in.Credential)
		if err != nil {
			return LoginResult{}, err
		}
	}

	sess := Session{
		OperatorID: op.ID,
		NetworkID:  boundNetwork.ID,
		TokenHash:  tokenHash,
		ExpiresAt:  expiresAt,
		CreatedIP:  optStrPtr(remoteIP),
		CreatedAt:  now,
	}

	var newDevice Device
	var rawDevice string
	if known == nil {
		rawDeviceOpaque, err := GenerateOpaqueToken()
		if err != nil {
			return LoginResult{}, fmt.Errorf("generate device token: %w", err)
		}
		rawDevice = s.signTokenValue(tokenPurposeDevice, rawDeviceOpaque)
		newDevice = Device{
			OperatorID: op.ID,
			TokenHash:  HashToken(rawDevice),
			ExpiresAt:  now.Add(s.deviceTTL).UTC(),
			CreatedIP:  optStrPtr(remoteIP),
			CreatedAt:  now,
		}
	}

	// The password was checked outside the transaction: a disable or password
	// change may have committed since, after revoking the existing sessions.
	var staleReason string
	err = s.tx.InTx(ctx, func(txCtx context.Context) error {
		current, err := s.store.LockOperator(txCtx, op.ID)
		if err != nil {
			return err
		}
		switch {
		case current.DisabledAt != nil:
			staleReason = "operator_disabled"
		case current.PasswordHash != op.PasswordHash:
			staleReason = "password_changed"
		}
		if staleReason != "" {
			return domain.ErrInvalidCredentials
		}
		if known != nil {
			if err := s.store.TouchDevice(txCtx, known.ID, now); err != nil {
				return err
			}
		} else {
			if err := s.store.CreateDevice(txCtx, &newDevice); err != nil {
				return err
			}
			// Clients that drop cookies get a new row on every login.
			if err := s.store.PruneOperatorDevices(txCtx, op.ID, now, MaxDevicesPerOperator); err != nil {
				return err
			}
		}
		if rehashed != "" {
			if err := s.store.UpdateOperatorPasswordHash(txCtx, op.ID, rehashed, now); err != nil {
				return err
			}
		}
		if err := s.store.CreateSession(txCtx, &sess); err != nil {
			return err
		}
		targetType := "operator_session"
		targetID := strconv.FormatInt(sess.ID, 10)
		return s.store.AppendAudit(txCtx, audit.Entry{
			OccurredAt:      now,
			ActorOperatorID: &op.ID,
			ActorHandle:     op.Handle,
			Action:          "auth.login.succeeded",
			Outcome:         audit.OutcomeSuccess,
			NetworkID:       strPtr(boundNetwork.ID),
			TargetType:      &targetType,
			TargetID:        &targetID,
			RemoteIP:        optStrPtr(remoteIP),
			Details:         map[string]any{"session_id": sess.ID},
		})
	})
	if staleReason != "" {
		if err := s.recordAuditInTx(ctx, audit.Entry{
			OccurredAt:      now,
			ActorOperatorID: actorID,
			ActorHandle:     handle,
			Action:          "auth.login.failed",
			Outcome:         audit.OutcomeFailure,
			NetworkID:       strPtr(networkID),
			RemoteIP:        optStrPtr(remoteIP),
			Details:         map[string]any{"reason": staleReason},
		}); err != nil {
			return LoginResult{}, err
		}
	}
	if err != nil {
		return LoginResult{}, err
	}

	// A known browser never spent the shared bucket, so it must not refill it
	// for whoever else is guessing.
	if s.limiter != nil && known == nil {
		_ = s.limiter.ClearAccount(ctx, accountKey)
	}

	return LoginResult{
		Token:     rawToken,
		ExpiresAt: expiresAt.UnixMilli(),
		Operator: OperatorSummary{
			Handle: op.Handle,
			Role:   op.Role,
		},
		Network:         boundNetwork,
		DeviceToken:     rawDevice,
		DeviceExpiresAt: newDevice.ExpiresAt,
	}, nil
}

// AuthenticateToken validates a bearer token against hashed operator_sessions
// and resolves the operator's granted network roles.
func (s *Service) AuthenticateToken(ctx context.Context, rawToken string) (*Principal, error) {
	if rawToken == "" || !s.VerifySessionTokenSignature(rawToken) {
		return nil, domain.ErrUnauthorized
	}
	sess, err := s.store.FindSessionByTokenHash(ctx, HashToken(rawToken))
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, domain.ErrUnauthorized
		}
		return nil, err
	}

	now := s.clock.NowUTC(ctx)
	if sess.RevokedAt != nil || !sess.ExpiresAt.After(now) {
		return nil, domain.ErrUnauthorized
	}

	op, err := s.store.FindOperatorByID(ctx, sess.OperatorID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, domain.ErrUnauthorized
		}
		return nil, err
	}
	if op.DisabledAt != nil {
		return nil, domain.ErrUnauthorized
	}

	grants, err := s.store.ListOperatorNetworkGrants(ctx, op.ID)
	if err != nil {
		return nil, err
	}
	if _, stillGranted := grants[sess.NetworkID]; !stillGranted {
		return nil, domain.ErrUnauthorized
	}

	return &Principal{
		SessionID: sess.ID,
		NetworkID: sess.NetworkID,
		ExpiresAt: sess.ExpiresAt.UTC(),
		Subject: authz.Subject{
			OperatorID:   op.ID,
			Handle:       op.Handle,
			GlobalRole:   op.Role,
			NetworkRoles: grants,
		},
	}, nil
}

// CurrentSession returns the active session metadata without exposing any token.
func (s *Service) CurrentSession(ctx context.Context, principal *Principal) (SessionView, error) {
	if principal == nil {
		return SessionView{}, domain.ErrUnauthorized
	}
	if err := s.policy.Authorize(&principal.Subject, authz.PermSessionRead); err != nil {
		return SessionView{}, err
	}
	netCtx, err := s.store.GetNetworkForOperator(ctx, principal.Subject.OperatorID, principal.NetworkID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return SessionView{}, domain.ErrUnauthorized
		}
		return SessionView{}, err
	}
	return SessionView{
		ExpiresAt: principal.ExpiresAt.UTC().UnixMilli(),
		Operator: OperatorSummary{
			Handle: principal.Subject.Handle,
			Role:   principal.Subject.GlobalRole,
		},
		Network: netCtx,
	}, nil
}

// Logout revokes the active session and records an audit entry in one transaction.
func (s *Service) Logout(ctx context.Context, principal *Principal, remoteIP string) error {
	if principal == nil {
		return domain.ErrUnauthorized
	}
	if err := s.policy.Authorize(&principal.Subject, authz.PermSessionRevoke); err != nil {
		return err
	}
	now := s.clock.NowUTC(ctx)
	targetType := "operator_session"
	targetID := strconv.FormatInt(principal.SessionID, 10)
	actorID := principal.Subject.OperatorID

	err := s.tx.InTx(ctx, func(txCtx context.Context) error {
		if err := s.store.RevokeSession(txCtx, principal.SessionID, now); err != nil {
			return err
		}
		return s.store.AppendAudit(txCtx, audit.Entry{
			OccurredAt:      now,
			ActorOperatorID: &actorID,
			ActorHandle:     principal.Subject.Handle,
			Action:          "auth.logout",
			Outcome:         audit.OutcomeSuccess,
			NetworkID:       strPtr(principal.NetworkID),
			TargetType:      &targetType,
			TargetID:        &targetID,
			RemoteIP:        optStrPtr(remoteIP),
			Details:         map[string]any{"session_id": principal.SessionID},
		})
	})
	if err != nil {
		return err
	}
	s.terminateSession(ctx, principal.SessionID)
	return nil
}

// RevokeOperatorSession revokes the session sessionID on behalf of principal.
// An operator may always revoke its own sessions with session:revoke. Revoking
// another operator's session additionally requires a network-scoped grant with
// session:revoke-any on the target session's network; callers without it get
// domain.ErrNotFound so foreign networks and session IDs cannot be enumerated.
// A session that is already revoked yields domain.ErrConflict.
func (s *Service) RevokeOperatorSession(ctx context.Context, principal *Principal, sessionID int64, remoteIP string) error {
	if principal == nil {
		return domain.ErrUnauthorized
	}
	if err := s.policy.Authorize(&principal.Subject, authz.PermSessionRevoke); err != nil {
		return err
	}
	if sessionID <= 0 {
		return &domain.ValidationError{Field: "sessionId", Message: "sessionId must be a positive integer"}
	}
	target, err := s.store.FindSessionByID(ctx, sessionID)
	if err != nil {
		return err
	}
	own := target.OperatorID == principal.Subject.OperatorID
	if !own {
		if err := s.policy.AuthorizeNetwork(&principal.Subject, target.NetworkID, authz.PermSessionRevokeAny); err != nil {
			return domain.ErrNotFound
		}
	}
	if target.RevokedAt != nil {
		return domain.ErrConflict
	}

	now := s.clock.NowUTC(ctx)
	actorID := principal.Subject.OperatorID
	targetType := "operator_session"
	targetID := strconv.FormatInt(target.ID, 10)

	err = s.tx.InTx(ctx, func(txCtx context.Context) error {
		if err := s.store.RevokeSession(txCtx, target.ID, now); err != nil {
			if errors.Is(err, domain.ErrUnauthorized) {
				// Lost a race with a concurrent revoke of the same session.
				return domain.ErrConflict
			}
			return err
		}
		return s.store.AppendAudit(txCtx, audit.Entry{
			OccurredAt:      now,
			ActorOperatorID: &actorID,
			ActorHandle:     principal.Subject.Handle,
			Action:          "auth.session.revoked",
			Outcome:         audit.OutcomeSuccess,
			NetworkID:       strPtr(target.NetworkID),
			TargetType:      &targetType,
			TargetID:        &targetID,
			RemoteIP:        optStrPtr(remoteIP),
			Details: map[string]any{
				"session_id":         target.ID,
				"target_operator_id": target.OperatorID,
				"admin_override":     !own,
			},
		})
	})
	if err != nil {
		return err
	}
	s.terminateSession(ctx, target.ID)
	return nil
}

const (
	// DefaultSessionListLimit is used when a session listing gives no limit.
	DefaultSessionListLimit = 50
	// MaxSessionListLimit bounds one session listing page.
	MaxSessionListLimit = 100
)

// ListOperatorSessions lists active sessions for the operator targetOperatorID,
// or for the caller when targetOperatorID is 0. Listing sessions of another
// operator requires a shared network where the caller holds session:revoke-any;
// only sessions on those shared networks are returned, and when none exist (or
// the target operator does not exist) the answer is domain.ErrNotFound so
// foreign networks and operator IDs cannot be probed.
func (s *Service) ListOperatorSessions(ctx context.Context, principal *Principal, targetOperatorID int64, limit int) ([]SessionSummary, error) {
	if principal == nil {
		return nil, domain.ErrUnauthorized
	}
	if err := s.policy.Authorize(&principal.Subject, authz.PermSessionRead); err != nil {
		return nil, err
	}
	if limit < 1 || limit > MaxSessionListLimit {
		return nil, &domain.ValidationError{Field: "limit", Message: fmt.Sprintf("limit must be between 1 and %d", MaxSessionListLimit)}
	}
	if targetOperatorID < 0 {
		return nil, &domain.ValidationError{Field: "operatorId", Message: "operatorId must be a positive integer"}
	}
	now := s.clock.NowUTC(ctx)
	target := principal.Subject.OperatorID
	var sessions []Session
	var err error
	if targetOperatorID != 0 && targetOperatorID != target {
		allowedNets := make([]string, 0, len(principal.Subject.NetworkRoles))
		for netID := range principal.Subject.NetworkRoles {
			if s.policy.AuthorizeNetwork(&principal.Subject, netID, authz.PermSessionRevokeAny) == nil {
				allowedNets = append(allowedNets, netID)
			}
		}
		if len(allowedNets) == 0 {
			return nil, domain.ErrNotFound
		}
		targetGrants, err := s.store.ListOperatorNetworkGrants(ctx, targetOperatorID)
		if err != nil {
			return nil, err
		}
		sharedNets := make([]string, 0, len(allowedNets))
		for _, netID := range allowedNets {
			if _, ok := targetGrants[netID]; ok {
				sharedNets = append(sharedNets, netID)
			}
		}
		if len(sharedNets) == 0 {
			return nil, domain.ErrNotFound
		}
		sort.Strings(sharedNets)
		sessions, err = s.store.ListActiveOperatorSessionsForNetworks(ctx, targetOperatorID, sharedNets, now, limit)
		if err != nil {
			return nil, err
		}
	} else {
		sessions, err = s.store.ListActiveOperatorSessions(ctx, target, now, limit)
		if err != nil {
			return nil, err
		}
	}
	out := make([]SessionSummary, 0, len(sessions))
	for _, sess := range sessions {
		item := SessionSummary{
			ID:         sess.ID,
			OperatorID: sess.OperatorID,
			NetworkID:  sess.NetworkID,
			CreatedAt:  sess.CreatedAt.UTC().UnixMilli(),
			ExpiresAt:  sess.ExpiresAt.UTC().UnixMilli(),
			CreatedIP:  sess.CreatedIP,
			Current:    sess.ID == principal.SessionID,
		}
		if sess.LastUsedAt != nil {
			ms := sess.LastUsedAt.UTC().UnixMilli()
			item.LastUsedAt = &ms
		}
		out = append(out, item)
	}
	return out, nil
}

// CreateOperator creates a new operator account and writes an audit row in the
// same transaction. Used by the operator:create console command.
func (s *Service) CreateOperator(ctx context.Context, in CreateOperatorInput) (Operator, error) {
	handle := strings.TrimSpace(in.Handle)
	if !validHandle.MatchString(handle) {
		return Operator{}, &domain.ValidationError{
			Field:   "handle",
			Message: "handle must be 2-64 ASCII characters starting with a letter or digit (letters, digits, ., _, -)",
		}
	}
	role := in.Role
	if role == "" {
		role = authz.RoleOwner
	}
	if !s.policy.IsKnownRole(role) {
		return Operator{}, &domain.ValidationError{
			Field:   "role",
			Message: fmt.Sprintf("unknown role %q", role),
		}
	}
	if len(in.Password) < MinPasswordLen {
		return Operator{}, &domain.ValidationError{
			Field:   "password",
			Message: fmt.Sprintf("password must be at least %d characters", MinPasswordLen),
		}
	}
	if len([]byte(in.Password)) > MaxPasswordBytes {
		return Operator{}, &domain.ValidationError{
			Field:   "password",
			Message: fmt.Sprintf("password must not exceed %d bytes", MaxPasswordBytes),
		}
	}

	hashed, err := s.hasher.Make(ctx, in.Password)
	if err != nil {
		return Operator{}, err
	}

	now := s.clock.NowUTC(ctx)
	actor := strings.TrimSpace(in.ActorHandle)
	if actor == "" {
		actor = "cli"
	}
	grantNet := strings.TrimSpace(in.GrantNetworkID)

	op := Operator{
		Handle:       handle,
		Role:         role,
		PasswordHash: hashed,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	err = s.tx.InTx(ctx, func(txCtx context.Context) error {
		if err := s.store.CreateOperator(txCtx, &op); err != nil {
			return err
		}
		details := map[string]any{
			"handle": op.Handle,
			"role":   string(op.Role),
		}
		var netPtr *string
		if grantNet != "" {
			if err := s.store.GrantNetworkAccess(txCtx, op.ID, grantNet, op.Role, now); err != nil {
				return err
			}
			details["granted_network_id"] = grantNet
			netPtr = &grantNet
		}
		targetType := "operator"
		targetID := strconv.FormatInt(op.ID, 10)
		return s.store.AppendAudit(txCtx, audit.Entry{
			OccurredAt:  now,
			ActorHandle: actor,
			Action:      "operator.created",
			Outcome:     audit.OutcomeSuccess,
			NetworkID:   netPtr,
			TargetType:  &targetType,
			TargetID:    &targetID,
			Details:     details,
		})
	})
	if err != nil {
		return Operator{}, err
	}

	return op, nil
}

func (s *Service) getOrCreateDummyHash(ctx context.Context) (string, error) {
	s.dummyMu.Lock()
	defer s.dummyMu.Unlock()
	if s.dummyHash != "" {
		return s.dummyHash, nil
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	hashed, err := s.hasher.Make(ctx, hex.EncodeToString(buf))
	if err != nil {
		return "", err
	}
	s.dummyHash = hashed
	return s.dummyHash, nil
}

func (s *Service) recordAuditInTx(ctx context.Context, entry audit.Entry) error {
	return s.tx.InTx(ctx, func(txCtx context.Context) error {
		return s.store.AppendAudit(txCtx, entry)
	})
}

func strPtr(s string) *string {
	return &s
}

func optStrPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
