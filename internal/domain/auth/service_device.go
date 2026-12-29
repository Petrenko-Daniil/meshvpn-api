package auth

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/audit"
)

// DefaultDeviceTTL is how long a device cookie stays valid.
const DefaultDeviceTTL = 180 * 24 * time.Hour

// MaxDevicesPerOperator bounds the stored device cookies of one operator.
const MaxDevicesPerOperator = 10

// lookupDevice loads the live device presented by token and reports whether it
// belongs to an active (non-disabled) operator named handle. Missing, revoked,
// or expired devices return (nil, false, nil).
func (s *Service) lookupDevice(ctx context.Context, handle, token string, now time.Time) (*Device, bool, error) {
	if token == "" || len(token) > 128 {
		return nil, false, nil
	}
	dev, err := s.store.FindDeviceByTokenHash(ctx, HashToken(token))
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if dev.RevokedAt != nil || !dev.ExpiresAt.After(now) {
		return nil, false, nil
	}
	op, err := s.store.FindOperatorByHandle(ctx, handle)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return &dev, false, nil
		}
		return nil, false, err
	}
	if op.ID != dev.OperatorID || op.DisabledAt != nil {
		return &dev, false, nil
	}
	return &dev, true, nil
}

// ChangePassword replaces an operator's password after verifying the current
// one, and revokes every device cookie and session of that operator in the
// same transaction so previously trusted browsers and logins must prove the
// password again.
func (s *Service) ChangePassword(ctx context.Context, in ChangePasswordInput) error {
	if len(in.New) < MinPasswordLen {
		return &domain.ValidationError{Field: "newPassword", Message: fmt.Sprintf("newPassword must be at least %d characters", MinPasswordLen)}
	}
	if len([]byte(in.New)) > MaxPasswordBytes || len([]byte(in.Current)) > MaxPasswordBytes {
		return &domain.ValidationError{Field: "newPassword", Message: fmt.Sprintf("password must not exceed %d bytes", MaxPasswordBytes)}
	}
	op, err := s.store.FindOperatorByID(ctx, in.OperatorID)
	if err != nil {
		return err
	}
	now := s.clock.NowUTC(ctx)
	remoteIP := strings.TrimSpace(in.RemoteIP)
	if !s.hasher.Check(in.Current, op.PasswordHash) {
		return domain.ErrInvalidCredentials
	}
	hash, err := s.hasher.Make(ctx, in.New)
	if err != nil {
		return err
	}
	targetType := "operator"
	targetID := strconv.FormatInt(op.ID, 10)
	var revokedSessionIDs []int64
	err = s.tx.InTx(ctx, func(txCtx context.Context) error {
		active, err := s.store.ListActiveOperatorSessions(txCtx, op.ID, now, 1000)
		if err != nil {
			return err
		}
		revokedSessionIDs = make([]int64, 0, len(active))
		for _, sess := range active {
			revokedSessionIDs = append(revokedSessionIDs, sess.ID)
		}
		if err := s.store.UpdateOperatorPasswordHash(txCtx, op.ID, hash, now); err != nil {
			return err
		}
		if err := s.store.RevokeOperatorDevices(txCtx, op.ID, now); err != nil {
			return err
		}
		if err := s.store.RevokeOperatorSessions(txCtx, op.ID, now); err != nil {
			return err
		}
		return s.store.AppendAudit(txCtx, audit.Entry{
			OccurredAt:      now,
			ActorOperatorID: &op.ID,
			ActorHandle:     op.Handle,
			Action:          "auth.password.changed",
			Outcome:         audit.OutcomeSuccess,
			TargetType:      &targetType,
			TargetID:        &targetID,
			RemoteIP:        optStrPtr(remoteIP),
		})
	})
	if err != nil {
		return err
	}
	s.terminateOperatorSessions(ctx, op.ID, revokedSessionIDs)
	return nil
}

// OperatorByHandle returns the operator named handle, or domain.ErrNotFound.
func (s *Service) OperatorByHandle(ctx context.Context, handle string) (Operator, error) {
	return s.store.FindOperatorByHandle(ctx, strings.TrimSpace(handle))
}

// DisableOperator blocks the operator named handle and revokes every device
// cookie and session of that operator in the same transaction, so that
// re-enabling the account does not bring old trusted browsers or logins back.
// Disabling an already disabled operator revokes them again.
func (s *Service) DisableOperator(ctx context.Context, handle string) (Operator, error) {
	op, err := s.store.FindOperatorByHandle(ctx, strings.TrimSpace(handle))
	if err != nil {
		return Operator{}, err
	}
	now := s.clock.NowUTC(ctx)
	targetType := "operator"
	targetID := strconv.FormatInt(op.ID, 10)
	var revokedSessionIDs []int64
	err = s.tx.InTx(ctx, func(txCtx context.Context) error {
		active, err := s.store.ListActiveOperatorSessions(txCtx, op.ID, now, 1000)
		if err != nil {
			return err
		}
		revokedSessionIDs = make([]int64, 0, len(active))
		for _, sess := range active {
			revokedSessionIDs = append(revokedSessionIDs, sess.ID)
		}
		if err := s.store.DisableOperator(txCtx, op.ID, now); err != nil {
			return err
		}
		if err := s.store.RevokeOperatorDevices(txCtx, op.ID, now); err != nil {
			return err
		}
		if err := s.store.RevokeOperatorSessions(txCtx, op.ID, now); err != nil {
			return err
		}
		return s.store.AppendAudit(txCtx, audit.Entry{
			OccurredAt:  now,
			ActorHandle: "cli",
			Action:      "operator.disabled",
			Outcome:     audit.OutcomeSuccess,
			TargetType:  &targetType,
			TargetID:    &targetID,
		})
	})
	if err != nil {
		return Operator{}, err
	}
	s.terminateOperatorSessions(ctx, op.ID, revokedSessionIDs)
	if op.DisabledAt == nil {
		op.DisabledAt = &now
	}
	return op, nil
}

func (s *Service) terminateOperatorSessions(ctx context.Context, operatorID int64, dbIDs []int64) {
	seen := make(map[int64]struct{}, len(dbIDs))
	for _, id := range dbIDs {
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			s.terminateSession(ctx, id)
		}
	}
	for _, id := range s.trackedSessionsForOperator(operatorID) {
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			s.terminateSession(ctx, id)
		}
	}
}
