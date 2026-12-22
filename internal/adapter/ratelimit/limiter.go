// Package ratelimit adapts go.laravel.com/rate to domain/auth login rate limiting.
package ratelimit

import (
	"context"
	"errors"

	"go.laravel.com/rate"

	"meshvpn.local/admin-api/internal/domain"
)

// LoginLimiter enforces independent per-account and per-IP login rate limits
// through go.laravel.com/rate.
type LoginLimiter struct {
	accountLimit rate.Limit
	ipLimit      rate.Limit
}

// NewLoginLimiter constructs a LoginLimiter with per-minute ceilings.
func NewLoginLimiter(accountPerMinute, ipPerMinute int) *LoginLimiter {
	if accountPerMinute <= 0 {
		accountPerMinute = 5
	}
	if ipPerMinute <= 0 {
		ipPerMinute = 20
	}
	return &LoginLimiter{
		accountLimit: rate.PerMinute(accountPerMinute),
		ipLimit:      rate.PerMinute(ipPerMinute),
	}
}

// AllowLogin enforces the per-IP and per-account login rate limits.
func (l *LoginLimiter) AllowLogin(ctx context.Context, accountKey, ipKey string) error {
	// Enforce the per-IP limit first so a single exhausted IP cannot probe or
	// lock out arbitrary operator accounts without consuming its own quota.
	if ipKey != "" {
		if _, err := rate.Attempt(ctx, "login:ip:"+ipKey, l.ipLimit); err != nil {
			if tooMany, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
				return &domain.RateLimitedError{RetryAfter: tooMany.RetryAfter}
			}
			return err
		}
	}
	if accountKey != "" {
		if _, err := rate.Attempt(ctx, "login:account:"+accountKey, l.accountLimit); err != nil {
			if tooMany, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
				return &domain.RateLimitedError{RetryAfter: tooMany.RetryAfter}
			}
			return err
		}
	}
	return nil
}

// ClearAccount resets the login rate limit counter for accountKey.
func (l *LoginLimiter) ClearAccount(ctx context.Context, accountKey string) error {
	if accountKey == "" {
		return nil
	}
	return rate.Clear(ctx, "login:account:"+accountKey)
}
