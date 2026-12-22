// Package ratelimit adapts go.laravel.com/rate to domain/auth login rate limiting.
package ratelimit

import (
	"context"
	"errors"
	"net/netip"
	"strings"

	"go.laravel.com/rate"

	"meshvpn.local/admin-api/internal/domain"
)

// LoginLimiter enforces independent per-account and per-IP login rate limits
// through go.laravel.com/rate.
type LoginLimiter struct {
	accountLimit rate.Limit
	ipLimit      rate.Limit
	pairLimit    rate.Limit
	deviceLimit  rate.Limit
	blocked      []netip.Prefix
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
		pairLimit:    rate.PerMinute(5),
		deviceLimit:  rate.PerMinute(5),
	}
}

// SetBlocked parses operator-configured IP addresses and CIDR subnets.
func (l *LoginLimiter) SetBlocked(entries []string) {
	l.blocked = nil
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if addr, err := netip.ParseAddr(entry); err == nil {
			bits := 128
			if addr.Is4() {
				bits = 32
			}
			l.blocked = append(l.blocked, netip.PrefixFrom(addr, bits))
		} else if prefix, err := netip.ParsePrefix(entry); err == nil {
			l.blocked = append(l.blocked, prefix.Masked())
		}
	}
}

// parseSource parses a client address, reducing IPv4-mapped IPv6 to IPv4.
func parseSource(ipKey string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.Trim(ipKey, "[]"))
	return addr.Unmap(), err
}

// checkBlocked rejects operator-blocked addresses.
func (l *LoginLimiter) checkBlocked(ipKey string) error {
	if addr, err := parseSource(ipKey); err == nil {
		for _, prefix := range l.blocked {
			if prefix.Contains(addr) {
				return &domain.RateLimitedError{}
			}
		}
	}
	return nil
}

// checkSource rejects blocked addresses and enforces the per-IP limit. It runs
// first so a single exhausted IP cannot probe or lock out arbitrary operator
// accounts without consuming its own quota.
func (l *LoginLimiter) checkSource(ctx context.Context, ipKey string) error {
	if err := l.checkBlocked(ipKey); err != nil {
		return err
	}
	if ipKey != "" {
		if _, err := rate.Attempt(ctx, "login:ip:"+ipKey, l.ipLimit); err != nil {
			if tooMany, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
				return &domain.RateLimitedError{RetryAfter: tooMany.RetryAfter}
			}
			return err
		}
	}
	return nil
}

// AllowDeviceLogin is the limit for a login that presents a valid device
// cookie of the handle. Blocked addresses still apply, but the per-IP and
// shared handle buckets do not: strangers, including ones behind the same
// address, cannot lock the operator out of a known browser. The handle's device
// bucket is strict and independent of the address, which bounds the guesses a
// stolen cookie allows.
func (l *LoginLimiter) AllowDeviceLogin(ctx context.Context, accountKey, ipKey string) error {
	if err := l.checkBlocked(ipKey); err != nil {
		return err
	}
	if accountKey == "" {
		return nil
	}
	if _, err := rate.Attempt(ctx, "login:device:"+accountKey, l.deviceLimit); err != nil {
		if tooMany, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
			return &domain.RateLimitedError{RetryAfter: tooMany.RetryAfter}
		}
		return err
	}
	return nil
}

// AllowLogin enforces the per-IP and per-account login rate limits.
func (l *LoginLimiter) AllowLogin(ctx context.Context, accountKey, ipKey string) error {
	if err := l.checkSource(ctx, ipKey); err != nil {
		return err
	}
	addr, parseErr := parseSource(ipKey)
	if accountKey != "" {
		if parseErr == nil {
			prefix := netip.PrefixFrom(addr, 128)
			if addr.Is4() {
				prefix = netip.PrefixFrom(addr, 32)
			} else {
				prefix = netip.PrefixFrom(addr, 64)
			}
			if _, err := rate.Attempt(ctx, "login:pair:"+accountKey+":"+prefix.Masked().String(), l.pairLimit); err != nil {
				if tooMany, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
					return &domain.RateLimitedError{RetryAfter: tooMany.RetryAfter}
				}
				return err
			}
		}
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
