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
		if addr, err := parseSource(entry); err == nil {
			l.blocked = append(l.blocked, netip.PrefixFrom(addr, addr.BitLen()))
		} else if prefix, err := netip.ParsePrefix(entry); err == nil {
			// An IPv4-mapped subnet must match the unmapped client address.
			if addr := prefix.Addr(); addr.Is4In6() && prefix.Bits() >= 96 {
				prefix = netip.PrefixFrom(addr.Unmap(), prefix.Bits()-96)
			}
			l.blocked = append(l.blocked, prefix.Masked())
		}
	}
}

// parseSource parses a client address. It drops a port and an IPv6 zone and
// reduces IPv4-mapped IPv6 to IPv4.
func parseSource(ipKey string) (netip.Addr, error) {
	host := strings.TrimSpace(ipKey)
	if addrPort, err := netip.ParseAddrPort(host); err == nil {
		return addrPort.Addr().Unmap().WithZone(""), nil
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return addr.Unmap().WithZone(""), err
}

// sourcePrefix maps ipKey to a canonical /32 prefix for IPv4 (including
// IPv4-mapped IPv6) or a masked /64 prefix for IPv6, so rotating interface IDs
// within one /64 allocation shares both the per-source and per-pair buckets.
func sourcePrefix(ipKey string) (netip.Prefix, bool) {
	addr, err := parseSource(ipKey)
	if err != nil {
		return netip.Prefix{}, false
	}
	if addr.Is4() {
		return netip.PrefixFrom(addr, 32), true
	}
	return netip.PrefixFrom(addr, 64).Masked(), true
}

// CheckBlocked rejects operator-blocked addresses before any database lookup.
func (l *LoginLimiter) CheckBlocked(ipKey string) error {
	if addr, err := parseSource(ipKey); err == nil {
		for _, prefix := range l.blocked {
			if prefix.Contains(addr) {
				return &domain.RateLimitedError{}
			}
		}
	}
	return nil
}

// AllowDeviceToken enforces a strict per-device-cookie ceiling (5/min) across
// all handles and source addresses before looking up operator_devices.
func (l *LoginLimiter) AllowDeviceToken(ctx context.Context, tokenHash string) error {
	if tokenHash == "" {
		return nil
	}
	if _, err := rate.Attempt(ctx, "login:device_token:"+tokenHash, l.deviceLimit); err != nil {
		if tooMany, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
			return &domain.RateLimitedError{RetryAfter: tooMany.RetryAfter}
		}
		return err
	}
	return nil
}

// CheckSource rejects blocked addresses and enforces the per-IP limit. It runs
// before per-account buckets for callers without a valid device cookie so an
// exhausted IP cannot lock out arbitrary operator accounts.
func (l *LoginLimiter) CheckSource(ctx context.Context, ipKey string) error {
	if err := l.CheckBlocked(ipKey); err != nil {
		return err
	}
	if ipKey != "" {
		sourceKey := ipKey
		if prefix, ok := sourcePrefix(ipKey); ok {
			sourceKey = prefix.String()
		}
		if _, err := rate.Attempt(ctx, "login:ip:"+sourceKey, l.ipLimit); err != nil {
			if tooMany, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
				return &domain.RateLimitedError{RetryAfter: tooMany.RetryAfter}
			}
			return err
		}
	}
	return nil
}

// AllowDeviceBucket enforces the strict per-account device bucket for a request
// carrying a valid device cookie of the handle, independent of strangers'
// per-IP failures behind a shared NAT or IPv6 /64.
func (l *LoginLimiter) AllowDeviceBucket(ctx context.Context, accountKey string) error {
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

// AllowAccountLogin enforces the per-(account, source) and per-account login
// buckets without consulting login:ip.
func (l *LoginLimiter) AllowAccountLogin(ctx context.Context, accountKey, ipKey string) error {
	if accountKey != "" {
		if prefix, ok := sourcePrefix(ipKey); ok {
			if _, err := rate.Attempt(ctx, "login:pair:"+accountKey+":"+prefix.String(), l.pairLimit); err != nil {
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

// AllowDeviceLogin enforces blocked addresses and the strict per-account device
// bucket for a request presenting a valid device cookie of the handle. Strangers
// exhausting login:ip behind the same NAT or IPv6 /64 cannot lock out a known
// browser.
func (l *LoginLimiter) AllowDeviceLogin(ctx context.Context, accountKey, ipKey string) error {
	if err := l.CheckBlocked(ipKey); err != nil {
		return err
	}
	return l.AllowDeviceBucket(ctx, accountKey)
}

// AllowLogin enforces the per-IP and per-account login rate limits.
func (l *LoginLimiter) AllowLogin(ctx context.Context, accountKey, ipKey string) error {
	if err := l.CheckSource(ctx, ipKey); err != nil {
		return err
	}
	return l.AllowAccountLogin(ctx, accountKey, ipKey)
}

// ClearAccount resets the login rate limit counter for accountKey.
func (l *LoginLimiter) ClearAccount(ctx context.Context, accountKey string) error {
	if accountKey == "" {
		return nil
	}
	return rate.Clear(ctx, "login:account:"+accountKey)
}
