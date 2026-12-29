package httpx

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"go.laravel.com/rate"
	"go.laravel.com/web"

	"meshvpn.local/admin-api/internal/domain"
)

// sourceKey canonicalizes a client IP into a /32 (IPv4, including unmapped
// IPv4-mapped IPv6) or masked /64 (IPv6) prefix so rotating IPv6 interface IDs
// cannot bypass per-IP rate limits.
func sourceKey(raw string) string {
	host := strings.TrimSpace(raw)
	if host == "" {
		return "unknown"
	}
	var addr netip.Addr
	if ap, err := netip.ParseAddrPort(host); err == nil {
		addr = ap.Addr().Unmap().WithZone("")
	} else if parsed, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		addr = parsed.Unmap().WithZone("")
	} else {
		return host
	}
	if addr.Is4() {
		return netip.PrefixFrom(addr, 32).String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

// RateLimit enforces a per-operator (or per-IP fallback) per-minute limit for
// a named route group via go.laravel.com/rate.
type RateLimit struct {
	bucket string
	limit  rate.Limit
	ipOnly bool
}

// NewRateLimit constructs a RateLimit middleware keyed by authenticated
// operator ID (falling back to source IP when no principal is present).
func NewRateLimit(bucket string, perMinute int) RateLimit {
	if perMinute <= 0 {
		perMinute = 60
	}
	return RateLimit{
		bucket: bucket,
		limit:  rate.PerMinute(perMinute),
	}
}

// NewIPRateLimit constructs a RateLimit middleware for public routes that
// always keys by canonical source IP (/32 IPv4 or /64 IPv6) without reading
// an authentication principal from the request.
func NewIPRateLimit(bucket string, perMinute int) RateLimit {
	rl := NewRateLimit(bucket, perMinute)
	rl.ipOnly = true
	return rl
}

// Handle enforces the configured per-minute rate limit for the request subject.
func (m RateLimit) Handle(r *web.Request, next web.Next) *web.Response {
	subjectKey := "ip:" + sourceKey(ClientIP(r))
	if !m.ipOnly {
		if principal := Principal(r); principal != nil {
			subjectKey = fmt.Sprintf("op:%d", principal.Subject.OperatorID)
		}
	}
	key := "route:" + m.bucket + ":" + subjectKey
	if _, err := rate.Attempt(r, key, m.limit); err != nil {
		if tooMany, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
			return Error(r, &domain.RateLimitedError{RetryAfter: tooMany.RetryAfter})
		}
		return Error(r, err)
	}
	return next(r)
}
