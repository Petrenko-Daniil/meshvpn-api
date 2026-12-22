package httpx

import (
	"errors"
	"fmt"

	"go.laravel.com/rate"
	"go.laravel.com/web"

	"meshvpn.local/admin-api/internal/domain"
)

// RateLimit enforces a per-operator (or per-IP fallback) per-minute limit for
// a named route group via go.laravel.com/rate.
type RateLimit struct {
	bucket string
	limit  rate.Limit
}

// NewRateLimit constructs a RateLimit middleware with a per-minute ceiling.
func NewRateLimit(bucket string, perMinute int) RateLimit {
	if perMinute <= 0 {
		perMinute = 60
	}
	return RateLimit{
		bucket: bucket,
		limit:  rate.PerMinute(perMinute),
	}
}

// Handle enforces the configured per-minute rate limit for the request subject.
func (m RateLimit) Handle(r *web.Request, next web.Next) *web.Response {
	subjectKey := "ip:" + ClientIP(r)
	if principal := Principal(r); principal != nil {
		subjectKey = fmt.Sprintf("op:%d", principal.Subject.OperatorID)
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
