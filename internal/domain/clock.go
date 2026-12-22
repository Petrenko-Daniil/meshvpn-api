// Package domain defines shared domain errors and clock abstractions.
package domain

import (
	"context"
	"time"
)

// Clock provides UTC timestamps for domain logic. Passing ctx allows adapters
// to read a framework or test clock bound to the request context.
type Clock interface {
	NowUTC(ctx context.Context) time.Time
}

// SystemClock returns the current system time normalized to UTC.
type SystemClock struct{}

// NowUTC returns the current system time in UTC.
func (SystemClock) NowUTC(context.Context) time.Time {
	return time.Now().UTC()
}
