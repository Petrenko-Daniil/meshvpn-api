// Package clock adapts go.laravel.com/date to domain.Clock.
package clock

import (
	"context"
	"time"

	"go.laravel.com/date"
)

// LaravelClock adapts go.laravel.com/date to domain.Clock so time-travel tests
// and production code share a single UTC clock source.
type LaravelClock struct{}

// NowUTC returns the current UTC time from go.laravel.com/date.
func (LaravelClock) NowUTC(ctx context.Context) time.Time {
	return date.Now(ctx).UTC()
}
