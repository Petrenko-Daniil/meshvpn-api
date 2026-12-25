package domain

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"time"
)

// BackoffDelay computes an exponential backoff with equal jitter for attempt
// (0-indexed), bounded by maxDelay.
func BackoffDelay(attempt int, baseDelay, maxDelay time.Duration, rng io.Reader) time.Duration {
	if baseDelay <= 0 {
		return 0
	}
	if maxDelay < baseDelay {
		maxDelay = baseDelay
	}
	shift := min(max(attempt, 0), 30)
	ceil := baseDelay << shift
	if ceil <= 0 || ceil > maxDelay {
		ceil = maxDelay
	}
	half := ceil / 2
	jitterSpan := ceil - half
	if jitterSpan <= 0 {
		return ceil
	}
	if rng == nil {
		rng = rand.Reader
	}
	var b [4]byte
	if _, err := io.ReadFull(rng, b[:]); err != nil {
		return ceil
	}
	n := int64(binary.LittleEndian.Uint32(b[:]))
	jitter := time.Duration(n % (int64(jitterSpan) + 1))
	return half + jitter
}

// SleepContext waits for delay unless ctx is canceled or its deadline expires.
func SleepContext(ctx context.Context, delay time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
