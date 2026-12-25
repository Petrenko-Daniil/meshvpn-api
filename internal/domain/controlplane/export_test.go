package controlplane

import (
	"context"
	"time"
)

// SetRetryWaitForTest overrides the backoff sleep hook on s for deterministic tests.
func SetRetryWaitForTest(s *Submitter, fn func(ctx context.Context, attempt int, delay time.Duration) error) {
	s.waitRetry = fn
}
