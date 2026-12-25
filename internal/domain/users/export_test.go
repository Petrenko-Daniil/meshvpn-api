package users

import (
	"context"
	"time"
)

// SetRetryWaitForTest overrides the projection backoff sleep hook on s for deterministic tests.
func SetRetryWaitForTest(s *Service, fn func(ctx context.Context, attempt int, delay time.Duration) error) {
	s.waitRetry = fn
}
