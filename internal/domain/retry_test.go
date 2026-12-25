package domain_test

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"meshvpn.local/admin-api/internal/domain"
)

type fixedUint32Reader struct {
	vals []uint32
	idx  int
}

func (r *fixedUint32Reader) Read(p []byte) (int, error) {
	if len(p) < 4 {
		return 0, errors.New("short buffer")
	}
	v := r.vals[r.idx%len(r.vals)]
	r.idx++
	binary.LittleEndian.PutUint32(p[:4], v)
	return 4, nil
}

func TestBackoffDelayGrowthJitterAndCap(t *testing.T) {
	base := 2 * time.Millisecond
	maxD := 10 * time.Millisecond

	minRng := &fixedUint32Reader{vals: []uint32{0}}
	// Use jitterSpan values explicitly so modulo yields the exact upper bound.
	// Attempt 0: span=1ms (1_000_000ns) -> mod 1_000_001 -> pass 1_000_000.
	// Attempt 1: span=2ms (2_000_000ns) -> mod 2_000_001 -> pass 2_000_000.
	// Attempt 4: span=5ms (5_000_000ns) -> mod 5_000_001 -> pass 5_000_000.
	maxRng := &fixedUint32Reader{vals: []uint32{1_000_000, 2_000_000, 5_000_000}}

	// Attempt 0: ceil=2ms -> [1ms, 2ms]
	if got := domain.BackoffDelay(0, base, maxD, minRng); got != 1*time.Millisecond {
		t.Fatalf("attempt 0 min jitter = %v, want 1ms", got)
	}
	if got := domain.BackoffDelay(0, base, maxD, maxRng); got != 2*time.Millisecond {
		t.Fatalf("attempt 0 max jitter = %v, want 2ms", got)
	}

	// Attempt 1: ceil=4ms -> [2ms, 4ms]
	if got := domain.BackoffDelay(1, base, maxD, minRng); got != 2*time.Millisecond {
		t.Fatalf("attempt 1 min jitter = %v, want 2ms", got)
	}
	if got := domain.BackoffDelay(1, base, maxD, maxRng); got != 4*time.Millisecond {
		t.Fatalf("attempt 1 max jitter = %v, want 4ms", got)
	}

	// Attempt 4: capped at 10ms -> [5ms, 10ms]
	if got := domain.BackoffDelay(4, base, maxD, minRng); got != 5*time.Millisecond {
		t.Fatalf("attempt 4 min jitter = %v, want 5ms", got)
	}
	if got := domain.BackoffDelay(4, base, maxD, maxRng); got != 10*time.Millisecond {
		t.Fatalf("attempt 4 max jitter = %v, want 10ms", got)
	}
}

func TestSleepContextRespectsCanceledCtxWithoutWaiting(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := domain.SleepContext(ctx, 10*time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("SleepContext canceled = %v, want context.Canceled", err)
	}
	if err := domain.SleepContext(context.Background(), 0); err != nil {
		t.Fatalf("SleepContext zero delay = %v, want nil", err)
	}
}
