package auth_test

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"meshvpn.local/admin-api/internal/domain/auth"
)

type terminateFunc func(context.Context, string) error

func (f terminateFunc) TerminateMember(ctx context.Context, id string) error { return f(ctx, id) }

func TestSweepPaginatesAndResumesAfterInterruption(t *testing.T) {
	f := newDeviceFixture(t)
	now := f.clk.now
	for i := int64(1); i <= 501; i++ {
		f.store.leases[i] = auth.RealtimeLease{ID: i, MemberID: strconv.FormatInt(i, 10), RevokedAt: &now}
	}
	f.store.leases[502] = auth.RealtimeLease{ID: 502, MemberID: "expired", ExpiresAt: now}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls []string
	f.svc.SetRealtimeTerminator(terminateFunc(func(_ context.Context, id string) error {
		calls = append(calls, id)
		if len(calls) == 1 {
			cancel()
		}
		return nil
	}), time.Hour)
	if err := f.svc.SweepRealtimeSessions(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted sweep: %v", err)
	}
	if err := f.svc.SweepRealtimeSessions(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 503 || calls[1] != "2" || calls[501] != "expired" || calls[502] != "1" || f.store.leases[502].RevokedAt == nil {
		t.Fatalf("incomplete or duplicate sweep: %v", calls)
	}
}
