package httpx

import (
	"strconv"
	"testing"
	"time"
)

func TestMemRateLimiterSaturationKeepsRecentFailures(t *testing.T) {
	l := newMemRateLimiter(1, time.Minute)
	now := time.Unix(1, 0)
	for i := range maxMemLimiterEntries + 1 {
		l.hit(strconv.Itoa(i), now)
	}
	if len(l.entries) != maxMemLimiterEntries {
		t.Fatal("failure table lost its bound or was cleared")
	}
	if _, ok := l.check("1", now); ok {
		t.Fatal("unrelated key reset the budget")
	}
	if _, ok := l.hit("1", now.Add(time.Minute)); !ok {
		t.Fatal("expired budget did not reset")
	}
}
