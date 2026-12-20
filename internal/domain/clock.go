package domain

import "time"

// Clock provides UTC timestamps for domain logic.
type Clock interface {
	NowUTC() time.Time
}

// SystemClock returns the current system time normalized to UTC.
type SystemClock struct{}

func (SystemClock) NowUTC() time.Time {
	return time.Now().UTC()
}
