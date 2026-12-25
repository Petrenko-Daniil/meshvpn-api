package users

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"meshvpn.local/admin-api/internal/domain"
)

func TestUnconfirmedHidesDomainSentinels(t *testing.T) {
	for _, cause := range []error{domain.ErrConflict, domain.ErrNotFound} {
		err := unconfirmed(fmt.Errorf("sync: %w", cause))
		if !errors.Is(err, ErrOutcomeUnconfirmed) || !errors.Is(err, domain.ErrUnavailable) || errors.Is(err, cause) {
			t.Fatalf("unconfirmed(%v) = %v", cause, err)
		}
	}
	if err := unconfirmed(fmt.Errorf("sync: %w", context.Canceled)); !errors.Is(err, context.Canceled) {
		t.Fatalf("context error lost: %v", err)
	}
}
