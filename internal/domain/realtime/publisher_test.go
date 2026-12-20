package realtime_test

import (
	"errors"
	"testing"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/realtime"
)

func TestPrivateChannelNameValidation(t *testing.T) {
	ch, err := realtime.PrivateChannelName("net-eu-01")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ch != "networks.net-eu-01" {
		t.Fatalf("got %q, want %q", ch, "networks.net-eu-01")
	}

	for _, bad := range []string{"", "net.eu", "net eu", "../etc", "net:1"} {
		if _, err := realtime.PrivateChannelName(bad); !errors.Is(err, domain.ErrInvalidInput) {
			t.Errorf("expected invalid network id %q to fail with ErrInvalidInput, got %v", bad, err)
		}
	}
}
