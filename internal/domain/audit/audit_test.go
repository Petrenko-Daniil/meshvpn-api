package audit_test

import (
	"strings"
	"testing"

	"meshvpn.local/admin-api/internal/domain/audit"
)

func TestEncodeDetailsStripsSensitiveKeys(t *testing.T) {
	encoded, err := audit.EncodeDetails(map[string]any{
		"session_id":    int64(42),
		"password":      "super-secret",
		"credential":    "also-secret",
		"token":         "raw-bearer-token",
		"token_hash":    "deadbeef",
		"Authorization": "Bearer abc",
		"nested": map[string]any{
			"ok":            "kept",
			"client_secret": "drop-me",
		},
	})
	if err != nil {
		t.Fatalf("encode details: %v", err)
	}
	for _, leaked := range []string{"super-secret", "also-secret", "raw-bearer-token", "deadbeef", "Bearer abc", "drop-me"} {
		if strings.Contains(encoded, leaked) {
			t.Errorf("audit details leaked sensitive value %q: %s", leaked, encoded)
		}
	}
	if !strings.Contains(encoded, `"session_id":42`) || !strings.Contains(encoded, `"ok":"kept"`) {
		t.Errorf("expected safe metadata to be preserved, got %s", encoded)
	}
}
