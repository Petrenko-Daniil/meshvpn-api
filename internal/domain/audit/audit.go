// Package audit defines immutable audit log records and detail sanitization.
package audit

import (
	"encoding/json"
	"strings"
	"time"
)

// Audit outcome values recorded for operator actions.
const (
	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
	OutcomeDenied  = "denied"
)

// Entry represents a single immutable audit log record.
type Entry struct {
	OccurredAt      time.Time
	ActorOperatorID *int64
	ActorHandle     string
	Action          string
	Outcome         string
	NetworkID       *string
	TargetType      *string
	TargetID        *string
	RemoteIP        *string
	Details         map[string]any
}

var forbiddenKeySubstrings = []string{
	"password",
	"credential",
	"secret",
	"token",
	"authorization",
	"cookie",
	"private_key",
	"privkey",
	"passphrase",
	"hash",
}

// SanitizeDetails returns a deep-sanitized copy of details with any secret-like
// keys removed so credentials, tokens, and hashes never enter the audit log.
func SanitizeDetails(details map[string]any) map[string]any {
	if len(details) == 0 {
		return map[string]any{}
	}
	clean := make(map[string]any, len(details))
	for k, v := range details {
		if isSensitiveKey(k) {
			continue
		}
		if nested, ok := v.(map[string]any); ok {
			clean[k] = SanitizeDetails(nested)
			continue
		}
		clean[k] = v
	}
	return clean
}

func isSensitiveKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	for _, needle := range forbiddenKeySubstrings {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// EncodeDetails sanitizes and JSON-encodes audit details.
func EncodeDetails(details map[string]any) (string, error) {
	raw, err := json.Marshal(SanitizeDetails(details))
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
