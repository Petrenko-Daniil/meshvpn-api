// Package realtime defines network-scoped realtime events and the publisher port.
package realtime

import (
	"context"
	"fmt"
	"regexp"

	"meshvpn.local/admin-api/internal/domain"
)

var validNetworkID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// Event is a network-scoped realtime message matching the envelope shape in
// api/realtime.md. Every event targets a private per-network channel.
type Event struct {
	Type      string         `json:"type"`
	NetworkID string         `json:"networkId"`
	Seq       int64          `json:"seq"`
	SentAt    int64          `json:"sentAt"`
	Payload   map[string]any `json:"payload"`
}

// Validate checks that e is well-formed and bound to a valid network ID.
func (e Event) Validate() error {
	if e.Type == "" {
		return &domain.ValidationError{Field: "type", Message: "event type is required"}
	}
	if _, err := PrivateChannelName(e.NetworkID); err != nil {
		return err
	}
	return nil
}

// PrivateChannelName returns the base private channel name (without the
// "private-" transport prefix) for networkID.
func PrivateChannelName(networkID string) (string, error) {
	if !validNetworkID.MatchString(networkID) {
		return "", &domain.ValidationError{
			Field:   "networkId",
			Message: fmt.Sprintf("invalid network id %q for private channel", networkID),
		}
	}
	return "networks." + networkID, nil
}

// Publisher emits domain realtime events to authorized network subscribers.
type Publisher interface {
	Publish(ctx context.Context, event Event) error
}

// LeaseMemberID returns the unique Reverb subscriber identifier bound to a
// single realtime channel authorization lease. It uses only URL-safe ASCII
// characters so HTTP path signing and matching are identical across proxies.
func LeaseMemberID(sessionID int64, nonce string) string {
	return fmt.Sprintf("sess-%d-%s", sessionID, nonce)
}

// SessionTerminator closes active realtime WebSocket connections associated
// with a revoked, expired, or de-authorized realtime lease member ID.
type SessionTerminator interface {
	TerminateMember(ctx context.Context, memberID string) error
}
