// Package broadcaster adapts Laravel Reverb broadcasting to domain/realtime.
package broadcaster

import (
	"context"

	"go.laravel.com/broadcast"

	"meshvpn.local/admin-api/internal/domain/realtime"
)

// ReverbPublisher adapts go.laravel.com/broadcast to domain/realtime.Publisher.
// It publishes exclusively to private per-network channels ("private-networks.<id>").
type ReverbPublisher struct{}

// Publish validates event and broadcasts it to the private network channel.
func (ReverbPublisher) Publish(ctx context.Context, event realtime.Event) error {
	if err := event.Validate(); err != nil {
		return err
	}
	channelName, err := realtime.PrivateChannelName(event.NetworkID)
	if err != nil {
		return err
	}
	payload := event.Payload
	if payload == nil {
		payload = map[string]any{}
	}
	envelope := map[string]any{
		"type":      event.Type,
		"networkId": event.NetworkID,
		"seq":       event.Seq,
		"sentAt":    event.SentAt,
		"payload":   payload,
	}
	return broadcast.Send(ctx, broadcast.Private(channelName), event.Type, envelope)
}
