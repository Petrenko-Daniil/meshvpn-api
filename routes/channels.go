package routes

import (
	"errors"
	"net/http"
	"strings"

	"go.laravel.com/broadcast"
	"go.laravel.com/web"

	"meshvpn.local/admin-api/internal/adapter/broadcaster"
	"meshvpn.local/admin-api/internal/adapter/httpx"
	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/realtime"
	"meshvpn.local/admin-api/services"
)

// NetworkChannels authorizes private per-network broadcast channel subscriptions
// backed by the single deny-by-default authz.Policy, binding each subscription
// to the caller's session member ID so revocation closes live WebSockets.
type NetworkChannels struct{}

// NewChannels constructs the private per-network broadcast channel authorizer.
// No public or presence channels exist.
func NewChannels() *NetworkChannels {
	return &NetworkChannels{}
}

// Authorize validates the request, enforces PermRealtimeSubscribe on the target
// network, signs a private channel grant carrying the session's member ID in
// channel_data, and registers the session for realtime lifecycle tracking.
func (*NetworkChannels) Authorize(r *web.Request) *web.Response {
	res := authorizeNetworkChannel(r)
	res.Header.Set("Cache-Control", "no-store, private")
	return res
}

func authorizeNetworkChannel(r *web.Request) *web.Response {
	var form struct {
		SocketID    *string `json:"socket_id"`
		ChannelName *string `json:"channel_name"`
	}
	var invalid *web.InputError
	switch err := r.BindInto(&form); {
	case errors.As(err, &invalid) && len(invalid.Fields.Messages("socket_id")) > 0, err == nil && form.SocketID == nil:
		return web.Abortf(http.StatusBadRequest, "Broadcast authorization requires a `socket_id` string.")
	case errors.As(err, &invalid):
		return web.Abortf(http.StatusBadRequest, "Broadcast authorization requires a `channel_name` string.")
	case err != nil:
		return web.Fail(err)
	}
	socket := *form.SocketID
	// Match operator_realtime_leases.socket_id on PostgreSQL as well as SQLite.
	if err := broadcast.ValidateSocket(socket); err != nil || len(socket) > 64 {
		return web.Abortf(http.StatusBadRequest, "Invalid socket_id.")
	}
	if form.ChannelName == nil {
		return web.Abortf(http.StatusBadRequest, "Broadcast authorization requires a `channel_name` string.")
	}
	wire := *form.ChannelName

	baseName, isPrivate := strings.CutPrefix(wire, "private-")
	if !isPrivate || strings.HasPrefix(baseName, "encrypted-") {
		return web.Abort(http.StatusForbidden)
	}
	if broadcast.Private(baseName).Validate() != nil {
		return web.Abortf(http.StatusBadRequest, "Invalid broadcast channel name.")
	}
	networkID, ok := strings.CutPrefix(baseName, "networks.")
	if !ok || networkID == "" || strings.Contains(networkID, ".") {
		return web.Abort(http.StatusForbidden)
	}
	if _, err := realtime.PrivateChannelName(networkID); err != nil {
		return web.Abort(http.StatusForbidden)
	}

	principal := httpx.Principal(r)
	if principal == nil {
		return web.Abort(http.StatusForbidden)
	}
	svcs := services.From(r)
	if svcs == nil || svcs.Policy == nil {
		return web.Abort(http.StatusForbidden)
	}
	if err := svcs.Policy.AuthorizeNetwork(&principal.Subject, networkID, authz.PermRealtimeSubscribe); err != nil {
		return web.Abort(http.StatusForbidden)
	}
	if svcs.BroadcastConnection != "reverb" || svcs.Auth == nil {
		return web.Abort(http.StatusForbidden)
	}

	// Atomically re-verify live session, operator, and grant state in DB and
	// persist the lease BEFORE signing the Reverb grant so concurrent revocations
	// and API process restarts can never leave an untracked WebSocket.
	memberID, err := svcs.Auth.IssueRealtimeLease(r, principal, networkID, socket)
	if err != nil {
		if errors.Is(err, domain.ErrForbidden) || errors.Is(err, domain.ErrUnauthorized) {
			return web.Abort(http.StatusForbidden)
		}
		return web.Fail(err)
	}
	grant, err := broadcaster.AuthorizePrivateMember(svcs.ReverbConn, socket, wire, memberID)
	if err != nil {
		return web.Abort(http.StatusForbidden)
	}
	return web.JSON(grant)
}
