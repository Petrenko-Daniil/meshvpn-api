package routes

import (
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"meshvpn.local/admin-api/internal/adapter/httpx"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/services"
)

// NewChannels configures private per-network broadcast channel authorization
// backed by the single deny-by-default authz.Policy. No public channels exist.
func NewChannels() *routing.Channels {
	ch := &routing.Channels{}
	ch.Private("networks.{networkId}", authorizeNetworkChannel)
	return ch
}

func authorizeNetworkChannel(r *web.Request, user *httpx.AuthPrincipal) (bool, error) {
	if user == nil || user.Principal == nil {
		return false, nil
	}
	networkID := httpx.PathParam(r, "networkId")
	err := services.From(r).Policy.AuthorizeNetwork(&user.Principal.Subject, networkID, authz.PermRealtimeSubscribe)
	if err != nil {
		return false, nil
	}
	return true, nil
}
