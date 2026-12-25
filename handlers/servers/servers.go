// Package servers provides HTTP handlers for network server nodes.
package servers

import (
	"go.laravel.com/web"

	"meshvpn.local/admin-api/internal/adapter/httpx"
	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/services"
)

// Index implements GET /api/v1/networks/{networkId}/servers.
func Index(r *web.Request) *web.Response {
	principal := httpx.Principal(r)
	if principal == nil {
		return httpx.Error(r, domain.ErrUnauthorized)
	}
	networkID := httpx.PathParam(r, "networkId")
	res, err := services.From(r).Fleet.ListServers(r, &principal.Subject, networkID)
	if err != nil {
		return httpx.Error(r, err)
	}
	return httpx.OK(res)
}

// Show implements GET /api/v1/networks/{networkId}/servers/{serverId}.
func Show(r *web.Request) *web.Response {
	principal := httpx.Principal(r)
	if principal == nil {
		return httpx.Error(r, domain.ErrUnauthorized)
	}
	networkID := httpx.PathParam(r, "networkId")
	serverID := httpx.PathParam(r, "serverId")
	server, err := services.From(r).Fleet.GetServer(r, &principal.Subject, networkID, serverID)
	if err != nil {
		return httpx.Error(r, err)
	}
	return httpx.OK(server)
}

// Summary implements GET /api/v1/networks/{networkId}/fleet/summary.
func Summary(r *web.Request) *web.Response {
	principal := httpx.Principal(r)
	if principal == nil {
		return httpx.Error(r, domain.ErrUnauthorized)
	}
	networkID := httpx.PathParam(r, "networkId")
	summary, err := services.From(r).Fleet.GetSummary(r, &principal.Subject, networkID)
	if err != nil {
		return httpx.Error(r, err)
	}
	return httpx.OK(summary)
}
