// Package networks provides HTTP handlers for listing operator networks.
package networks

import (
	"go.laravel.com/web"

	"meshvpn.local/admin-api/internal/adapter/httpx"
	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/services"
)

// Index implements GET /api/v1/networks.
func Index(r *web.Request) *web.Response {
	principal := httpx.Principal(r)
	if principal == nil {
		return httpx.Error(r, domain.ErrUnauthorized)
	}
	items, err := services.From(r).Fleet.ListNetworks(r, &principal.Subject)
	if err != nil {
		return httpx.Error(r, err)
	}
	return httpx.OK(map[string]any{"items": items})
}
