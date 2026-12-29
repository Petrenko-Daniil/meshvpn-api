// Package seats provides HTTP handlers for resources and seat leases.
package seats

import (
	"net/http"

	"go.laravel.com/web"

	"meshvpn.local/admin-api/internal/adapter/httpx"
	"meshvpn.local/admin-api/internal/domain"
	domainseats "meshvpn.local/admin-api/internal/domain/seats"
	"meshvpn.local/admin-api/services"
)

// ResourcesIndex implements GET /api/v1/networks/{networkId}/resources.
func ResourcesIndex(r *web.Request) *web.Response {
	principal := httpx.Principal(r)
	if principal == nil {
		return httpx.Error(r, domain.ErrUnauthorized)
	}
	networkID := httpx.PathParam(r, "networkId")
	res, err := services.From(r).Seats.ListResources(r, &principal.Subject, networkID)
	if err != nil {
		return httpx.Error(r, err)
	}
	return httpx.OK(res)
}

// Index implements GET /api/v1/networks/{networkId}/resources/{resourceId}/seats.
func Index(r *web.Request) *web.Response {
	principal := httpx.Principal(r)
	if principal == nil {
		return httpx.Error(r, domain.ErrUnauthorized)
	}
	networkID := httpx.PathParam(r, "networkId")
	resourceID := httpx.PathParam(r, "resourceId")
	res, err := services.From(r).Seats.ListSeats(r, &principal.Subject, networkID, resourceID)
	if err != nil {
		return httpx.Error(r, err)
	}
	return httpx.OK(res)
}

// Create implements POST /api/v1/networks/{networkId}/resources/{resourceId}/seats.
func Create(r *web.Request) *web.Response {
	principal := httpx.Principal(r)
	if principal == nil {
		return httpx.Error(r, domain.BeforeMutation(domain.ErrUnauthorized))
	}
	var in domainseats.CreateSeatLeaseInput
	if err := httpx.DecodeJSON(r, &in); err != nil {
		return httpx.Error(r, domain.BeforeMutation(err))
	}
	networkID := httpx.PathParam(r, "networkId")
	resourceID := httpx.PathParam(r, "resourceId")
	lease, err := services.From(r).Seats.IssueSeat(r, &principal.Subject, networkID, resourceID, in, httpx.ClientIP(r))
	if err != nil {
		return httpx.Error(r, err)
	}
	return httpx.JSON(http.StatusCreated, lease)
}

// Revoke implements DELETE /api/v1/networks/{networkId}/resources/{resourceId}/seats/{seatId}.
func Revoke(r *web.Request) *web.Response {
	principal := httpx.Principal(r)
	if principal == nil {
		return httpx.Error(r, domain.ErrUnauthorized)
	}
	networkID := httpx.PathParam(r, "networkId")
	resourceID := httpx.PathParam(r, "resourceId")
	seatID := httpx.PathParam(r, "seatId")
	if err := services.From(r).Seats.RevokeSeat(r, &principal.Subject, networkID, resourceID, seatID, httpx.ClientIP(r)); err != nil {
		return httpx.Error(r, err)
	}
	return httpx.NoContent()
}
