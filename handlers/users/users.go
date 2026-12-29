// Package users provides HTTP handlers for network users and devices.
package users

import (
	"net/http"

	"go.laravel.com/web"

	"meshvpn.local/admin-api/internal/adapter/httpx"
	"meshvpn.local/admin-api/internal/domain"
	domainusers "meshvpn.local/admin-api/internal/domain/users"
	"meshvpn.local/admin-api/services"
)

// Index implements GET /api/v1/networks/{networkId}/users.
func Index(r *web.Request) *web.Response {
	principal := httpx.Principal(r)
	if principal == nil {
		return httpx.Error(r, domain.ErrUnauthorized)
	}
	networkID := httpx.PathParam(r, "networkId")
	statusFilter := r.URL.Query().Get("status")
	res, err := services.From(r).Users.ListUsers(r, &principal.Subject, networkID, statusFilter)
	if err != nil {
		return httpx.Error(r, err)
	}
	return httpx.OK(res)
}

// Create implements POST /api/v1/networks/{networkId}/users.
func Create(r *web.Request) *web.Response {
	principal := httpx.Principal(r)
	if principal == nil {
		return httpx.Error(r, domain.BeforeMutation(domain.ErrUnauthorized))
	}
	var in domainusers.CreateUserInput
	if err := httpx.DecodeJSON(r, &in); err != nil {
		return httpx.Error(r, domain.BeforeMutation(err))
	}
	networkID := httpx.PathParam(r, "networkId")
	user, err := services.From(r).Users.CreateUser(r, &principal.Subject, networkID, in, httpx.ClientIP(r))
	if err != nil {
		return httpx.Error(r, err)
	}
	return httpx.JSON(http.StatusCreated, user)
}

// Show implements GET /api/v1/networks/{networkId}/users/{userId}.
func Show(r *web.Request) *web.Response {
	principal := httpx.Principal(r)
	if principal == nil {
		return httpx.Error(r, domain.ErrUnauthorized)
	}
	networkID := httpx.PathParam(r, "networkId")
	userID := httpx.PathParam(r, "userId")
	user, err := services.From(r).Users.GetUser(r, &principal.Subject, networkID, userID)
	if err != nil {
		return httpx.Error(r, err)
	}
	return httpx.OK(user)
}

// Update implements PATCH /api/v1/networks/{networkId}/users/{userId}.
func Update(r *web.Request) *web.Response {
	principal := httpx.Principal(r)
	if principal == nil {
		return httpx.Error(r, domain.ErrUnauthorized)
	}
	var in domainusers.UpdateUserInput
	if err := httpx.DecodeJSON(r, &in); err != nil {
		return httpx.Error(r, err)
	}
	networkID := httpx.PathParam(r, "networkId")
	userID := httpx.PathParam(r, "userId")
	user, err := services.From(r).Users.UpdateUser(r, &principal.Subject, networkID, userID, in, httpx.ClientIP(r))
	if err != nil {
		return httpx.Error(r, err)
	}
	return httpx.OK(user)
}

// Revoke implements DELETE /api/v1/networks/{networkId}/users/{userId}.
func Revoke(r *web.Request) *web.Response {
	principal := httpx.Principal(r)
	if principal == nil {
		return httpx.Error(r, domain.ErrUnauthorized)
	}
	networkID := httpx.PathParam(r, "networkId")
	userID := httpx.PathParam(r, "userId")
	if err := services.From(r).Users.RevokeUser(r, &principal.Subject, networkID, userID, httpx.ClientIP(r)); err != nil {
		return httpx.Error(r, err)
	}
	return httpx.NoContent()
}

// DevicesIndex implements GET /api/v1/networks/{networkId}/users/{userId}/devices.
func DevicesIndex(r *web.Request) *web.Response {
	principal := httpx.Principal(r)
	if principal == nil {
		return httpx.Error(r, domain.ErrUnauthorized)
	}
	networkID := httpx.PathParam(r, "networkId")
	userID := httpx.PathParam(r, "userId")
	res, err := services.From(r).Users.ListDevices(r, &principal.Subject, networkID, userID)
	if err != nil {
		return httpx.Error(r, err)
	}
	return httpx.OK(res)
}

// DevicesCreate implements POST /api/v1/networks/{networkId}/users/{userId}/devices.
func DevicesCreate(r *web.Request) *web.Response {
	principal := httpx.Principal(r)
	if principal == nil {
		return httpx.Error(r, domain.BeforeMutation(domain.ErrUnauthorized))
	}
	var in domainusers.CreateDeviceInput
	if err := httpx.DecodeJSON(r, &in); err != nil {
		return httpx.Error(r, domain.BeforeMutation(err))
	}
	networkID := httpx.PathParam(r, "networkId")
	userID := httpx.PathParam(r, "userId")
	dev, err := services.From(r).Users.CreateDevice(r, &principal.Subject, networkID, userID, in, httpx.ClientIP(r))
	if err != nil {
		return httpx.Error(r, err)
	}
	return httpx.JSON(http.StatusCreated, dev)
}

// DevicesRevoke implements DELETE /api/v1/networks/{networkId}/devices/{deviceId}.
func DevicesRevoke(r *web.Request) *web.Response {
	principal := httpx.Principal(r)
	if principal == nil {
		return httpx.Error(r, domain.ErrUnauthorized)
	}
	var in domainusers.RevokeDeviceInput
	if err := httpx.DecodeOptionalJSON(r, &in); err != nil {
		return httpx.Error(r, err)
	}
	networkID := httpx.PathParam(r, "networkId")
	deviceID := httpx.PathParam(r, "deviceId")
	if err := services.From(r).Users.RevokeDevice(r, &principal.Subject, networkID, deviceID, in, httpx.ClientIP(r)); err != nil {
		return httpx.Error(r, err)
	}
	return httpx.NoContent()
}
