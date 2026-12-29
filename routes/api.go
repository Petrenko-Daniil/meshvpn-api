// Package routes registers HTTP API routes and realtime broadcast channels.
package routes

import (
	"net/http"

	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	authhandler "meshvpn.local/admin-api/handlers/auth"
	"meshvpn.local/admin-api/handlers/health"
	"meshvpn.local/admin-api/handlers/networks"
	"meshvpn.local/admin-api/handlers/seats"
	"meshvpn.local/admin-api/handlers/servers"
	"meshvpn.local/admin-api/handlers/users"
	"meshvpn.local/admin-api/internal/adapter/httpx"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/services"
)

// APIPrefix is the URL prefix under which all JSON API routes are mounted.
const APIPrefix = "/api/v1"

func resolveAuthenticator(r *web.Request) httpx.TokenAuthenticator {
	return services.From(r).Auth.AuthenticateToken
}

func resolveTokenPrecheck(r *web.Request, rawToken string) bool {
	return services.From(r).Auth.VerifySessionTokenSignature(rawToken)
}

func resolvePolicy(r *web.Request) *authz.Policy {
	return services.From(r).Policy
}

func resolveIdempotency(r *web.Request) httpx.IdempotencyStore {
	return services.From(r).Idempotency
}

// RegisterAPI mounts all JSON API routes under APIPrefix and records their
// declared access metadata into declared (if non-nil).
func RegisterAPI(declared *[]httpx.RouteAccess) func(route *routing.Router, cfg *config.Config) {
	channels := NewChannels()

	return func(route *routing.Router, _ *config.Config) {
		r := httpx.NewRouter(route, APIPrefix, resolveAuthenticator, resolvePolicy).
			WithTokenPrecheck(resolveTokenPrecheck)

		// Public auth entry point (rate-limited by account and IP inside domain).
		r.Public(http.MethodPost, "/auth/login", authhandler.Login).Name("auth.login")

		// Authenticated operator session routes.
		logoutLimit := httpx.NewRateLimit("auth:logout", 30)
		sessionReadLimit := httpx.NewRateLimit("auth:session:read", 120)
		r.Protected(http.MethodPost, "/auth/logout", authz.PermSessionRevoke, authhandler.Logout, logoutLimit).Name("auth.logout")
		r.Protected(http.MethodGet, "/auth/session", authz.PermSessionRead, authhandler.Session, sessionReadLimit).Name("auth.session")
		sessionListLimit := httpx.NewRateLimit("auth:sessions:list", 60)
		r.Protected(http.MethodGet, "/auth/sessions", authz.PermSessionRead, authhandler.ListSessions, sessionListLimit).Name("auth.sessions.index")
		sessionRevokeLimit := httpx.NewRateLimit("auth:sessions:revoke", 30)
		r.Protected(http.MethodDelete, "/auth/sessions/{sessionId}", authz.PermSessionRevoke, authhandler.RevokeSession, sessionRevokeLimit).Name("auth.sessions.revoke")

		// Network and server read endpoints matching api/openapi.yaml.
		fleetReadLimit := httpx.NewRateLimit("fleet:read", 120)
		r.Protected(http.MethodGet, "/networks", authz.PermNetworksList, networks.Index, fleetReadLimit).Name("networks.index")
		r.NetworkProtected(http.MethodGet, "/networks/{networkId}/servers", "networkId", authz.PermServersRead, servers.Index, fleetReadLimit).Name("servers.index")
		r.NetworkProtected(http.MethodGet, "/networks/{networkId}/servers/{serverId}", "networkId", authz.PermServersRead, servers.Show, fleetReadLimit).Name("servers.show")
		r.NetworkProtected(http.MethodGet, "/networks/{networkId}/fleet/summary", "networkId", authz.PermServersRead, servers.Summary, fleetReadLimit).Name("fleet.summary")

		// Users and devices management endpoints.
		usersReadLimit := httpx.NewRateLimit("users:read", 120)
		userMutateLimit := httpx.NewRateLimit("users:mutate", 60)
		deviceMutateLimit := httpx.NewRateLimit("devices:mutate", 60)
		idempotency := httpx.NewIdempotency(resolveIdempotency)
		r.NetworkProtected(http.MethodGet, "/networks/{networkId}/users", "networkId", authz.PermUsersRead, users.Index, usersReadLimit).Name("users.index")
		r.NetworkProtected(http.MethodPost, "/networks/{networkId}/users", "networkId", authz.PermUsersCreate, users.Create, userMutateLimit, idempotency).Name("users.create")
		r.NetworkProtected(http.MethodGet, "/networks/{networkId}/users/{userId}", "networkId", authz.PermUsersRead, users.Show, usersReadLimit).Name("users.show")
		r.NetworkProtected(http.MethodPatch, "/networks/{networkId}/users/{userId}", "networkId", authz.PermUsersUpdate, users.Update, userMutateLimit).Name("users.update")
		r.NetworkProtected(http.MethodDelete, "/networks/{networkId}/users/{userId}", "networkId", authz.PermUsersRevoke, users.Revoke, userMutateLimit).Name("users.revoke")
		r.NetworkProtected(http.MethodGet, "/networks/{networkId}/users/{userId}/devices", "networkId", authz.PermDevicesRead, users.DevicesIndex, usersReadLimit).Name("devices.index")
		r.NetworkProtected(http.MethodPost, "/networks/{networkId}/users/{userId}/devices", "networkId", authz.PermDevicesCreate, users.DevicesCreate, deviceMutateLimit, idempotency).Name("devices.create")
		r.NetworkProtected(http.MethodDelete, "/networks/{networkId}/devices/{deviceId}", "networkId", authz.PermDevicesRevoke, users.DevicesRevoke, deviceMutateLimit).Name("devices.revoke")

		// Resources listing and delegated res:lease seat management.
		seatsReadLimit := httpx.NewRateLimit("seats:read", 120)
		seatMutateLimit := httpx.NewRateLimit("seats:mutate", 60)
		r.NetworkProtected(http.MethodGet, "/networks/{networkId}/resources", "networkId", authz.PermResourcesRead, seats.ResourcesIndex, seatsReadLimit).Name("resources.index")
		r.NetworkProtected(http.MethodGet, "/networks/{networkId}/resources/{resourceId}/seats", "networkId", authz.PermSeatsRead, seats.Index, seatsReadLimit).Name("seats.index")
		r.NetworkProtected(http.MethodPost, "/networks/{networkId}/resources/{resourceId}/seats", "networkId", authz.PermSeatsCreate, seats.Create, seatMutateLimit, idempotency).Name("seats.create")
		r.NetworkProtected(http.MethodDelete, "/networks/{networkId}/resources/{resourceId}/seats/{seatId}", "networkId", authz.PermSeatsRevoke, seats.Revoke, seatMutateLimit).Name("seats.revoke")

		// Private broadcast channel authorization (Bearer auth + policy check).
		broadcastAuthLimit := httpx.NewRateLimit("broadcasting:auth", 60)
		r.Protected(http.MethodPost, "/broadcasting/auth", authz.PermRealtimeSubscribe, channels.Authorize, broadcastAuthLimit).Name("broadcasting.auth")

		if declared != nil {
			*declared = append(*declared, r.Declared()...)
		}
	}
}

// RegisterBare mounts non-versioned utility routes (such as /up) through the
// same explicit public/protected route registry.
func RegisterBare(declared *[]httpx.RouteAccess) func(route *routing.Router, cfg *config.Config) {
	return func(route *routing.Router, _ *config.Config) {
		r := httpx.NewRouter(route, "", resolveAuthenticator, resolvePolicy)

		healthLimit := httpx.NewIPRateLimit("health:read", 120)
		r.Public(http.MethodGet, "/up", health.Show, healthLimit).Name("health.show")

		if declared != nil {
			*declared = append(*declared, r.Declared()...)
		}
	}
}
