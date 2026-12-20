package routes

import (
	"net/http"

	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	authhandler "meshvpn.local/admin-api/handlers/auth"
	"meshvpn.local/admin-api/handlers/health"
	"meshvpn.local/admin-api/handlers/networks"
	"meshvpn.local/admin-api/handlers/servers"
	"meshvpn.local/admin-api/internal/adapter/httpx"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/services"
)

const APIPrefix = "/api/v1"

func resolveAuthenticator(r *web.Request) httpx.TokenAuthenticator {
	return services.From(r).Auth.AuthenticateToken
}

func resolvePolicy(r *web.Request) *authz.Policy {
	return services.From(r).Policy
}

// RegisterAPI mounts all JSON API routes under APIPrefix and records their
// declared access metadata into declared (if non-nil).
func RegisterAPI(declared *[]httpx.RouteAccess) func(route *routing.Router, cfg *config.Config) {
	channels := NewChannels()

	return func(route *routing.Router, _ *config.Config) {
		r := httpx.NewRouter(route, APIPrefix, resolveAuthenticator, resolvePolicy)

		// Public auth entry point (rate-limited by account and IP inside domain).
		r.Public(http.MethodPost, "/auth/login", authhandler.Login).Name("auth.login")

		// Authenticated operator session routes.
		r.Protected(http.MethodPost, "/auth/logout", authz.PermSessionRevoke, authhandler.Logout).Name("auth.logout")
		r.Protected(http.MethodGet, "/auth/session", authz.PermSessionRead, authhandler.Session).Name("auth.session")

		// Network and server read endpoints matching api/openapi.yaml.
		r.Protected(http.MethodGet, "/networks", authz.PermNetworksList, networks.Index).Name("networks.index")
		r.NetworkProtected(http.MethodGet, "/networks/{networkId}/servers", "networkId", authz.PermServersRead, servers.Index).Name("servers.index")
		r.NetworkProtected(http.MethodGet, "/networks/{networkId}/servers/{serverId}", "networkId", authz.PermServersRead, servers.Show).Name("servers.show")

		// Private broadcast channel authorization (Bearer auth + policy check).
		r.Protected(http.MethodPost, "/broadcasting/auth", authz.PermRealtimeSubscribe, channels.Authorize).Name("broadcasting.auth")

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

		r.Public(http.MethodGet, "/up", health.Show).Name("health.show")

		if declared != nil {
			*declared = append(*declared, r.Declared()...)
		}
	}
}
