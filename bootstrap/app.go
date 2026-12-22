// Package bootstrap constructs and configures the admin API application.
package bootstrap

import (
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/web"

	"meshvpn.local/admin-api/commands"
	"meshvpn.local/admin-api/database/migrations"
	"meshvpn.local/admin-api/internal/adapter/httpx"
	"meshvpn.local/admin-api/routes"
	"meshvpn.local/admin-api/services"
)

// Options returns the Laravel for Go application configuration.
func Options() laravel.Options {
	opts, _ := BuildOptions()
	return opts
}

// BuildOptions constructs laravel.Options alongside a closure that returns the
// declared RouteAccess entries collected during route registration, used by
// route authorization coverage tests.
func BuildOptions() (laravel.Options, func() []httpx.RouteAccess) {
	var declared []httpx.RouteAccess

	opts := laravel.Options{
		Configure: func(cfg *config.Config, _ *config.Env) {
			// This service is a JSON API only; do not expose local filesystem
			// storage routes (/storage/...) automatically mounted by the framework.
			for name, disk := range cfg.Filesystems.Disks {
				if local, ok := disk.(config.LocalDisk); ok && local.Mount != "" {
					local.Mount = ""
					cfg.Filesystems.Disks[name] = local
				}
			}
		},
		Routes: laravel.Routes{
			API:       routes.RegisterAPI(&declared),
			APIPrefix: routes.APIPrefix,
			Bare:      routes.RegisterBare(&declared),
		},
		Errors: web.Errors{
			Respond:   httpx.FormatErrorResponse,
			DontFlash: []string{"credential", "password", "token", "secret"},
		},
		Drivers:    []db.Driver{postgres.Driver, sqlite.Driver},
		Migrations: migrations.All,
		Commands:   commands.All,
		Services:   laravel.BuildServices(services.New),
	}

	return opts, func() []httpx.RouteAccess {
		out := make([]httpx.RouteAccess, len(declared))
		copy(out, declared)
		return out
	}
}
