// Package bootstrap constructs and configures the admin API application.
package bootstrap

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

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

// PathPrefixEnv names the optional environment variable holding a secret URL
// path prefix. When set, every request outside it is answered with a plain 404.
const PathPrefixEnv = httpx.PathPrefixEnv

// Options returns the Laravel for Go application configuration.
func Options() laravel.Options {
	opts, _ := BuildOptions()
	return opts
}

// UsersReconcileTickName is the registered tick that reconciles stale user and
// device mutation reservations against network authorities at startup and
// periodically thereafter.
const UsersReconcileTickName = "users-reconcile-reservations"

// BuildOptions constructs laravel.Options alongside a closure that returns the
// declared RouteAccess entries collected during route registration, used by
// route authorization coverage tests.
func BuildOptions() (laravel.Options, func() []httpx.RouteAccess) {
	var declared []httpx.RouteAccess
	var pathPrefix string
	var startupReconciled atomic.Bool

	opts := laravel.Options{
		Configure: func(cfg *config.Config, env *config.Env) {
			// Optional secret path prefix; empty leaves the application as is.
			pathPrefix = env.String(PathPrefixEnv, "")
			if httpx.NormalizeSecretPrefix(pathPrefix) != "" {
				// The framework answers debug endpoints before any middleware,
				// which would reveal the application outside the prefix.
				cfg.App.Debug = false
			}

			// This service is a JSON API only; do not expose local filesystem
			// storage routes (/storage/...) automatically mounted by the framework.
			for name, disk := range cfg.Filesystems.Disks {
				if local, ok := disk.(config.LocalDisk); ok && local.Mount != "" {
					local.Mount = ""
					cfg.Filesystems.Disks[name] = local
				}
			}
		},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			if prefix := httpx.NewSecretPrefix(pathPrefix); prefix != nil {
				// First, so that nothing else (security headers, host checks,
				// CORS) runs or answers for a request outside the prefix.
				m.Global.Prepend(prefix)
				// reverb:start has its own stack and never runs Global.
				m.Reverb.Prepend(prefix)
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
		Ticks: []laravel.Tick{
			{
				Name:        UsersReconcileTickName,
				Every:       1 * time.Minute,
				Immediately: true,
				When:        func(host laravel.Host) bool { return host.IsServer() },
				Run: func(ctx context.Context) error {
					svc := services.From(ctx).Users
					if svc == nil {
						return nil
					}
					if !startupReconciled.Load() {
						report := svc.ReconcileStartup(ctx)
						if len(report.Errors) == 0 {
							startupReconciled.Store(true)
						}
						return errors.Join(report.Errors...)
					}
					return errors.Join(svc.ReconcileStaleReservations(ctx).Errors...)
				},
			},
		},
	}

	return opts, func() []httpx.RouteAccess {
		out := make([]httpx.RouteAccess, len(declared))
		copy(out, declared)
		return out
	}
}
