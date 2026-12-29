// Package bootstrap constructs and configures the admin API application.
package bootstrap

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/middleware"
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

// TrustedProxiesEnv names the optional environment variable holding trusted
// reverse proxy IPs or CIDRs (comma-separated). Empty trusts no proxies.
const TrustedProxiesEnv = httpx.TrustedProxiesEnv

// Options returns the Laravel for Go application configuration.
func Options() laravel.Options {
	opts, _ := BuildOptions()
	return opts
}

// UsersProjectTickName is the registered tick that syncs user and device ops
// from network authorities and projects evaluated oplog state into the DB at
// startup and periodically thereafter.
const UsersProjectTickName = "users-project-oplog"

// FleetPollTickName is the registered tick that polls authority GET /v1/health
// across configured networks and persists fleet liveness and digest state.
const FleetPollTickName = "fleet-poll-health"

// FleetStaleTickName is the registered tick that sweeps servers whose
// lastContactAt exceeded the configured stale threshold and publishes stale events.
const FleetStaleTickName = "fleet-sweep-stale"

// SeatsReconcileTickName is the registered tick that safely reconciles
// ambiguous seat-lease reservations against the authority / signer state.
const SeatsReconcileTickName = "seats-reconcile-reservations"

// RealtimeSweepTickName is the registered tick that terminates active Reverb
// WebSocket subscriptions whose session expired, was revoked, lost its network
// grant, or exceeded the maximum WebSocket connection TTL.
const RealtimeSweepTickName = "realtime-sweep-sessions"

// BuildOptions constructs laravel.Options alongside a closure that returns the
// declared RouteAccess entries collected during route registration, used by
// route authorization coverage tests.
func BuildOptions() (laravel.Options, func() []httpx.RouteAccess) {
	var declared []httpx.RouteAccess
	var pathPrefix string
	var trustedProxies []string

	opts := laravel.Options{
		Configure: func(cfg *config.Config, env *config.Env) {
			// Optional secret path prefix; empty leaves the application as is.
			pathPrefix = env.String(PathPrefixEnv, "")
			trustedProxies = httpx.ParseTrustedProxies(env.String(TrustedProxiesEnv, ""))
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

			// Enforce conservative Reverb connection, channel, and message rate
			// limits whenever they are not explicitly overridden in the env.
			applySafeReverbDefaults(cfg, env)
		},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			// Always assigned, so that a platform default cannot trust every peer.
			m.Proxies = trustedProxies
			// Allow non-credentialed cross-origin health checks from the admin SPA
			// on /up alongside /api/* while keeping SecretPrefix first.
			m.Replace(middleware.HandleCORS{Paths: []string{"api/*", "up"}})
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
				Name:        UsersProjectTickName,
				Every:       1 * time.Minute,
				Immediately: true,
				When:        func(host laravel.Host) bool { return host.IsServer() },
				Run: func(ctx context.Context) error {
					svc := services.From(ctx).Users
					if svc == nil {
						return nil
					}
					return errors.Join(svc.ProjectAllNetworks(ctx).Errors...)
				},
			},
			{
				Name:        FleetPollTickName,
				Every:       30 * time.Second,
				Immediately: true,
				When:        func(host laravel.Host) bool { return host.IsServer() },
				Run: func(ctx context.Context) error {
					svc := services.From(ctx).Fleet
					if svc == nil {
						return nil
					}
					return errors.Join(svc.PollAllNetworks(ctx).Errors...)
				},
			},
			{
				Name:  FleetStaleTickName,
				Every: 15 * time.Second,
				When:  func(host laravel.Host) bool { return host.IsServer() },
				Run: func(ctx context.Context) error {
					svc := services.From(ctx).Fleet
					if svc == nil {
						return nil
					}
					_, err := svc.SweepStale(ctx)
					return err
				},
			},
			{
				Name:  SeatsReconcileTickName,
				Every: 15 * time.Second,
				When:  func(host laravel.Host) bool { return host.IsServer() },
				Run: func(ctx context.Context) error {
					svc := services.From(ctx).Seats
					if svc == nil {
						return nil
					}
					return errors.Join(svc.ReconcileAllNetworks(ctx).Errors...)
				},
			},
			{
				Name:  RealtimeSweepTickName,
				Every: 15 * time.Second,
				When:  func(host laravel.Host) bool { return host.IsServer() },
				Run: func(ctx context.Context) error {
					svc := services.From(ctx).Auth
					if svc == nil {
						return nil
					}
					return svc.SweepRealtimeSessions(ctx)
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

const (
	defaultReverbMaxConnections           = 128
	defaultReverbMaxChannelsPerConnection = 16
	defaultReverbRateLimitAttempts        = 30
	defaultReverbRateLimitDecay           = 60 * time.Second
)

func applySafeReverbDefaults(cfg *config.Config, env *config.Env) {
	_, hasAllowedOrigins := env.Lookup("REVERB_APP_ALLOWED_ORIGINS")
	_, hasMaxConns := env.Lookup("REVERB_APP_MAX_CONNECTIONS")
	_, hasMaxChannels := env.Lookup("REVERB_APP_MAX_CHANNELS_PER_CONNECTION")
	_, hasRateLimit := env.Lookup("REVERB_APP_RATE_LIMITING_ENABLED")
	_, hasClientEvents := env.Lookup("REVERB_APP_ACCEPT_CLIENT_EVENTS_FROM")
	defaultOrigins := defaultReverbAllowedOrigins(env)

	for i := range cfg.Reverb.Apps {
		app := &cfg.Reverb.Apps[i]
		if !hasAllowedOrigins {
			app.AllowedOrigins = append([]string(nil), defaultOrigins...)
		}
		if !hasMaxConns && app.MaxConnections == 0 {
			app.MaxConnections = defaultReverbMaxConnections
		}
		if !hasMaxChannels {
			app.MaxChannelsPerConnection = defaultReverbMaxChannelsPerConnection
		}
		if !hasRateLimit && app.RateLimit == nil {
			app.RateLimit = &config.ReverbRateLimit{
				MaxAttempts: defaultReverbRateLimitAttempts,
				Decay:       defaultReverbRateLimitDecay,
				Terminate:   true,
			}
		}
		if !hasClientEvents {
			app.ClientEvents = config.ClientEventsFromNone
		}
	}
}

func defaultReverbAllowedOrigins(env *config.Env) []string {
	if raw := strings.TrimSpace(env.String("APP_URL", "")); raw != "" {
		if u, err := url.Parse(raw); err == nil {
			if host := strings.TrimSpace(u.Hostname()); host != "" && host != "*" {
				return []string{host}
			}
		}
	}
	return []string{"127.0.0.1", "localhost"}
}
