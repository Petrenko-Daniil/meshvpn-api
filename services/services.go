// Package services wires domain services and adapters into the application container.
package services

import (
	"context"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	"meshvpn.local/admin-api/internal/adapter/broadcaster"
	"meshvpn.local/admin-api/internal/adapter/clock"
	"meshvpn.local/admin-api/internal/adapter/dbstore"
	"meshvpn.local/admin-api/internal/adapter/hasher"
	"meshvpn.local/admin-api/internal/adapter/httpx"
	"meshvpn.local/admin-api/internal/adapter/ratelimit"
	"meshvpn.local/admin-api/internal/adapter/signerresolver"
	domainauth "meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/fleet"
	"meshvpn.local/admin-api/internal/domain/realtime"
	"meshvpn.local/admin-api/internal/domain/seats"
	"meshvpn.local/admin-api/internal/domain/users"
)

// Services holds the application's wired domain services and adapters.
type Services struct {
	Policy              *authz.Policy
	Auth                *domainauth.Service
	Fleet               *fleet.Service
	Seats               *seats.Service
	Users               *users.Service
	Signers             *signerresolver.Resolver
	Realtime            realtime.Publisher
	BroadcastConnection string
	ReverbConn          config.BroadcastConnection
	Idempotency         httpx.IdempotencyStore
}

// New constructs Services from the environment and application container.
func New(env *config.Env, app *laravel.App) Services {
	policy := authz.NewDefaultPolicy()
	clk := clock.LaravelClock{}
	authStore := dbstore.AuthStore{}

	sessionTTL := 12 * time.Hour
	if raw := env.String("OPERATOR_SESSION_TTL", ""); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil && parsed > 0 {
			sessionTTL = parsed
		}
	}

	accountPerMin := env.Int("LOGIN_RATE_LIMIT_ACCOUNT_PER_MINUTE", 5)
	ipPerMin := env.Int("LOGIN_RATE_LIMIT_IP_PER_MINUTE", 20)
	loginLimiter := ratelimit.NewLoginLimiter(accountPerMin, ipPerMin)
	if raw := env.String("LOGIN_BLOCKED_ADDRESSES", ""); raw != "" {
		loginLimiter.SetBlocked(strings.Split(raw, ","))
	}

	authSvc := domainauth.NewService(
		dbstore.TxRunner{},
		authStore,
		hasher.Bcrypt{},
		loginLimiter,
		policy,
		clk,
		sessionTTL,
	)

	signerResolver := signerresolver.New(env.String(signerresolver.EnvMasterKey, ""), dbstore.SignerStore{}, clk)
	seatsSvc := seats.NewService(dbstore.SeatsStore{}, authStore, signerResolver.Resolve, policy, clk)
	seatsSvc.SetNetworkLister(dbstore.SeatsStore{}.ListReservationNetworks)
	usersSvc := users.NewService(dbstore.UsersStore{}, authStore, signerResolver.ResolveUsers, policy, clk, nil)
	usersSvc.SetNetworkLister(dbstore.SignerStore{}.ListNetworkIDs)

	// Behind a secret path prefix the framework's publisher cannot reach the
	// Reverb server, so publish over a connection that adds the prefix.
	cfg := app.Config()
	if primary := domainauth.DeriveTokenMACKey(cfg.App.Key); len(primary) > 0 {
		prev := make([][]byte, 0, len(cfg.App.PreviousKeys))
		for _, k := range cfg.App.PreviousKeys {
			if derived := domainauth.DeriveTokenMACKey(k); len(derived) > 0 {
				prev = append(prev, derived)
			}
		}
		authSvc.SetTokenMACKeys(primary, prev...)
	}
	var publisher broadcaster.ReverbPublisher
	var reverbConn config.BroadcastConnection
	if cfg.Broadcasting.Connection == "reverb" {
		reverbConn = cfg.Broadcasting.Connections["reverb"]
		prefix := env.String(httpx.PathPrefixEnv, "")
		publisher.Direct = broadcaster.NewPrefixedReverb(reverbConn, prefix, cfg.Reverb.Path)

		realtimeMaxTTL := domainauth.DefaultRealtimeMaxTTL
		if raw := env.String("REVERB_MAX_CONNECTION_TTL", ""); raw != "" {
			if parsed, err := time.ParseDuration(raw); err == nil && parsed > 0 {
				realtimeMaxTTL = parsed
			}
		}
		if realtimeMaxTTL > sessionTTL {
			realtimeMaxTTL = sessionTTL
		}
		if terminator := broadcaster.NewReverbTerminator(reverbConn, prefix, cfg.Reverb.Path); terminator != nil {
			authSvc.SetRealtimeTerminator(terminator, realtimeMaxTTL)
		}
	}

	staleAfter := fleet.DefaultStaleAfter
	if raw := env.String("FLEET_STALE_AFTER", ""); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil && parsed > 0 {
			staleAfter = parsed
		}
	}
	downAfter := fleet.DefaultDownAfter
	if raw := env.String("FLEET_DOWN_AFTER", ""); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil {
			if parsed == 0 {
				downAfter = -1
			} else if parsed > 0 {
				downAfter = parsed
			}
		}
	}
	downFailures := env.Int("FLEET_DOWN_FAILURES", fleet.DefaultDownFailures)
	if downFailures <= 0 {
		downFailures = fleet.DefaultDownFailures
	}

	fleetSvc := fleet.NewService(dbstore.FleetStore{}, policy)
	fleetSvc.Configure(fleet.Options{
		Clock:         clk,
		ReportSource:  signerresolver.NewHealthSource(signerResolver, clk),
		Realtime:      publisher,
		NetworkLister: dbstore.SignerStore{}.ListNetworkIDs,
		Policy: fleet.FreshnessPolicy{
			StaleAfter:   staleAfter,
			DownAfter:    downAfter,
			DownFailures: downFailures,
		},
	})

	return Services{
		Policy:              policy,
		Auth:                authSvc,
		Fleet:               fleetSvc,
		Seats:               seatsSvc,
		Users:               usersSvc,
		Signers:             signerResolver,
		Realtime:            publisher,
		BroadcastConnection: cfg.Broadcasting.Connection,
		ReverbConn:          reverbConn,
		Idempotency:         dbstore.IdempotencyStore{},
	}
}

// From retrieves Services from the application context.
func From(ctx context.Context) *Services {
	return laravel.ServicesOf[*Services](ctx)
}
