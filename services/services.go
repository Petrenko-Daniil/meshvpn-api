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
	Policy   *authz.Policy
	Auth     *domainauth.Service
	Fleet    *fleet.Service
	Seats    *seats.Service
	Users    *users.Service
	Signers  *signerresolver.Resolver
	Realtime realtime.Publisher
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

	accountPerMin := env.Int("LOGIN_RATE_LIMIT_ACCOUNT_PER_MINUTE", 60)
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
	fleetSvc := fleet.NewService(dbstore.FleetStore{}, policy)
	seatsSvc := seats.NewService(dbstore.SeatsStore{}, authStore, signerResolver.Resolve, policy, clk)
	usersSvc := users.NewService(dbstore.UsersStore{}, authStore, signerResolver.ResolveUsers, policy, clk, nil)
	usersSvc.SetNetworkLister(dbstore.SignerStore{}.ListNetworkIDs)

	// Behind a secret path prefix the framework's publisher cannot reach the
	// Reverb server, so publish over a connection that adds the prefix.
	var publisher broadcaster.ReverbPublisher
	if cfg := app.Config(); cfg.Broadcasting.Connection == "reverb" {
		publisher.Direct = broadcaster.NewPrefixedReverb(
			cfg.Broadcasting.Connections["reverb"], env.String(httpx.PathPrefixEnv, ""), cfg.Reverb.Path)
	}

	return Services{
		Policy:   policy,
		Auth:     authSvc,
		Fleet:    fleetSvc,
		Seats:    seatsSvc,
		Users:    usersSvc,
		Signers:  signerResolver,
		Realtime: publisher,
	}
}

// From retrieves Services from the application context.
func From(ctx context.Context) *Services {
	return laravel.ServicesOf[*Services](ctx)
}
