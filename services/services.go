package services

import (
	"context"

	laravel "go.laravel.com"
	"go.laravel.com/config"
)

// Services holds the application's wired domain services.
type Services struct{}

// New constructs Services from the environment and application container.
func New(env *config.Env, app *laravel.App) Services {
	return Services{}
}

// From retrieves Services from the application context.
func From(ctx context.Context) *Services {
	return laravel.ServicesOf[*Services](ctx)
}
