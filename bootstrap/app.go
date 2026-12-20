package bootstrap

import (
	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"

	"meshvpn.local/admin-api/database/migrations"
	"meshvpn.local/admin-api/services"
)

// Options returns the Laravel for Go application configuration.
func Options() laravel.Options {
	return laravel.Options{
		Drivers:    []db.Driver{postgres.Driver, sqlite.Driver},
		Migrations: migrations.All,
		Services:   laravel.BuildServices(services.New),
	}
}
