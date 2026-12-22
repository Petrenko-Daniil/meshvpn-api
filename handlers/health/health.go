// Package health provides the HTTP health check handler.
package health

import (
	"go.laravel.com/web"

	"meshvpn.local/admin-api/internal/adapter/httpx"
)

// Show implements GET /up.
func Show(*web.Request) *web.Response {
	return httpx.OK(map[string]string{"status": "ok"})
}
