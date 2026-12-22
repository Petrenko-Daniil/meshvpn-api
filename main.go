// Command api runs the MeshVPN admin HTTP and console application.
package main

import (
	laravel "go.laravel.com"

	"meshvpn.local/admin-api/bootstrap"
)

func main() {
	laravel.Run(bootstrap.Options())
}
