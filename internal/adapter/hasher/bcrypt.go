// Package hasher adapts go.laravel.com/hash bcrypt password hashing to domain/auth.
package hasher

import (
	"context"

	"go.laravel.com/hash"
)

// Bcrypt adapts Laravel for Go's recommended bcrypt password hasher.
type Bcrypt struct{}

// Make returns a bcrypt hash of plain.
func (Bcrypt) Make(ctx context.Context, plain string) (string, error) {
	return hash.Make(ctx, plain)
}

// Check reports whether plain matches the bcrypt hash hashed.
func (Bcrypt) Check(plain, hashed string) bool {
	return hash.Check(plain, hashed)
}

// NeedsRehash reports whether hashed should be re-encoded with current cost settings.
func (Bcrypt) NeedsRehash(ctx context.Context, hashed string) bool {
	return hash.NeedsRehash(ctx, hashed)
}
