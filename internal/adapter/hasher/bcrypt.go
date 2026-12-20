package hasher

import (
	"context"

	"go.laravel.com/hash"
)

// Bcrypt adapts Laravel for Go's recommended bcrypt password hasher.
type Bcrypt struct{}

func (Bcrypt) Make(ctx context.Context, plain string) (string, error) {
	return hash.Make(ctx, plain)
}

func (Bcrypt) Check(plain, hashed string) bool {
	return hash.Check(plain, hashed)
}

func (Bcrypt) NeedsRehash(ctx context.Context, hashed string) bool {
	return hash.NeedsRehash(ctx, hashed)
}
