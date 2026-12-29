package dbstore

import (
	"context"
	"database/sql"
	"errors"

	"go.laravel.com/db"

	"meshvpn.local/admin-api/internal/domain"
)

// TxRunner adapts go.laravel.com/db transactions to the domain TxRunner port.
type TxRunner struct{}

// InTx executes fn inside a database transaction.
func (TxRunner) InTx(ctx context.Context, fn func(ctx context.Context) error) error {
	return db.Transaction(ctx, fn)
}

func mapDBError(err error) error {
	if err == nil {
		return nil
	}
	var notFound *db.NotFoundError
	if errors.As(err, &notFound) {
		return domain.ErrNotFound
	}
	if db.IsUniqueViolation(err) {
		return domain.ErrConflict
	}
	return err
}

func requireOneRow(result sql.Result, err error) error {
	if err != nil {
		return mapDBError(err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return domain.ErrConflict
	}
	return nil
}
