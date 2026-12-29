package dbstore

import (
	"context"
	"errors"
	"time"

	"go.laravel.com/db"

	"meshvpn.local/admin-api/internal/adapter/httpx"
)

const (
	idempotencyStateUnresolved = "unresolved"
	idempotencyStateCompleted  = "completed"
)

// IdempotencyStore implements httpx.IdempotencyStore using go.laravel.com/db.
type IdempotencyStore struct{}

var _ httpx.IdempotencyStore = IdempotencyStore{}

type idempotencyRow struct {
	ID           int64     `db:"id"`
	RequestHash  string    `db:"request_hash"`
	State        string    `db:"state"`
	StatusCode   *int      `db:"status_code"`
	ContentType  string    `db:"content_type"`
	ResponseBody string    `db:"response_body"`
	ExpiresAt    time.Time `db:"expires_at"`
}

func selectIdempotencyRow(ctx context.Context, key httpx.IdempotencyKey, forUpdate bool) (idempotencyRow, bool, error) {
	query := `
		select id, request_hash, state, status_code, content_type, response_body, expires_at
		from idempotency_keys
		where actor_operator_id = ? and method = ? and path = ? and idempotency_key = ?
	`
	if forUpdate && db.From(ctx).Dialect() == db.Postgres {
		query += " for update"
	}
	row, err := db.SelectOne[idempotencyRow](ctx, query, key.ActorOperatorID, key.Method, key.Path, key.Key)
	if err != nil {
		var notFound *db.NotFoundError
		if errors.As(err, &notFound) {
			return idempotencyRow{}, false, nil
		}
		return idempotencyRow{}, false, mapDBError(err)
	}
	return row, true, nil
}

// Claim atomically reserves key for execution, returns a stored replay if a
// completed matching request exists, or rejects conflicting/unresolved keys.
func (IdempotencyStore) Claim(ctx context.Context, key httpx.IdempotencyKey) (httpx.IdempotencyClaimResult, error) {
	now := key.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	expiresAt := key.ExpiresAt.UTC()
	if expiresAt.IsZero() {
		expiresAt = now.Add(24 * time.Hour)
	}

	var out httpx.IdempotencyClaimResult
	err := db.Transaction(ctx, func(txCtx context.Context) error {
		row, found, err := selectIdempotencyRow(txCtx, key, true)
		if err != nil {
			return err
		}
		if found {
			// Only completed replies have a replay TTL. A crashed worker may
			// have submitted the operation before dying.
			if row.State == idempotencyStateCompleted && !row.ExpiresAt.UTC().After(now) {
				if err := requireOneRow(db.Exec(txCtx, "delete from idempotency_keys where id = ? and state = ?", row.ID, idempotencyStateCompleted)); err != nil {
					return err
				}
			} else {
				if row.RequestHash != key.RequestHash {
					return httpx.ErrIdempotencyConflict
				}
				if row.State == idempotencyStateCompleted && row.StatusCode != nil {
					out = httpx.IdempotencyClaimResult{
						Acquired: false,
						Replay: &httpx.StoredIdempotentResponse{
							StatusCode:  *row.StatusCode,
							ContentType: row.ContentType,
							Body:        []byte(row.ResponseBody),
						},
					}
					return nil
				}
				return httpx.ErrIdempotencyUnresolved
			}
		}

		id, err := db.Table("idempotency_keys").InsertGetID(txCtx, db.Values{
			"actor_operator_id": key.ActorOperatorID,
			"method":            key.Method,
			"path":              key.Path,
			"idempotency_key":   key.Key,
			"request_hash":      key.RequestHash,
			"state":             idempotencyStateUnresolved,
			"content_type":      "",
			"response_body":     "",
			"expires_at":        expiresAt,
			"created_at":        now,
			"updated_at":        now,
		})
		if err != nil {
			if db.IsUniqueViolation(err) {
				// A concurrent claimant owns execution. Leave the failed
				// transaction before any further lookup on PostgreSQL.
				return httpx.ErrIdempotencyUnresolved
			}
			return mapDBError(err)
		}
		out = httpx.IdempotencyClaimResult{Acquired: true, ClaimID: id}
		return nil
	})
	if err != nil {
		return httpx.IdempotencyClaimResult{}, err
	}
	return out, nil
}

// Release deletes only this execution's unresolved claim. A stale release
// must never delete a later request with the same key and payload.
func (IdempotencyStore) Release(ctx context.Context, key httpx.IdempotencyKey, claimID int64) error {
	return requireOneRow(db.Exec(ctx, `
		delete from idempotency_keys where id = ? and actor_operator_id = ? and method = ?
		and path = ? and idempotency_key = ? and request_hash = ? and state = ?`,
		claimID, key.ActorOperatorID, key.Method, key.Path, key.Key, key.RequestHash, idempotencyStateUnresolved))
}

// Complete stores the 2xx response for key and transitions it to completed.
func (IdempotencyStore) Complete(ctx context.Context, key httpx.IdempotencyKey, resp httpx.StoredIdempotentResponse) error {
	now := key.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	result, err := db.Exec(ctx, `
		update idempotency_keys
		set state = ?, status_code = ?, content_type = ?, response_body = ?, updated_at = ?
		where actor_operator_id = ? and method = ? and path = ? and idempotency_key = ?
		  and request_hash = ? and state = ?
	`,
		idempotencyStateCompleted,
		resp.StatusCode,
		resp.ContentType,
		string(resp.Body),
		now,
		key.ActorOperatorID,
		key.Method,
		key.Path,
		key.Key,
		key.RequestHash,
		idempotencyStateUnresolved,
	)
	return requireOneRow(result, err)
}
