package dbstore_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"

	"meshvpn.local/admin-api/internal/adapter/dbstore"
	"meshvpn.local/admin-api/internal/adapter/httpx"
	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/testenv"
)

func TestIdempotencyCrashReplayAndIsolation(t *testing.T) {
	url, _ := testenv.NewIsolatedDB(t, "idempotency")
	ctx, _ := openSharedDBInstance(t, url, true)
	now := time.Now().UTC()
	actor := func(name string) int64 {
		id, err := db.Table("operators").InsertGetID(ctx, db.Values{"handle": name, "role": "owner", "password_hash": "fake", "created_at": now, "updated_at": now})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	store := dbstore.IdempotencyStore{}
	key := httpx.IdempotencyKey{ActorOperatorID: actor("one"), Method: "POST", Path: "/networks/a/users", Key: "shared", RequestHash: strings.Repeat("a", 64), Now: now}
	acquire := func(k httpx.IdempotencyKey) {
		t.Helper()
		if res, err := store.Claim(ctx, k); err != nil || !res.Acquired {
			t.Fatalf("claim: %+v %v", res, err)
		}
	}
	acquire(key)
	later := key
	later.Now = now.Add(48 * time.Hour)
	if _, err := store.Claim(ctx, later); !errors.Is(err, httpx.ErrIdempotencyUnresolved) {
		t.Fatalf("abandoned claim reused: %v", err)
	}
	reply := httpx.StoredIdempotentResponse{StatusCode: 201, ContentType: "application/json", Body: []byte(`{"id":1}`)}
	if err := store.Complete(ctx, key, reply); err != nil {
		t.Fatal(err)
	}
	if err := store.Complete(ctx, key, reply); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("zero-row completion: %v", err)
	}
	res, err := store.Claim(ctx, key)
	if err != nil || res.Replay == nil || string(res.Replay.Body) != string(reply.Body) {
		t.Fatalf("reply: %+v %v", res, err)
	}
	other := key
	other.Path = "/networks/b/users"
	acquire(other)
	other = key
	other.ActorOperatorID = actor("two")
	acquire(other)
	acquire(later)
}
