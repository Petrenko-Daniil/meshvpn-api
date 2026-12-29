package httpx_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.laravel.com/web"

	"meshvpn.local/admin-api/internal/adapter/httpx"
	"meshvpn.local/admin-api/internal/domain"
	domainauth "meshvpn.local/admin-api/internal/domain/auth"
)

type memIdempStore struct {
	entries     map[string]idempEntry
	completeErr error
	releaseErr  error
}

type idempEntry struct {
	hash   string
	replay *httpx.StoredIdempotentResponse
}

func newMemIdempStore() *memIdempStore {
	return &memIdempStore{entries: map[string]idempEntry{}}
}

func (m *memIdempStore) k(key httpx.IdempotencyKey) string {
	return key.Method + "|" + key.Path + "|" + key.Key + "|" + string(rune(key.ActorOperatorID+'0')) //nolint:gosec // test data
}

func (m *memIdempStore) Claim(_ context.Context, key httpx.IdempotencyKey) (httpx.IdempotencyClaimResult, error) {
	k := m.k(key)
	if ex, ok := m.entries[k]; ok {
		if ex.hash != key.RequestHash {
			return httpx.IdempotencyClaimResult{}, httpx.ErrIdempotencyConflict
		}
		if ex.replay != nil {
			return httpx.IdempotencyClaimResult{Replay: ex.replay}, nil
		}
		return httpx.IdempotencyClaimResult{}, httpx.ErrIdempotencyUnresolved
	}
	m.entries[k] = idempEntry{hash: key.RequestHash}
	return httpx.IdempotencyClaimResult{Acquired: true}, nil
}

func (m *memIdempStore) Release(_ context.Context, key httpx.IdempotencyKey, _ int64) error {
	if m.releaseErr != nil {
		return m.releaseErr
	}
	delete(m.entries, m.k(key))
	return nil
}

func (m *memIdempStore) Complete(_ context.Context, key httpx.IdempotencyKey, resp httpx.StoredIdempotentResponse) error {
	if m.completeErr != nil {
		return m.completeErr
	}
	cp := resp
	cp.Body = bytes.Clone(resp.Body)
	m.entries[m.k(key)] = idempEntry{hash: key.RequestHash, replay: &cp}
	return nil
}

func makeIdempReq(t *testing.T, body, key string) *web.Request {
	t.Helper()
	hr := httptest.NewRequest(http.MethodPost, "/api/v1/networks/net/users", strings.NewReader(body))
	hr.Header.Set("Content-Type", "application/json")
	hr.Header.Set("Authorization", "Bearer test-token")
	if key != "" {
		hr.Header.Set(httpx.IdempotencyKeyHeader, key)
	}
	return web.NewRequest(hr)
}

func runWithActor(t *testing.T, mw httpx.Idempotency, operatorID int64, req *web.Request, next web.Next) *web.Response {
	t.Helper()
	authMW := httpx.NewBearerAuth(func(*web.Request) httpx.TokenAuthenticator {
		return func(context.Context, string) (*domainauth.Principal, error) {
			p := &domainauth.Principal{}
			p.Subject.OperatorID = operatorID
			return p, nil
		}
	})
	return authMW.Handle(req, func(r *web.Request) *web.Response {
		return mw.Handle(r, next)
	})
}

func TestIdempotencyKeyValidationAndLargeUint64Precision(t *testing.T) {
	store := newMemIdempStore()
	mw := httpx.NewIdempotency(func(*web.Request) httpx.IdempotencyStore { return store })

	// Overlong key rejected with 422.
	badReq := makeIdempReq(t, `{"a":1}`, strings.Repeat("k", 129))
	if res := runWithActor(t, mw, 1, badReq, func(*web.Request) *web.Response {
		t.Fatal("handler should not run for invalid key")
		return nil
	}); res.Status != http.StatusUnprocessableEntity {
		t.Fatalf("overlong key status = %d, want 422", res.Status)
	}

	// Empty header value rejected with 422.
	hr := httptest.NewRequest(http.MethodPost, "/api/v1/networks/net/users", strings.NewReader(`{"a":1}`))
	hr.Header.Set("Authorization", "Bearer test-token")
	hr.Header[httpx.IdempotencyKeyHeader] = []string{""}
	emptyReq := web.NewRequest(hr)
	if res := runWithActor(t, mw, 1, emptyReq, func(*web.Request) *web.Response {
		t.Fatal("handler should not run for empty key")
		return nil
	}); res.Status != http.StatusUnprocessableEntity {
		t.Fatalf("empty key status = %d, want 422", res.Status)
	}

	// Large uint64 values differing only in the last digit must NOT collide.
	r1 := makeIdempReq(t, `{"notAfter":9007199254740992}`, "u64-key")
	if res := runWithActor(t, mw, 1, r1, func(*web.Request) *web.Response {
		return httpx.JSON(http.StatusCreated, map[string]any{"ok": 1})
	}); res.Status != http.StatusCreated {
		t.Fatalf("first status = %d, want 201", res.Status)
	}
	r2 := makeIdempReq(t, `{"notAfter":9007199254740993}`, "u64-key")
	if res := runWithActor(t, mw, 1, r2, func(*web.Request) *web.Response {
		t.Fatal("handler should not run on different large uint64 body")
		return nil
	}); res.Status != http.StatusConflict {
		t.Fatalf("different uint64 body status = %d, want 409", res.Status)
	}

}
func TestIdempotencyRetainsUnknownOutcomes(t *testing.T) {
	for _, scenario := range []string{"panic", "post-submit 503", "audit failure", "completion failure"} {
		t.Run(scenario, func(t *testing.T) {
			store := newMemIdempStore()
			mw := httpx.NewIdempotency(func(*web.Request) httpx.IdempotencyStore { return store })
			count := 0
			execute := func() *web.Response {
				return runWithActor(t, mw, 1, makeIdempReq(t, `{"displayName":"alice"}`, "same-key"), func(*web.Request) *web.Response {
					count++
					switch scenario {
					case "panic":
						panic("after submit")
					case "post-submit 503":
						return httpx.JSON(503, nil)
					case "audit failure":
						return web.Fail(errors.New("audit failed"))
					default:
						store.completeErr = errors.New("lost database connection")
						return httpx.JSON(201, "created")
					}
				})
			}
			func() {
				defer func() {
					if v := recover(); v != nil && scenario != "panic" {
						panic(v)
					}
				}()
				res := execute()
				if scenario == "completion failure" && (res.Status != 201 || res.Header.Get("Idempotency-Status") != "unresolved") {
					t.Fatalf("missing completion warning: %+v", res)
				}
			}()
			if res := execute(); res.Status != 409 || !bytes.Contains(res.Body, []byte("unknown")) || count != 1 {
				t.Fatalf("calls=%d response=%+v", count, res)
			}
		})
	}
}

func TestIdempotencyRejectsAmbiguousJSONBeforeClaim(t *testing.T) {
	store := newMemIdempStore()
	mw := httpx.NewIdempotency(func(*web.Request) httpx.IdempotencyStore { return store })
	for _, body := range []string{
		`{"displayName":"a","DisplayName":"b"}`,
		`{"displayName":"a","displayName":null}`,
		`{"tags":[{"x":1,"\u0078":2}]}`,
		`{"status":"active","ſtatus":"suspended"}`,
		`{"x":1}{}`, `{"x":`,
	} {
		res := runWithActor(t, mw, 1, makeIdempReq(t, body, "same-key"), func(*web.Request) *web.Response { t.Fatal("handler ran"); return nil })
		if res.Status != 422 || len(store.entries) != 0 {
			t.Fatalf("body=%s status=%d entries=%d", body, res.Status, len(store.entries))
		}
	}
}

func TestIdempotencyCanonicalReplay(t *testing.T) {
	store := newMemIdempStore()
	mw := httpx.NewIdempotency(func(*web.Request) httpx.IdempotencyStore { return store })
	for i, body := range []string{`{"a":1,"list":[]}`, `{"list":[], "a":1}`} {
		res := runWithActor(t, mw, 1, makeIdempReq(t, body, "same-key"), func(*web.Request) *web.Response {
			if i != 0 {
				t.Fatal("reran handler")
			}
			return httpx.JSON(201, "created")
		})
		if res.Status != 201 || (i == 1 && res.Header.Get("Idempotent-Replayed") != "true") {
			t.Fatalf("response: %+v", res)
		}
	}
}

func TestIdempotencyRetainsFailedCleanup(t *testing.T) {
	for _, test := range []string{"release failed", "reservation cleanup failed", "unrelated error response"} {
		t.Run(test, func(t *testing.T) {
			store := newMemIdempStore()
			mw := httpx.NewIdempotency(func(*web.Request) httpx.IdempotencyStore { return store })
			req := func() *web.Request { return makeIdempReq(t, `{}`, "same-key") }
			res := runWithActor(t, mw, 1, req(), func(r *web.Request) *web.Response {
				err := domain.BeforeMutation(domain.ErrUnavailable)
				switch test {
				case "release failed":
					store.releaseErr = errors.New("connection failed")
				case "reservation cleanup failed":
					err = errors.Join(err, errors.New("unknown cleanup result"))
				default:
					_ = httpx.Error(r, err)
					err = domain.ErrUnavailable
				}
				return httpx.Error(r, err)
			})
			if res.Status != 503 || (test == "release failed" && res.Header.Get("Idempotency-Status") != "unresolved") {
				t.Fatalf("status: %+v", res)
			}
			res = runWithActor(t, mw, 1, req(), func(*web.Request) *web.Response { t.Fatal("reran handler"); return nil })
			if res.Status != 409 {
				t.Fatalf("retry status: %d", res.Status)
			}
		})
	}
}
