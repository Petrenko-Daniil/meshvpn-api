package httpx_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/laraveltest"
	"go.laravel.com/web"

	"meshvpn.local/admin-api/internal/adapter/httpx"
	domainauth "meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/users"
	"meshvpn.local/admin-api/internal/testenv"
)

func TestDecodeJSONHandlesNilBodyAndRejectsOversizedPayload(t *testing.T) {
	t.Run("nil body returns validation error without panic", func(t *testing.T) {
		raw := httptest.NewRequest(http.MethodPost, "/test", nil)
		raw.Body = nil
		r := web.NewRequest(raw)
		var dst struct {
			Handle string `json:"handle"`
		}
		if err := httpx.DecodeJSON(r, &dst); err == nil {
			t.Fatal("expected error for nil body")
		}
	})

	t.Run("payload larger than 64 KiB is rejected", func(t *testing.T) {
		big := `{"handle":"` + strings.Repeat("a", 70*1024) + `"}`
		raw := httptest.NewRequest(http.MethodPost, "/test", bytes.NewBufferString(big))
		r := web.NewRequest(raw)
		var dst struct {
			Handle string `json:"handle"`
		}
		if err := httpx.DecodeJSON(r, &dst); err == nil {
			t.Fatal("expected error for oversized JSON body")
		}
	})
}

func TestDecodeOptionalJSON(t *testing.T) {
	type req struct {
		Mode string `json:"mode"`
	}
	t.Run("empty body is allowed", func(t *testing.T) {
		raw := httptest.NewRequest(http.MethodDelete, "/test", bytes.NewBufferString("   "))
		var dst req
		if err := httpx.DecodeOptionalJSON(web.NewRequest(raw), &dst); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dst.Mode != "" {
			t.Fatalf("expected empty mode, got %q", dst.Mode)
		}
	})
	t.Run("valid body decodes", func(t *testing.T) {
		raw := httptest.NewRequest(http.MethodDelete, "/test", bytes.NewBufferString(`{"mode":"tombstone"}`))
		var dst req
		if err := httpx.DecodeOptionalJSON(web.NewRequest(raw), &dst); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dst.Mode != "tombstone" {
			t.Fatalf("got %q, want tombstone", dst.Mode)
		}
	})
	t.Run("unknown field rejected", func(t *testing.T) {
		raw := httptest.NewRequest(http.MethodDelete, "/test", bytes.NewBufferString(`{"mode":"revoke","extra":1}`))
		var dst req
		if err := httpx.DecodeOptionalJSON(web.NewRequest(raw), &dst); err == nil {
			t.Fatal("expected error for unknown field")
		}
	})
	t.Run("oversized body rejected", func(t *testing.T) {
		big := `{"mode":"` + strings.Repeat("a", 70*1024) + `"}`
		raw := httptest.NewRequest(http.MethodDelete, "/test", bytes.NewBufferString(big))
		var dst req
		if err := httpx.DecodeOptionalJSON(web.NewRequest(raw), &dst); err == nil {
			t.Fatal("expected error for oversized body")
		}
	})
}

func TestRateLimitMiddlewareReturns429WithRetryAfter(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{}, laraveltest.Env(testenv.CacheOnlyEnv(nil)))
	bearer := httpx.NewBearerAuth(func(*web.Request) httpx.TokenAuthenticator {
		return func(_ context.Context, tok string) (*domainauth.Principal, error) {
			id := int64(1)
			if tok == "op-2" {
				id = 2
			}
			return &domainauth.Principal{
				Subject: authz.Subject{OperatorID: id, Handle: tok, GlobalRole: authz.RoleOwner},
			}, nil
		}
	})
	mw := httpx.NewRateLimit("test:bucket", 1)
	next := func(*web.Request) *web.Response { return httpx.NoContent() }
	run := func(tok, ip string) *web.Response {
		raw := httptest.NewRequest(http.MethodPost, "/test", nil)
		raw.RemoteAddr = ip + ":12345"
		raw.Header.Set("Authorization", "Bearer "+tok)
		r := web.NewRequest(raw).WithContext(client.Context())
		return bearer.Handle(r, func(r *web.Request) *web.Response {
			return mw.Handle(r, next)
		})
	}

	if res := run("op-1", "192.0.2.10"); res.Status != http.StatusNoContent {
		t.Fatalf("first request status=%d, want 204", res.Status)
	}
	res := run("op-1", "192.0.2.11")
	if res.Status != http.StatusTooManyRequests {
		t.Fatalf("second request for op-1 status=%d, want 429", res.Status)
	}
	if res.Header.Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429 response")
	}
	// Separate operator on the same IP gets its own bucket.
	if res := run("op-2", "192.0.2.10"); res.Status != http.StatusNoContent {
		t.Fatalf("first request for op-2 status=%d, want 204", res.Status)
	}
}

func TestOutcomeUnconfirmedMapsTo503ServiceUnavailable(t *testing.T) {
	raw := httptest.NewRequest(http.MethodPost, "/test", nil)
	res := httpx.Error(web.NewRequest(raw), users.ErrOutcomeUnconfirmed)
	if res.Status != http.StatusServiceUnavailable {
		t.Fatalf("status=%d, want 503", res.Status)
	}
	if !strings.Contains(string(res.Body), `"code":"service_unavailable"`) {
		t.Fatalf("expected service_unavailable code, got %s", string(res.Body))
	}
}
