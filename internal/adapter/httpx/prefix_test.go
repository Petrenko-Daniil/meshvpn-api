package httpx_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"go.laravel.com/web"

	"meshvpn.local/admin-api/internal/adapter/httpx"
)

func TestNormalizeSecretPrefix(t *testing.T) {
	for raw, want := range map[string]string{
		"":          "",
		"/":         "",
		"  ":        "",
		"abc":       "/abc",
		"/abc/":     "/abc",
		" /a/b// ":  "/a/b",
		"/x7k2-q_9": "/x7k2-q_9",
	} {
		if got := httpx.NormalizeSecretPrefix(raw); got != want {
			t.Errorf("NormalizeSecretPrefix(%q) = %q, want %q", raw, got, want)
		}
	}
	if httpx.NewSecretPrefix("") != nil || httpx.NewSecretPrefix("/") != nil {
		t.Fatal("an empty prefix must disable the middleware")
	}
}

func TestSecretPrefixMiddleware(t *testing.T) {
	mw := httpx.NewSecretPrefix("/s3cret")
	var seen string
	inner := func(r *web.Request) *web.Response {
		seen = r.URL.Path
		return web.Text("inner")
	}
	kernel := &web.Kernel{Handler: web.Handler(func(r *web.Request) *web.Response {
		return mw.Handle(r, inner)
	})}

	cases := []struct {
		method, path, wantSeen string
		wantStatus             int
	}{
		{"GET", "/s3cret/api/v1/x", "/api/v1/x", 200},
		{"POST", "/s3cret/up", "/up", 200},
		{"GET", "/s3cret", "/", 200},
		{"GET", "/s3cret/", "/", 200},
		{"GET", "/", "", 404},
		{"GET", "/up", "", 404},
		{"GET", "/api/v1/auth/login", "", 404},
		{"POST", "/api/v1/auth/login", "", 404},
		{"PUT", "/s3cretly/api", "", 404},
		{"DELETE", "/S3CRET/api", "", 404},
		{"GET", "/s3cret/../up", "", 404},
		{"GET", "/s3cret//api", "", 404},
		{"GET", "/s3cret/a/./b", "", 404},
		{"OPTIONS", "/anything", "", 404},
		{"PATCH", "/", "", 404},
		{"HEAD", "/", "", 404},
	}
	for _, c := range cases {
		seen = ""
		rec := httptest.NewRecorder()
		kernel.ServeHTTP(rec, httptest.NewRequest(c.method, c.path, nil))
		if rec.Code != c.wantStatus {
			t.Errorf("%s %s: status %d, want %d", c.method, c.path, rec.Code, c.wantStatus)
		}
		if seen != c.wantSeen {
			t.Errorf("%s %s: inner saw %q, want %q", c.method, c.path, seen, c.wantSeen)
		}
		if c.wantStatus != http.StatusNotFound {
			continue
		}
		if len(rec.Header()) != 2 || rec.Header().Get("Content-Type") != "text/plain; charset=utf-8" || rec.Header().Get("Content-Length") != "19" {
			t.Errorf("%s %s: headers %v, want only Content-Type and Content-Length", c.method, c.path, rec.Header())
		}
		if c.method != "HEAD" && rec.Body.String() != "404 page not found\n" {
			t.Errorf("%s %s: body %q", c.method, c.path, rec.Body.String())
		}
	}
}
