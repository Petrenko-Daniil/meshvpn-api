package httpx

import (
	"net/http"
	"path"
	"strings"

	"go.laravel.com/web"
)

// PathPrefixEnv names the optional environment variable holding a secret URL
// path prefix. When set, every request outside it is answered with a plain 404.
const PathPrefixEnv = "ACCESS_PATH_PREFIX"

// SecretPrefix confines the application to a secret URL path prefix. Requests
// outside the prefix, for every method, receive exactly the plain 404 of an
// ordinary web server: the standard status line, text/plain body and nothing
// else (the request-ID header the framework would add is removed). Requests
// inside the prefix reach the routes with the prefix stripped.
type SecretPrefix struct {
	prefix string
}

// NormalizeSecretPrefix trims spaces and slashes and returns the prefix as
// "/segment[/segment]", or "" if no prefix is configured.
func NormalizeSecretPrefix(raw string) string {
	trimmed := strings.Trim(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return ""
	}
	return "/" + trimmed
}

// NewSecretPrefix returns the middleware for raw, or nil when raw is empty so
// that, without the option, nothing changes.
func NewSecretPrefix(raw string) *SecretPrefix {
	p := NormalizeSecretPrefix(raw)
	if p == "" {
		return nil
	}
	return &SecretPrefix{prefix: p}
}

// Handle implements web.Middleware.
func (m *SecretPrefix) Handle(r *web.Request, next web.Next) *web.Response {
	p := r.URL.Path
	// Non-canonical paths (dot segments, doubled slashes) never count as
	// inside the prefix, so "<prefix>/../x" cannot be used to probe.
	canonical := p == "/" || path.Clean(p) == strings.TrimSuffix(p, "/")
	if !canonical || (p != m.prefix && !strings.HasPrefix(p, m.prefix+"/")) {
		return web.WrapHandler(http.HandlerFunc(plainNotFound))(r)
	}
	hr := r.Request.Clone(r.Context())
	hr.URL.Path = "/" + strings.TrimPrefix(strings.TrimPrefix(p, m.prefix), "/")
	hr.URL.RawPath = ""
	res := next(r.WithHTTP(hr))
	// Browsers match cookie paths against the address they see.
	for _, c := range res.Cookies() {
		if strings.HasPrefix(c.Path, "/") {
			c.Path = m.prefix + c.Path
		}
	}
	return res
}

const plainNotFoundBody = "404 page not found\n"

func plainNotFound(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Del("X-Request-Id")
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Content-Length", "19")
	w.WriteHeader(http.StatusNotFound)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(plainNotFoundBody))
	}
}
