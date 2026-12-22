package routes_test

import (
	"fmt"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"

	"meshvpn.local/admin-api/bootstrap"
	"meshvpn.local/admin-api/services"
)

var openAPIHTTPMethods = map[string]struct{}{
	"get":     {},
	"put":     {},
	"post":    {},
	"delete":  {},
	"options": {},
	"head":    {},
	"patch":   {},
	"trace":   {},
}

// parseOpenAPIOperations extracts "METHOD /path" keys from the top-level paths
// block of an OpenAPI YAML document using only the standard library.
func parseOpenAPIOperations(data []byte) (map[string]struct{}, error) {
	lines := strings.Split(string(data), "\n")
	ops := make(map[string]struct{})

	inPaths := false
	pathIndent := -1
	methodIndent := -1
	currentPath := ""

	for i, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := leadingSpaces(line)

		if !inPaths {
			if indent == 0 && stripYAMLComment(trimmed) == "paths:" {
				inPaths = true
			}
			continue
		}

		// Left the top-level paths mapping.
		if indent == 0 {
			break
		}

		if pathIndent == -1 {
			pathIndent = indent
		}

		if indent == pathIndent {
			key, ok := parseYAMLMappingKey(trimmed)
			if !ok {
				return nil, fmt.Errorf("openapi.yaml line %d: invalid path key %q", i+1, trimmed)
			}
			currentPath = key
			methodIndent = -1
			continue
		}

		if indent > pathIndent && currentPath != "" {
			if methodIndent == -1 {
				methodIndent = indent
			}
			if indent != methodIndent {
				continue
			}
			key, ok := parseYAMLMappingKey(trimmed)
			if !ok {
				continue
			}
			if _, isMethod := openAPIHTTPMethods[key]; isMethod {
				ops[strings.ToUpper(key)+" "+currentPath] = struct{}{}
			}
		}
	}

	if !inPaths {
		return nil, fmt.Errorf("openapi.yaml missing top-level paths: section")
	}
	return ops, nil
}

func leadingSpaces(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

func parseYAMLMappingKey(trimmed string) (string, bool) {
	// Handle quoted keys ('/path': or "/path":) before stripping comments.
	if strings.HasPrefix(trimmed, "\"") || strings.HasPrefix(trimmed, "'") {
		quote := trimmed[0]
		end := strings.IndexByte(trimmed[1:], quote)
		if end < 0 {
			return "", false
		}
		rest := strings.TrimSpace(trimmed[end+2:])
		if !strings.HasPrefix(rest, ":") {
			return "", false
		}
		return trimmed[1 : end+1], true
	}
	noComment := stripYAMLComment(trimmed)
	idx := strings.IndexByte(noComment, ':')
	if idx <= 0 {
		return "", false
	}
	after := noComment[idx+1:]
	if after != "" && !strings.HasPrefix(after, " ") && !strings.HasPrefix(after, "\t") {
		return "", false
	}
	return strings.TrimSpace(noComment[:idx]), true
}

func stripYAMLComment(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimSpace(s[:i])
		}
	}
	return strings.TrimSpace(s)
}

// documentedNotRegistered lists operations that api/openapi.yaml documents but
// that no route registers yet. Every entry must stay documented and must stay
// unregistered; a route appearing here is removed, and a documented operation
// missing from both sets fails the test.
var documentedNotRegistered = map[string]string{
	"GET /api/v1/networks/{networkId}/users":                   "users read not wired yet",
	"POST /api/v1/networks/{networkId}/users":                  "users write BLOCKED pending delegation ADR (see info)",
	"GET /api/v1/networks/{networkId}/users/{userId}":          "users read not wired yet",
	"PATCH /api/v1/networks/{networkId}/users/{userId}":        "users write BLOCKED pending delegation ADR (see info)",
	"DELETE /api/v1/networks/{networkId}/users/{userId}":       "users write BLOCKED pending delegation ADR (see info)",
	"GET /api/v1/networks/{networkId}/users/{userId}/devices":  "devices read not wired yet",
	"POST /api/v1/networks/{networkId}/users/{userId}/devices": "devices write BLOCKED pending delegation ADR (see info)",
	"DELETE /api/v1/networks/{networkId}/devices/{deviceId}":   "devices write BLOCKED pending delegation ADR (see info)",
	"POST /api/v1/networks/{networkId}/servers":                "servers write not wired yet",
	"DELETE /api/v1/networks/{networkId}/servers/{serverId}":   "servers write not wired yet",
}

// registeredOperations boots the application with the production route set and
// returns every "METHOD /path" it serves (HEAD mirrors GET and the built-in
// fallback is excluded).
func registeredOperations(t *testing.T) map[string]struct{} {
	t.Helper()
	opts, _ := bootstrap.BuildOptions()
	var appRef *laravel.App
	opts.Services = laravel.BuildServices(func(e *config.Env, app *laravel.App) services.Services {
		appRef = app
		return services.New(e, app)
	})
	_ = laraveltest.New(t, opts, laraveltest.Env(map[string]string{
		"APP_ENV":              "testing",
		"DATABASE_URL":         "sqlite::memory:",
		"CACHE_STORE":          "memory",
		"QUEUE_CONNECTION":     "sync",
		"BROADCAST_CONNECTION": "discard",
		"OTEL_SDK_DISABLED":    "true",
	}))

	registered := appRef.Routes()
	if len(registered) == 0 {
		t.Fatal("expected registered routes, got none")
	}
	ops := make(map[string]struct{})
	for _, r := range registered {
		// Built-in JSON 404 fallback mounted under APIPrefix serves no resource.
		if r.Handler == "go.laravel.com.notFound" {
			continue
		}
		for _, method := range r.Methods {
			if method == http.MethodHead && slices.Contains(r.Methods, http.MethodGet) {
				continue
			}
			ops[method+" "+r.URI] = struct{}{}
		}
	}
	if len(ops) == 0 {
		t.Fatal("no non-fallback routes were checked")
	}
	return ops
}

func TestRegisteredRoutesDocumentedInOpenAPI(t *testing.T) {
	doc, err := os.ReadFile("../api/openapi.yaml")
	if err != nil {
		t.Fatalf("read openapi.yaml: %v", err)
	}
	documented, err := parseOpenAPIOperations(doc)
	if err != nil {
		t.Fatalf("parse openapi.yaml: %v", err)
	}
	registered := registeredOperations(t)

	var missing []string
	for key := range registered {
		if _, ok := documented[key]; !ok {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Fatalf("registered routes missing from api/openapi.yaml:\n- %s", strings.Join(missing, "\n- "))
	}

	// Reverse direction: a documented operation must be served, or be named in
	// documentedNotRegistered with a reason. Stale allowlist entries fail too.
	var undocumentedServed, unlisted, stale []string
	for key := range documented {
		_, isRegistered := registered[key]
		_, isListed := documentedNotRegistered[key]
		switch {
		case !isRegistered && !isListed:
			unlisted = append(unlisted, key)
		case isRegistered && isListed:
			undocumentedServed = append(undocumentedServed, key)
		}
	}
	for key := range documentedNotRegistered {
		if _, ok := documented[key]; !ok {
			stale = append(stale, key+" (not documented)")
			continue
		}
		if _, ok := registered[key]; ok {
			stale = append(stale, key+" (now registered; remove from allowlist)")
		}
	}
	if len(unlisted) > 0 {
		sort.Strings(unlisted)
		t.Errorf("documented operations neither registered nor listed in documentedNotRegistered:\n- %s", strings.Join(unlisted, "\n- "))
	}
	if len(stale) > 0 {
		sort.Strings(stale)
		t.Errorf("stale documentedNotRegistered entries:\n- %s", strings.Join(stale, "\n- "))
	}
	if len(undocumentedServed) > 0 {
		sort.Strings(undocumentedServed)
		t.Errorf("operations listed as unregistered but registered:\n- %s", strings.Join(undocumentedServed, "\n- "))
	}
}

func TestParseOpenAPIOperations(t *testing.T) {
	sample := []byte(`
openapi: 3.1.0
info:
  title: Test
paths:
  # comment inside paths
  /up:
    get:
      summary: ok
      responses:
        "200":
          description: ok
  "/api/v1/items":
    parameters:
      - name: x
    post:
      summary: create
    delete:
      summary: remove
components:
  schemas:
    Ignored:
      get:
        description: not a path
`)
	got, err := parseOpenAPIOperations(sample)
	if err != nil {
		t.Fatalf("parseOpenAPIOperations: %v", err)
	}
	want := []string{"GET /up", "POST /api/v1/items", "DELETE /api/v1/items"}
	if len(got) != len(want) {
		t.Fatalf("got %d ops (%v), want %v", len(got), got, want)
	}
	for _, key := range want {
		if _, ok := got[key]; !ok {
			t.Errorf("missing expected operation %q in %v", key, got)
		}
	}
	if _, ok := got["GET /api/v1/missing"]; ok {
		t.Errorf("unexpected missing route in %v", got)
	}
}
