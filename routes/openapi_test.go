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

func TestRegisteredRoutesDocumentedInOpenAPI(t *testing.T) {
	doc, err := os.ReadFile("../api/openapi.yaml")
	if err != nil {
		t.Fatalf("read openapi.yaml: %v", err)
	}
	documented, err := parseOpenAPIOperations(doc)
	if err != nil {
		t.Fatalf("parse openapi.yaml: %v", err)
	}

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

	var missing []string
	checked := 0
	for _, r := range registered {
		// Built-in JSON 404 fallback mounted under APIPrefix serves no resource.
		if r.Handler == "go.laravel.com.notFound" {
			continue
		}
		for _, method := range r.Methods {
			if method == http.MethodHead && slices.Contains(r.Methods, http.MethodGet) {
				continue
			}
			key := method + " " + r.URI
			checked++
			if _, ok := documented[key]; !ok {
				missing = append(missing, key)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no non-fallback routes were checked")
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Fatalf("registered routes missing from api/openapi.yaml:\n- %s", strings.Join(missing, "\n- "))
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
