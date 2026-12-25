// Package testenv configures database and cache backends for tests from
// environment variables while preserving SQLite and memory defaults when unset.
package testenv

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
)

var (
	dbSeq          atomic.Uint64
	cachePrefixSeq atomic.Uint64
)

// Drivers returns the database drivers supported by the application.
func Drivers() []db.Driver {
	return []db.Driver{postgres.Driver, sqlite.Driver}
}

// DatabaseURL returns the configured test database URL from TEST_DATABASE_URL
// or DATABASE_URL, or "" when tests should use SQLite defaults.
func DatabaseURL() string {
	if v := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL")); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv("DATABASE_URL"))
}

// IsPostgres reports whether tests are configured to run against PostgreSQL.
func IsPostgres() bool {
	u := strings.ToLower(DatabaseURL())
	return strings.HasPrefix(u, "postgres://") || strings.HasPrefix(u, "postgresql://")
}

// CacheStore returns the configured test cache store (default "memory").
func CacheStore() string {
	if v := strings.TrimSpace(os.Getenv("TEST_CACHE_STORE")); v != "" {
		return strings.ToLower(v)
	}
	if v := strings.TrimSpace(os.Getenv("CACHE_STORE")); v != "" {
		return strings.ToLower(v)
	}
	return "memory"
}

// NextCachePrefix returns a unique cache key prefix isolated per test process
// and invocation so parallel tests and packages do not collide in Redis.
func NextCachePrefix() string {
	return fmt.Sprintf("meshvpn_test_p%d_%d_", os.Getpid(), cachePrefixSeq.Add(1))
}

// AppEnv builds an environment map for laraveltest.New, defaulting to
// sqlite::memory: and memory cache unless DATABASE_URL / CACHE_STORE are set.
func AppEnv(extra map[string]string) map[string]string {
	dbURL := DatabaseURL()
	if dbURL == "" {
		dbURL = "sqlite::memory:"
	}
	cacheStore := CacheStore()
	env := map[string]string{
		"APP_ENV":              "testing",
		"DATABASE_URL":         dbURL,
		"CACHE_STORE":          cacheStore,
		"QUEUE_CONNECTION":     "sync",
		"BROADCAST_CONNECTION": "discard",
		"OTEL_SDK_DISABLED":    "true",
	}
	if cacheStore != "memory" && cacheStore != "discard" {
		env["CACHE_PREFIX"] = NextCachePrefix()
	}
	for _, key := range []string{"REDIS_URL", "REDIS_DB", "REDIS_CACHE_DB"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			env[key] = v
		}
	}
	for k, v := range extra {
		env[k] = v
	}
	return env
}

// CacheOnlyEnv builds an environment map for tests that use cache/rate-limiting
// without opening a database connection.
func CacheOnlyEnv(extra map[string]string) map[string]string {
	env := AppEnv(nil)
	env["DATABASE_URL"] = ""
	for k, v := range extra {
		env[k] = v
	}
	return env
}

// NewIsolatedDB returns an isolated database URL for a test (a temp SQLite file
// by default, or a freshly created per-process/per-test PostgreSQL database
// dropped in t.Cleanup when PostgreSQL is active).
func NewIsolatedDB(t testing.TB, name string) (string, []db.Driver) {
	t.Helper()
	if !IsPostgres() {
		return "sqlite:" + filepath.Join(t.TempDir(), sanitizeIdent(name)+".sqlite"), Drivers()
	}

	raw := DatabaseURL()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse postgres DATABASE_URL: %v", err)
	}
	base := strings.TrimPrefix(u.Path, "/")
	if base == "" {
		base = "meshvpn_test"
	}
	suffix := fmt.Sprintf("_p%d_%d_%s", os.Getpid(), dbSeq.Add(1), sanitizeIdent(name))
	dbName := sanitizeIdent(base)
	const maxPGIdent = 63
	if len(dbName)+len(suffix) > maxPGIdent {
		keep := maxPGIdent - len(suffix)
		if keep < 1 {
			dbName = ""
			if len(suffix) > maxPGIdent {
				suffix = suffix[len(suffix)-maxPGIdent:]
			}
		} else {
			dbName = dbName[:keep]
		}
	}
	dbName += suffix

	isoURL := *u
	isoURL.Path = "/" + dbName
	isoStr := isoURL.String()

	if err := db.CreateDatabase(context.Background(), db.Config{URL: isoStr}, postgres.Driver); err != nil {
		t.Fatalf("create isolated postgres database %q: %v", dbName, err)
	}
	t.Cleanup(func() {
		adminURL := *u
		adminURL.Path = "/postgres"
		conn, err := db.Open(db.Config{URL: adminURL.String(), MaxConnections: 1}, postgres.Driver)
		if err != nil {
			t.Logf("open postgres admin connection to drop %q: %v", dbName, err)
			return
		}
		defer func() { _ = conn.Close() }()
		if _, err := conn.ExecContext(context.Background(), `drop database if exists "`+dbName+`" with (force)`); err != nil {
			t.Logf("drop isolated postgres database %q: %v", dbName, err)
		}
	})
	return isoStr, Drivers()
}

// OpenDB opens a database pool for dbURL and closes it on t.Cleanup.
func OpenDB(t testing.TB, dbURL string) *db.DB {
	t.Helper()
	conn, err := db.Open(db.Config{URL: dbURL}, Drivers()...)
	if err != nil {
		t.Fatalf("open db %s: %v", dbURL, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func sanitizeIdent(s string) string {
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			b.WriteByte(c)
		case c >= 'A' && c <= 'Z':
			b.WriteByte(c + ('a' - 'A'))
		case c >= '0' && c <= '9':
			b.WriteByte(c)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "test"
	}
	return out
}
