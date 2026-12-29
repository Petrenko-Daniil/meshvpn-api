package routes_test

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/console"

	"meshvpn.local/admin-api/bootstrap"
	"meshvpn.local/admin-api/internal/adapter/signerresolver"
	"meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/services"
)

func TestReverbRunsWithoutAPISecretsOrDatabaseEnv(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate /etc/meshvpn-admin-api/reverb.env: strictly ACCESS_PATH_PREFIX
	// and REVERB_* with NO SIGNER_MASTER_KEY, NO DATABASE_URL, NO APP_KEY.
	for _, cleared := range []string{
		"DATABASE_URL",
		"APP_KEY",
		signerresolver.EnvMasterKey,
		"CACHE_STORE",
		"QUEUE_CONNECTION",
		"BROADCAST_CONNECTION",
	} {
		t.Setenv(cleared, "")
	}
	for k, v := range map[string]string{
		"APP_ENV":               "production",
		"APP_DEBUG":             "false",
		"LOG_CHANNEL":           "stderr",
		"LOG_LEVEL":             "error",
		"OTEL_SDK_DISABLED":     "true",
		bootstrap.PathPrefixEnv: "/isolated-rt",
		"REVERB_APP_ID":         "reverb-iso",
		"REVERB_APP_KEY":        "reverb-iso-key",
		"REVERB_APP_SECRET":     "fake-isolated-secret",
		"REVERB_SERVER_HOST":    "127.0.0.1",
		"REVERB_SERVER_PORT":    strconv.Itoa(port),
	} {
		t.Setenv(k, v)
	}

	opts, _ := bootstrap.BuildOptions()
	app, err := laravel.New(opts)
	if err != nil {
		t.Fatalf("reverb app init without API secrets: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	output, written := io.Pipe()
	ran := make(chan error, 1)
	go func() {
		ran <- app.Call(ctx, console.New(nil, written, written), "reverb:start")
		_ = written.Close()
	}()
	t.Cleanup(func() {
		cancel()
		_ = output.Close()
		select {
		case err := <-ran:
			if err != nil {
				t.Log("reverb:start:", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("reverb:start did not stop")
		}
		_ = app.Close()
	})

	lines := bufio.NewScanner(output)
	if !lines.Scan() || !strings.HasPrefix(lines.Text(), "Reverb running at") {
		t.Fatalf("reverb:start did not start without API secrets: %q", lines.Text())
	}
	go func() { _, _ = io.Copy(io.Discard, output) }()

	// Signer resolver must hold no master key in the Reverb process.
	appCtx := app.Context(context.Background())
	if _, err := services.From(appCtx).Signers.Resolve(appCtx, strings.Repeat("aa", 32)); err == nil {
		t.Fatal("expected signer resolver to fail closed without SIGNER_MASTER_KEY")
	}

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	res, err := (&http.Client{Timeout: 3 * time.Second}).Get("http://" + addr + "/isolated-rt/up")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("reverb /up inside prefix: got %d, want 200", res.StatusCode)
	}
}

func TestDeployReverbUnitAndEnvIsolation(t *testing.T) {
	reverbUnit, err := os.ReadFile("../deploy/systemd/meshvpn-admin-reverb.service")
	if err != nil {
		t.Fatal(err)
	}
	apiUnit, err := os.ReadFile("../deploy/systemd/meshvpn-admin-api.service")
	if err != nil {
		t.Fatal(err)
	}
	reverbEnv, err := os.ReadFile("../deploy/reverb.env.example")
	if err != nil {
		t.Fatal(err)
	}

	reverbText := string(reverbUnit)
	apiText := string(apiUnit)
	if !strings.Contains(apiText, "User=meshvpn-api") {
		t.Fatal("expected API unit to run as meshvpn-api")
	}
	for _, want := range []string{
		"User=meshvpn-reverb",
		"Group=meshvpn-reverb",
		"StateDirectory=meshvpn-admin-reverb",
		"WorkingDirectory=/var/lib/meshvpn-admin-reverb",
		"EnvironmentFile=/etc/meshvpn-admin-api/reverb.env",
	} {
		if !strings.Contains(reverbText, want) {
			t.Errorf("meshvpn-admin-reverb.service missing %q", want)
		}
	}
	for _, forbidden := range []string{
		"User=meshvpn-api",
		"Group=meshvpn-api",
		"EnvironmentFile=/etc/meshvpn-admin-api/env\n",
	} {
		if strings.Contains(reverbText, forbidden) {
			t.Errorf("meshvpn-admin-reverb.service must not contain %q", forbidden)
		}
	}

	// Verify deploy/reverb.env.example defines no API/DB/master-key variables.
	for _, line := range strings.Split(string(reverbEnv), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		key, _, _ := strings.Cut(trimmed, "=")
		switch key {
		case "SIGNER_MASTER_KEY", "DATABASE_URL", "APP_KEY":
			t.Errorf("deploy/reverb.env.example must not define %s", key)
		}
	}
}

func TestReverbAppliesConservativeDefaultLimitsAndEnforcesQuotas(t *testing.T) {
	// 1. Verify bootstrap applies conservative limits and non-wildcard origins
	//    even when env vars are omitted.
	app, defaultAddr := startReverb(t, nil)
	apps := app.Config().Reverb.Apps
	if len(apps) != 1 {
		t.Fatalf("expected 1 Reverb app, got %d", len(apps))
	}
	a := apps[0]
	if len(a.AllowedOrigins) == 0 || slices.Contains(a.AllowedOrigins, "*") {
		t.Fatalf("expected non-wildcard default AllowedOrigins, got %v", a.AllowedOrigins)
	}
	if a.MaxConnections <= 0 || a.MaxChannelsPerConnection != 16 {
		t.Fatalf("unexpected default Reverb quotas: maxConns=%d maxChannels=%d", a.MaxConnections, a.MaxChannelsPerConnection)
	}
	if a.RateLimit == nil || !a.RateLimit.Terminate || a.RateLimit.MaxAttempts <= 0 {
		t.Fatalf("expected terminating default Reverb rate limit, got %+v", a.RateLimit)
	}
	if a.ClientEvents != config.ClientEventsFromNone {
		t.Fatalf("expected ClientEventsFromNone by default, got %v", a.ClientEvents)
	}

	// Untrusted or missing Origin is rejected by default when REVERB_APP_ALLOWED_ORIGINS is unset.
	for _, badOrigin := range []string{"", "https://evil.example"} {
		wsBad := dialReverbWSWithOrigin(t, defaultAddr, "/app/testkey?protocol=7", badOrigin)
		errMsg := wsBad.readTextJSON(t, 3*time.Second)
		if errMsg["event"] != "pusher:error" {
			t.Fatalf("origin %q: expected pusher:error, got %+v", badOrigin, errMsg)
		}
		wsBad.assertClosed(t, 3*time.Second)
	}
	// Loopback Origin succeeds by default.
	wsOK := dialReverbWSWithOrigin(t, defaultAddr, "/app/testkey?protocol=7", "http://127.0.0.1")
	if msg := wsOK.readTextJSON(t, 3*time.Second); msg["event"] != "pusher:connection_established" {
		t.Fatalf("loopback origin: got %+v", msg)
	}

	// 2. Verify live Reverb server enforces connection cap and terminating message rate limit.
	_, addr := startReverb(t, map[string]string{
		"REVERB_APP_MAX_CONNECTIONS":             "2",
		"REVERB_APP_MAX_CHANNELS_PER_CONNECTION": "1",
		"REVERB_APP_RATE_LIMITING_ENABLED":       "true",
		"REVERB_APP_RATE_LIMIT_MAX_ATTEMPTS":     "2",
		"REVERB_APP_RATE_LIMIT_DECAY_SECONDS":    "60",
		"REVERB_APP_RATE_LIMIT_TERMINATE":        "true",
	})

	ws1 := dialReverbWS(t, addr, "/app/testkey?protocol=7")
	if msg := ws1.readTextJSON(t, 3*time.Second); msg["event"] != "pusher:connection_established" {
		t.Fatalf("ws1: got %+v", msg)
	}
	ws2 := dialReverbWS(t, addr, "/app/testkey?protocol=7")
	if msg := ws2.readTextJSON(t, 3*time.Second); msg["event"] != "pusher:connection_established" {
		t.Fatalf("ws2: got %+v", msg)
	}

	// 3rd concurrent connection exceeds REVERB_APP_MAX_CONNECTIONS=2 and is rejected.
	ws3 := dialReverbWS(t, addr, "/app/testkey?protocol=7")
	errMsg := ws3.readTextJSON(t, 3*time.Second)
	if errMsg["event"] != "pusher:error" {
		t.Fatalf("ws3 over connection quota: expected pusher:error, got %+v", errMsg)
	}
	ws3.assertClosed(t, 3*time.Second)

	// Exceeding REVERB_APP_MAX_CHANNELS_PER_CONNECTION=1 returns a subscription_error.
	ws1.sendText(t, []byte(`{"event":"pusher:subscribe","data":{"channel":"pub-one"}}`))
	if msg := ws1.readTextJSON(t, 3*time.Second); msg["event"] != "pusher_internal:subscription_succeeded" {
		t.Fatalf("first channel subscribe: got %+v", msg)
	}
	ws1.sendText(t, []byte(`{"event":"pusher:subscribe","data":{"channel":"pub-two"}}`))
	if msg := ws1.readTextJSON(t, 3*time.Second); msg["event"] != "pusher:subscription_error" {
		t.Fatalf("second channel over quota: expected pusher:subscription_error, got %+v", msg)
	}

	// Exceeding REVERB_APP_RATE_LIMIT_MAX_ATTEMPTS=2 (3rd message on ws1) terminates ws1.
	ws1.sendText(t, []byte(`{"event":"pusher:ping","data":{}}`))
	rlMsg := ws1.readTextJSON(t, 3*time.Second)
	if rlMsg["event"] != "pusher:error" {
		t.Fatalf("over message rate limit: expected pusher:error, got %+v", rlMsg)
	}
	ws1.assertClosed(t, 3*time.Second)
}

func TestDeployEnvTemplatesConfigureReverbLimitsAndOrigins(t *testing.T) {
	reverbServerTemplates := []string{
		"../deploy/reverb.env.example",
		"../.env.example",
	}
	required := []string{
		"REVERB_APP_ALLOWED_ORIGINS=",
		"REVERB_APP_ACCEPT_CLIENT_EVENTS_FROM=none",
		"REVERB_APP_MAX_CONNECTIONS=",
		"REVERB_APP_MAX_CHANNELS_PER_CONNECTION=",
		"REVERB_APP_RATE_LIMITING_ENABLED=true",
		"REVERB_APP_RATE_LIMIT_MAX_ATTEMPTS=",
		"REVERB_APP_RATE_LIMIT_TERMINATE=true",
	}
	for _, path := range reverbServerTemplates {
		raw, err := os.ReadFile(path) //nolint:gosec // test data
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		text := string(raw)
		for _, want := range required {
			if !strings.Contains(text, want) {
				t.Errorf("%s missing %q", path, want)
			}
		}
		if strings.Contains(text, "REVERB_APP_ALLOWED_ORIGINS=*") {
			t.Errorf("%s must not set wildcard REVERB_APP_ALLOWED_ORIGINS=*", path)
		}
	}

	// deploy/env.example is read only by meshvpn-admin-api.service, so it must
	// keep API-side client keys and point operators to reverb.env without
	// duplicating Reverb-server-only settings that API ignores.
	apiEnvRaw, err := os.ReadFile("../deploy/env.example")
	if err != nil {
		t.Fatalf("read ../deploy/env.example: %v", err)
	}
	apiEnv := string(apiEnvRaw)
	for _, want := range []string{
		"reverb.env",
		"REVERB_APP_ID=",
		"REVERB_APP_KEY=",
		"REVERB_APP_SECRET=",
		"REVERB_HOST=",
		"REVERB_PORT=",
		"REVERB_SCHEME=",
		"REVERB_SERVER_PATH=",
		"REVERB_MAX_CONNECTION_TTL=",
	} {
		if !strings.Contains(apiEnv, want) {
			t.Errorf("../deploy/env.example missing %q", want)
		}
	}
	for _, serverOnly := range []string{
		"REVERB_SERVER_HOST=",
		"REVERB_SERVER_PORT=",
		"REVERB_APP_ALLOWED_ORIGINS=",
		"REVERB_APP_ACCEPT_CLIENT_EVENTS_FROM=",
		"REVERB_APP_MAX_CONNECTIONS=",
		"REVERB_APP_MAX_CHANNELS_PER_CONNECTION=",
		"REVERB_APP_RATE_LIMITING_ENABLED=",
		"REVERB_APP_RATE_LIMIT_MAX_ATTEMPTS=",
		"REVERB_APP_RATE_LIMIT_DECAY_SECONDS=",
		"REVERB_APP_RATE_LIMIT_TERMINATE=",
	} {
		if strings.Contains(apiEnv, serverOnly) {
			t.Errorf("../deploy/env.example must not duplicate Reverb server-only setting %q", serverOnly)
		}
	}
}

func TestDeployReadmeAvoidsSecretsInArgv(t *testing.T) {
	raw, err := os.ReadFile("../deploy/README.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "--peers-file") {
		t.Error("deploy/README.md must use --peers-file for signer:import")
	}
	for _, forbidden := range []string{
		"--peers '[{",
		`psql "${DATABASE_URL}"`,
		`--dbname="${DATABASE_URL}"`,
		`--dbname="postgres://`,
		`DATABASE_URL="postgres://`,
	} {
		if strings.Contains(text, forbidden) {
			t.Errorf("deploy/README.md must not pass secrets in argv: found %q", forbidden)
		}
	}
	inCodeBlock := false
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			inCodeBlock = !inCodeBlock
			continue
		}
		if !inCodeBlock {
			continue
		}
		if strings.Contains(trimmed, "pg_dump") && strings.Contains(trimmed, "DATABASE_URL") {
			t.Errorf("deploy/README.md passes DATABASE_URL to pg_dump: %s", trimmed)
		}
		if strings.Contains(trimmed, "--file=") && strings.Contains(trimmed, "DATABASE_URL") {
			t.Errorf("deploy/README.md passes DATABASE_URL to pg_dump --file line: %s", trimmed)
		}
	}
}

func TestDeployCaddySnippetHardensUIHeaders(t *testing.T) {
	raw, err := os.ReadFile("../deploy/caddy/meshvpn-admin.caddy.snippet")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)

	// Locate the UI file_server block and verify security headers are applied there.
	uiIdx := strings.Index(text, "file_server")
	if uiIdx < 0 {
		t.Fatal("caddy snippet missing file_server block")
	}
	for _, want := range []string{
		"Content-Security-Policy",
		"default-src 'self'",
		"script-src 'self'",
		"frame-ancestors 'none'",
		"object-src 'none'",
		`X-Frame-Options "DENY"`,
		`X-Content-Type-Options "nosniff"`,
		`Referrer-Policy "no-referrer"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("caddy snippet missing UI security header directive %q", want)
		}
	}
	if strings.Contains(text, "unsafe-eval") {
		t.Error("caddy snippet CSP must not permit unsafe-eval")
	}
}

func TestReverbStreamExpiresBeforeLeaseCleanup(t *testing.T) {
	raw, err := os.ReadFile("../deploy/caddy/meshvpn-admin.caddy.snippet")
	if err != nil {
		t.Fatal(err)
	}
	_, block, ok := strings.Cut(string(raw), "reverse_proxy 127.0.0.1:18280 {")
	block, _, _ = strings.Cut(block, "}")
	if !ok || !strings.Contains(block, "stream_timeout 1h") || time.Hour >= auth.DefaultRealtimeRetainTTL {
		t.Fatal("Reverb proxy must close even a busy socket before delayed grants leave the sweep")
	}
}
