package routes_test

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/console"

	"meshvpn.local/admin-api/bootstrap"
	"meshvpn.local/admin-api/internal/adapter/signerresolver"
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
