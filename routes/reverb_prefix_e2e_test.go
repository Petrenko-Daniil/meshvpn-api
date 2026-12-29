package routes_test

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/broadcast"
	"go.laravel.com/console"

	"meshvpn.local/admin-api/bootstrap"
	"meshvpn.local/admin-api/internal/domain/realtime"
	"meshvpn.local/admin-api/internal/testenv"
	"meshvpn.local/admin-api/services"
)

// startReverb runs reverb:start on a loopback port with the given extra
// environment and returns the application and the listening address.
func startReverb(t *testing.T, extraEnv map[string]string) (*laravel.App, string) {
	t.Helper()
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	dbURL, _ := testenv.NewIsolatedDB(t, "reverb")
	env := testenv.AppEnv(map[string]string{
		"DATABASE_URL":         dbURL,
		"BROADCAST_CONNECTION": "reverb",
		"REVERB_APP_ID":        "testapp",
		"REVERB_APP_KEY":       "testkey",
		"REVERB_APP_SECRET":    "fake-test-secret",
		"REVERB_SERVER_HOST":   "127.0.0.1",
		"REVERB_SERVER_PORT":   strconv.Itoa(port),
		"REVERB_HOST":          "127.0.0.1",
		"REVERB_PORT":          strconv.Itoa(port),
		"REVERB_SCHEME":        "http",
	})
	for k, v := range extraEnv {
		env[k] = v
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	opts, _ := bootstrap.BuildOptions()
	app, err := laravel.New(opts)
	if err != nil {
		t.Fatal(err)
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
		t.Fatalf("reverb:start did not start: %q", lines.Text())
	}
	go func() { _, _ = io.Copy(io.Discard, output) }()
	return app, net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func upgradeStatus(t *testing.T, addr, path string) *http.Response {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Origin", "http://127.0.0.1")
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestSecretPrefixCoversReverbServer(t *testing.T) {
	for _, serverPath := range []string{"", "/ws"} {
		t.Run("server path "+serverPath, func(t *testing.T) {
			app, addr := startReverb(t, map[string]string{
				bootstrap.PathPrefixEnv: "/s3cret-x7",
				"REVERB_SERVER_PATH":    serverPath,
				"APP_DEBUG":             "true",
			})
			client := &http.Client{Timeout: 3 * time.Second}

			outside := []string{
				"/", serverPath + "/up", serverPath + "/app/testkey", serverPath + "/apps/testapp/events",
				"/apps/testapp/channels", "/_laravel/reload", "/s3cret-x7x/up", "/s3cret-x7/../up",
			}
			for _, method := range []string{"GET", "POST", "OPTIONS"} {
				for _, p := range outside {
					req, _ := http.NewRequest(method, "http://"+addr+p, nil)
					res, err := client.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					body, _ := io.ReadAll(res.Body)
					_ = res.Body.Close()
					if res.StatusCode != 404 || string(body) != "404 page not found\n" {
						t.Errorf("%s %s: %d %q", method, p, res.StatusCode, body)
					}
					for k := range res.Header {
						if k != "Content-Type" && k != "Content-Length" && k != "Date" {
							t.Errorf("%s %s: extra header %q", method, p, k)
						}
					}
				}
			}
			if res := upgradeStatus(t, addr, serverPath+"/app/testkey?protocol=7"); res.StatusCode != 404 {
				t.Errorf("upgrade outside the prefix: %d", res.StatusCode)
			}

			res, err := client.Get("http://" + addr + "/s3cret-x7" + serverPath + "/up")
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if res.StatusCode != 200 {
				t.Errorf("health inside the prefix: %d", res.StatusCode)
			}
			if res := upgradeStatus(t, addr, "/s3cret-x7"+serverPath+"/app/testkey?protocol=7"); res.StatusCode != http.StatusSwitchingProtocols {
				t.Errorf("upgrade inside the prefix: %d", res.StatusCode)
			}

			// The application's own publisher still reaches the server, while
			// an unprefixed one does not.
			ctx := app.Context(context.Background())
			event := realtime.Event{Type: "test.event", NetworkID: devNetwork, Seq: 1, SentAt: 1}
			if err := services.From(ctx).Realtime.Publish(ctx, event); err != nil {
				t.Errorf("publish through the prefix: %v", err)
			}
			if err := broadcast.SendNow(ctx, broadcast.Private("networks."+devNetwork), "test.event", map[string]any{}); err == nil {
				t.Error("unprefixed publish was accepted")
			}
		})
	}
}

func TestReverbWithoutPrefixIsUnchanged(t *testing.T) {
	app, addr := startReverb(t, nil)
	if res := upgradeStatus(t, addr, "/app/testkey?protocol=7"); res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %d", res.StatusCode)
	}
	ctx := app.Context(context.Background())
	if err := services.From(ctx).Realtime.Publish(ctx, realtime.Event{Type: "test.event", NetworkID: devNetwork}); err != nil {
		t.Fatal(err)
	}
}
