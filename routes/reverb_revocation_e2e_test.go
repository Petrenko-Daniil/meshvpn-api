package routes_test

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	"meshvpn.local/admin-api/bootstrap"
	"meshvpn.local/admin-api/database/migrations"
	domainauth "meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/realtime"
	"meshvpn.local/admin-api/internal/testenv"
	"meshvpn.local/admin-api/services"
)

// wsTestConn is a minimal RFC 6455 text-frame client for live Reverb E2E tests.
type wsTestConn struct {
	conn net.Conn
	r    *bufio.Reader
}

func dialReverbWS(t *testing.T, addr, path string) *wsTestConn {
	t.Helper()
	return dialReverbWSWithOrigin(t, addr, path, "http://127.0.0.1")
}

func dialReverbWSWithOrigin(t *testing.T, addr, path, origin string) *wsTestConn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	var wsKey [16]byte
	if _, err := rand.Read(wsKey[:]); err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString(wsKey[:]))
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("websocket upgrade %s: got status %d", path, res.StatusCode)
	}
	return &wsTestConn{conn: conn, r: br}
}

func (w *wsTestConn) sendText(t *testing.T, payload []byte) {
	t.Helper()
	_ = w.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		t.Fatal(err)
	}
	var hdr []byte
	hdr = append(hdr, 0x81) // FIN + text frame
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n < 65536:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n)) //nolint:gosec // test data
	default:
		hdr = append(hdr, 0x80|127)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(n))
		hdr = append(hdr, b[:]...)
	}
	hdr = append(hdr, mask[:]...)
	masked := make([]byte, n)
	for i := range payload {
		masked[i] = payload[i] ^ mask[i%4]
	}
	if _, err := w.conn.Write(append(hdr, masked...)); err != nil {
		t.Fatal(err)
	}
}

// readFrame reads one WebSocket frame and returns (opcode, payload, err).
func (w *wsTestConn) readFrame(timeout time.Duration) (byte, []byte, error) {
	_ = w.conn.SetReadDeadline(time.Now().Add(timeout))
	var head [2]byte
	if _, err := io.ReadFull(w.r, head[:]); err != nil {
		return 0, nil, err
	}
	opcode := head[0] & 0x0f
	length := uint64(head[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(w.r, ext[:]); err != nil {
			return 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(w.r, ext[:]); err != nil {
			return 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(w.r, payload); err != nil {
		return 0, nil, err
	}
	return opcode, payload, nil
}

func (w *wsTestConn) readTextJSON(t *testing.T, timeout time.Duration) map[string]any {
	t.Helper()
	opcode, payload, err := w.readFrame(timeout)
	if err != nil {
		t.Fatalf("read ws frame: %v", err)
	}
	if opcode != 0x1 {
		t.Fatalf("expected text frame (1), got opcode %d", opcode)
	}
	var msg map[string]any
	if err := json.Unmarshal(payload, &msg); err != nil {
		t.Fatalf("decode ws JSON %q: %v", payload, err)
	}
	return msg
}

func (w *wsTestConn) assertClosed(t *testing.T, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		op, _, err := w.readFrame(rem)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() { //nolint:errorlint // direct net.Error from Read
				t.Fatalf("websocket remained open after revocation (timed out)")
			}
			// EOF / connection reset confirms server closed the connection.
			return
		}
		if op == 0x8 { // WebSocket Close frame
			return
		}
		t.Fatalf("expected websocket close frame or EOF, got opcode %d", op)
	}
	t.Fatalf("websocket was not closed within %v", timeout)
}

type pendingReverbSub struct {
	ws          *wsTestConn
	socketID    string
	channel     string
	auth        string
	channelData string
}

func authorizePrivateNetworkWithoutSubscribe(t *testing.T, apiClient *laraveltest.Client, reverbAddr, prefix, bearerToken, networkID string) *pendingReverbSub {
	t.Helper()
	ws := dialReverbWS(t, reverbAddr, prefix+"/app/testkey?protocol=7")
	est := ws.readTextJSON(t, 3*time.Second)
	if est["event"] != "pusher:connection_established" {
		t.Fatalf("expected connection_established, got %+v", est)
	}
	var estData struct {
		SocketID string `json:"socket_id"`
	}
	if err := json.Unmarshal([]byte(est["data"].(string)), &estData); err != nil || estData.SocketID == "" {
		t.Fatalf("decode socket_id: %v (%+v)", err, est)
	}

	channel := "private-networks." + networkID
	authRes := apiClient.WithHeader("Authorization", bearerToken).
		PostJSON(prefix+"/api/v1/broadcasting/auth", map[string]string{
			"socket_id":    estData.SocketID,
			"channel_name": channel,
		}).
		AssertStatus(http.StatusOK)

	var grant struct {
		Auth        string `json:"auth"`
		ChannelData string `json:"channel_data"`
	}
	if err := json.Unmarshal([]byte(authRes.Body), &grant); err != nil {
		t.Fatalf("decode broadcast grant: %v", err)
	}
	if grant.Auth == "" || grant.ChannelData == "" {
		t.Fatalf("expected auth and channel_data in private grant, got %+v", grant)
	}
	return &pendingReverbSub{
		ws:          ws,
		socketID:    estData.SocketID,
		channel:     channel,
		auth:        grant.Auth,
		channelData: grant.ChannelData,
	}
}

func (p *pendingReverbSub) completeSubscribe(t *testing.T) *wsTestConn {
	t.Helper()
	subReq, err := json.Marshal(map[string]any{
		"event": "pusher:subscribe",
		"data": map[string]string{
			"channel":      p.channel,
			"auth":         p.auth,
			"channel_data": p.channelData,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	p.ws.sendText(t, subReq)
	subAck := p.ws.readTextJSON(t, 3*time.Second)
	if subAck["event"] != "pusher_internal:subscription_succeeded" || subAck["channel"] != p.channel {
		t.Fatalf("expected subscription_succeeded on %s, got %+v", p.channel, subAck)
	}
	return p.ws
}

func subscribePrivateNetwork(t *testing.T, apiClient *laraveltest.Client, reverbAddr, prefix, bearerToken, networkID string) *wsTestConn {
	t.Helper()
	return authorizePrivateNetworkWithoutSubscribe(t, apiClient, reverbAddr, prefix, bearerToken, networkID).completeSubscribe(t)
}

func TestReverbSubscriptionsTerminatedOnSessionRevocationLifecycle(t *testing.T) {
	prefix := "/rt-sec"
	_, reverbAddr := startReverb(t, map[string]string{
		bootstrap.PathPrefixEnv: prefix,
	})
	_, portStr, err := net.SplitHostPort(reverbAddr)
	if err != nil {
		t.Fatal(err)
	}

	opts, _ := bootstrap.BuildOptions()
	client := laraveltest.New(t, opts, laraveltest.Env(testenv.AppEnv(map[string]string{
		bootstrap.PathPrefixEnv:               prefix,
		"BROADCAST_CONNECTION":                "reverb",
		"QUEUE_CONNECTION":                    "sync",
		"REVERB_APP_ID":                       "testapp",
		"REVERB_APP_KEY":                      "testkey",
		"REVERB_APP_SECRET":                   "fake-test-secret",
		"REVERB_HOST":                         "127.0.0.1",
		"REVERB_PORT":                         portStr,
		"REVERB_SCHEME":                       "http",
		"OPERATOR_SESSION_TTL":                "2h",
		"REVERB_MAX_CONNECTION_TTL":           "30m",
		"LOGIN_RATE_LIMIT_ACCOUNT_PER_MINUTE": "1000",
		"LOGIN_RATE_LIMIT_IP_PER_MINUTE":      "1000",
	})), laraveltest.RefreshDatabase)

	ctx := client.Context()
	now := time.Now().UTC()
	netID := strings.Repeat("aa", 32)
	if err := db.Table("networks").Insert(ctx, db.Values{
		"id": netID, "name": "rt-net", "authority_node": "192.0.2.10:8443",
		"peers_count": 1, "region": "eu-central", "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}

	createAndLogin := func(handle string) (int64, string, int64) {
		t.Helper()
		op, err := services.From(ctx).Auth.CreateOperator(ctx, domainauth.CreateOperatorInput{
			Handle: handle, Password: devPassword, Role: authz.RoleOwner, GrantNetworkID: netID,
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := services.From(ctx).Auth.Login(ctx, domainauth.LoginInput{
			NetworkID: netID, Handle: handle, Credential: devPassword, RemoteIP: "192.0.2.40",
		})
		if err != nil {
			t.Fatal(err)
		}
		p, err := services.From(ctx).Auth.AuthenticateToken(ctx, res.Token)
		if err != nil {
			t.Fatal(err)
		}
		return op.ID, "Bearer " + res.Token, p.SessionID
	}

	loginAgain := func(handle string) (string, int64) {
		t.Helper()
		res, err := services.From(ctx).Auth.Login(ctx, domainauth.LoginInput{
			NetworkID: netID, Handle: handle, Credential: devPassword, RemoteIP: "192.0.2.41",
		})
		if err != nil {
			t.Fatal(err)
		}
		p, err := services.From(ctx).Auth.AuthenticateToken(ctx, res.Token)
		if err != nil {
			t.Fatal(err)
		}
		return "Bearer " + res.Token, p.SessionID
	}

	// 1. Logout closes only the logged-out session's WebSocket; sibling session keeps receiving events.
	_, tokLogout, _ := createAndLogin("rt-logout")
	tokSibling, _ := loginAgain("rt-logout")
	wsLogout := subscribePrivateNetwork(t, client, reverbAddr, prefix, tokLogout, netID)
	wsSibling := subscribePrivateNetwork(t, client, reverbAddr, prefix, tokSibling, netID)

	client.WithHeader("Authorization", tokLogout).Post(prefix+"/api/v1/auth/logout", nil).AssertStatus(http.StatusNoContent)
	wsLogout.assertClosed(t, 3*time.Second)

	if err := services.From(ctx).Realtime.Publish(ctx, realtime.Event{
		Type: "fleet.server.stale", NetworkID: netID, Seq: 1, SentAt: now.UnixMilli(),
	}); err != nil {
		t.Fatalf("publish after logout: %v", err)
	}
	msg := wsSibling.readTextJSON(t, 3*time.Second)
	if msg["event"] != "fleet.server.stale" {
		t.Fatalf("sibling did not receive broadcast: %+v", msg)
	}

	// 2. DELETE /auth/sessions/{id} closes the revoked session's WebSocket immediately.
	_, tokVictim, sessVictim := createAndLogin("rt-victim")
	wsVictim := subscribePrivateNetwork(t, client, reverbAddr, prefix, tokVictim, netID)
	client.WithHeader("Authorization", tokSibling).
		Delete(prefix + "/api/v1/auth/sessions/" + strconv.FormatInt(sessVictim, 10)).
		AssertStatus(http.StatusNoContent)
	wsVictim.assertClosed(t, 3*time.Second)

	// 3. ChangePassword closes all active WebSockets of that operator.
	opPwID, tokPw, _ := createAndLogin("rt-pw")
	wsPw := subscribePrivateNetwork(t, client, reverbAddr, prefix, tokPw, netID)
	if err := services.From(ctx).Auth.ChangePassword(ctx, domainauth.ChangePasswordInput{
		OperatorID: opPwID, Current: devPassword, New: "brand-new-password-789", RemoteIP: "192.0.2.42",
	}); err != nil {
		t.Fatal(err)
	}
	wsPw.assertClosed(t, 3*time.Second)

	// 4. DisableOperator closes all active WebSockets of that operator.
	_, tokDisable, _ := createAndLogin("rt-disable")
	wsDisable := subscribePrivateNetwork(t, client, reverbAddr, prefix, tokDisable, netID)
	if _, err := services.From(ctx).Auth.DisableOperator(ctx, "rt-disable"); err != nil {
		t.Fatal(err)
	}
	wsDisable.assertClosed(t, 3*time.Second)

	// 5. Network grant removal + sweep tick closes the WebSocket.
	opGrantID, tokGrant, _ := createAndLogin("rt-grant")
	wsGrant := subscribePrivateNetwork(t, client, reverbAddr, prefix, tokGrant, netID)
	if _, err := db.Exec(ctx, "delete from operator_network_grants where operator_id = ? and network_id = ?", opGrantID, netID); err != nil {
		t.Fatal(err)
	}
	if err := client.Tick(bootstrap.RealtimeSweepTickName); err != nil {
		t.Fatalf("realtime sweep after grant removal: %v", err)
	}
	wsGrant.assertClosed(t, 3*time.Second)

	// 6. Exceeding REVERB_MAX_CONNECTION_TTL (30m) + sweep tick forces re-authorization,
	//    and re-authorizing before expiry cannot reset the original lease's TTL.
	_, tokTTL, _ := createAndLogin("rt-ttl")
	pendingTTL := authorizePrivateNetworkWithoutSubscribe(t, client, reverbAddr, prefix, tokTTL, netID)
	wsTTL := pendingTTL.completeSubscribe(t)
	client.Travel(20 * time.Minute)
	// Re-authorizing the same socket or a second socket must NOT extend wsTTL's deadline.
	client.WithHeader("Authorization", tokTTL).
		PostJSON(prefix+"/api/v1/broadcasting/auth", map[string]string{
			"socket_id":    pendingTTL.socketID,
			"channel_name": pendingTTL.channel,
		}).AssertStatus(http.StatusOK)
	client.WithHeader("Authorization", tokTTL).
		PostJSON(prefix+"/api/v1/broadcasting/auth", map[string]string{
			"socket_id":    "999.1",
			"channel_name": pendingTTL.channel,
		}).AssertStatus(http.StatusOK)

	client.Travel(11 * time.Minute)
	if err := client.Tick(bootstrap.RealtimeSweepTickName); err != nil {
		t.Fatalf("realtime sweep after max connection TTL: %v", err)
	}
	wsTTL.assertClosed(t, 3*time.Second)

	// Re-authorizing the expired socket_id is refused; opening a fresh WebSocket
	// with the still-valid 2h session succeeds and stays open across sweeps.
	client.WithHeader("Authorization", tokTTL).
		PostJSON(prefix+"/api/v1/broadcasting/auth", map[string]string{
			"socket_id":    pendingTTL.socketID,
			"channel_name": pendingTTL.channel,
		}).AssertStatus(http.StatusForbidden)
	wsReconnected := subscribePrivateNetwork(t, client, reverbAddr, prefix, tokTTL, netID)
	if err := client.Tick(bootstrap.RealtimeSweepTickName); err != nil {
		t.Fatalf("sweep after fresh reconnect: %v", err)
	}
	if err := services.From(ctx).Realtime.Publish(ctx, realtime.Event{
		Type: "fleet.server.stale", NetworkID: netID, Seq: 2, SentAt: now.UnixMilli(),
	}); err != nil {
		t.Fatalf("publish to reconnected ws: %v", err)
	}
	if msg := wsReconnected.readTextJSON(t, 3*time.Second); msg["event"] != "fleet.server.stale" {
		t.Fatalf("reconnected ws did not receive broadcast: %+v", msg)
	}

	// 7. Delayed pusher:subscribe (TOCTOU bypass): authorize BEFORE revocation,
	//    revoke, THEN send pusher:subscribe; next sweep MUST close the WebSocket.
	_, tokDelayed, _ := createAndLogin("rt-delayed")
	delayed := authorizePrivateNetworkWithoutSubscribe(t, client, reverbAddr, prefix, tokDelayed, netID)
	client.WithHeader("Authorization", tokDelayed).Post(prefix+"/api/v1/auth/logout", nil).AssertStatus(http.StatusNoContent)
	wsDelayed := delayed.completeSubscribe(t)
	if err := client.Tick(bootstrap.RealtimeSweepTickName); err != nil {
		t.Fatalf("sweep after delayed subscribe: %v", err)
	}
	wsDelayed.assertClosed(t, 3*time.Second)

	// 8. Multi-network grant removal: subscribe to netB then netA on one session;
	//    removing netB grant closes netB's WebSocket while netA stays live.
	netB := strings.Repeat("bb", 32)
	if err := db.Table("networks").Insert(ctx, db.Values{
		"id": netB, "name": "rt-net-b", "authority_node": "192.0.2.11:8443",
		"peers_count": 1, "region": "us-east", "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}
	opMultiID, tokMulti, _ := createAndLogin("rt-multi")
	if err := db.Table("operator_network_grants").Insert(ctx, db.Values{
		"operator_id": opMultiID, "network_id": netB, "role": string(authz.RoleOwner), "created_at": now,
	}); err != nil {
		t.Fatal(err)
	}
	wsMultiB := subscribePrivateNetwork(t, client, reverbAddr, prefix, tokMulti, netB)
	wsMultiA := subscribePrivateNetwork(t, client, reverbAddr, prefix, tokMulti, netID)
	if _, err := db.Exec(ctx, "delete from operator_network_grants where operator_id = ? and network_id = ?", opMultiID, netB); err != nil {
		t.Fatal(err)
	}
	if err := client.Tick(bootstrap.RealtimeSweepTickName); err != nil {
		t.Fatalf("sweep after secondary network grant removal: %v", err)
	}
	wsMultiB.assertClosed(t, 3*time.Second)
	if err := services.From(ctx).Realtime.Publish(ctx, realtime.Event{
		Type: "fleet.server.stale", NetworkID: netID, Seq: 3, SentAt: now.UnixMilli(),
	}); err != nil {
		t.Fatalf("publish to remaining netA ws: %v", err)
	}
	if msg := wsMultiA.readTextJSON(t, 3*time.Second); msg["event"] != "fleet.server.stale" {
		t.Fatalf("netA ws did not receive broadcast after netB grant removal: %+v", msg)
	}
}

func TestReverbRevocationSurvivesProcessRestartAndUnreachableReverb(t *testing.T) {
	prefix := "/rt-restart"
	_, reverbAddr := startReverb(t, map[string]string{
		bootstrap.PathPrefixEnv: prefix,
	})
	_, portStr, err := net.SplitHostPort(reverbAddr)
	if err != nil {
		t.Fatal(err)
	}

	// Shared persistent DB and APP_KEY across simulated API process restarts.
	dbURL, drivers := testenv.NewIsolatedDB(t, "reverb_restart")
	conn, err := db.Open(db.Config{URL: dbURL}, drivers...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (db.Migrator{DB: conn, Migrations: migrations.All}).Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()

	appKey := crypt.GenerateKey(crypt.AES256CBC)
	newAPIClient := func(reverbPort string) *laraveltest.Client {
		opts, _ := bootstrap.BuildOptions()
		return laraveltest.New(t, opts, laraveltest.Env(testenv.AppEnv(map[string]string{
			"DATABASE_URL":                        dbURL,
			"APP_KEY":                             appKey,
			bootstrap.PathPrefixEnv:               prefix,
			"BROADCAST_CONNECTION":                "reverb",
			"QUEUE_CONNECTION":                    "sync",
			"REVERB_APP_ID":                       "testapp",
			"REVERB_APP_KEY":                      "testkey",
			"REVERB_APP_SECRET":                   "fake-test-secret",
			"REVERB_HOST":                         "127.0.0.1",
			"REVERB_PORT":                         reverbPort,
			"REVERB_SCHEME":                       "http",
			"OPERATOR_SESSION_TTL":                "2h",
			"REVERB_MAX_CONNECTION_TTL":           "30m",
			"LOGIN_RATE_LIMIT_ACCOUNT_PER_MINUTE": "1000",
			"LOGIN_RATE_LIMIT_IP_PER_MINUTE":      "1000",
		})))
	}

	// Process 1: issue leases and open live WebSockets against Reverb.
	proc1 := newAPIClient(portStr)
	ctx1 := proc1.Context()
	now := time.Now().UTC()
	netID := strings.Repeat("cc", 32)
	if err := db.Table("networks").Insert(ctx1, db.Values{
		"id": netID, "name": "restart-net", "authority_node": "192.0.2.12:8443",
		"peers_count": 1, "region": "eu-central", "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}
	mkUser := func(handle string) (int64, string) {
		op, err := services.From(ctx1).Auth.CreateOperator(ctx1, domainauth.CreateOperatorInput{
			Handle: handle, Password: devPassword, Role: authz.RoleOwner, GrantNetworkID: netID,
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := services.From(ctx1).Auth.Login(ctx1, domainauth.LoginInput{
			NetworkID: netID, Handle: handle, Credential: devPassword, RemoteIP: "192.0.2.50",
		})
		if err != nil {
			t.Fatal(err)
		}
		return op.ID, "Bearer " + res.Token
	}

	opGrantID, tokGrant := mkUser("restart-grant")
	_, tokTTL := mkUser("restart-ttl")
	_, tokDelayed := mkUser("restart-delayed")
	_, tokCLI := mkUser("restart-cli")

	wsGrant := subscribePrivateNetwork(t, proc1, reverbAddr, prefix, tokGrant, netID)
	wsTTL := subscribePrivateNetwork(t, proc1, reverbAddr, prefix, tokTTL, netID)
	delayedBeforeRestart := authorizePrivateNetworkWithoutSubscribe(t, proc1, reverbAddr, prefix, tokDelayed, netID)
	wsCLI := subscribePrivateNetwork(t, proc1, reverbAddr, prefix, tokCLI, netID)

	// Simulate CLI operator:disable running while Reverb is temporarily hung,
	// confirming it neither blocks for 10s*N nor loses the revocation.
	hungLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hungLn.Close() })
	go func() {
		for {
			c, err := hungLn.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	_, hungPort, _ := net.SplitHostPort(hungLn.Addr().String())
	cliProc := newAPIClient(hungPort)
	start := time.Now()
	if _, err := services.From(cliProc.Context()).Auth.DisableOperator(cliProc.Context(), "restart-cli"); err != nil {
		t.Fatalf("CLI DisableOperator with hung Reverb: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("DisableOperator blocked too long (%v) on hung Reverb", elapsed)
	}

	// Process 2 starts fresh (empty memory) against the SAME DB and SAME Reverb.
	proc2 := newAPIClient(portStr)
	ctx2 := proc2.Context()

	// 1. Persisted CLI revocation is picked up and enforced by Process 2's sweep.
	if err := proc2.Tick(bootstrap.RealtimeSweepTickName); err != nil {
		t.Fatalf("proc2 sweep for CLI revocation: %v", err)
	}
	wsCLI.assertClosed(t, 3*time.Second)

	// 2. Grant removal after restart closes the pre-restart WebSocket.
	if _, err := db.Exec(ctx2, "delete from operator_network_grants where operator_id = ? and network_id = ?", opGrantID, netID); err != nil {
		t.Fatal(err)
	}
	if err := proc2.Tick(bootstrap.RealtimeSweepTickName); err != nil {
		t.Fatalf("proc2 sweep after grant removal: %v", err)
	}
	wsGrant.assertClosed(t, 3*time.Second)

	// 3. Logout on Process 2 + delayed pusher:subscribe from pre-restart grant
	//    still closes the WebSocket on the next sweep tick.
	proc2.WithHeader("Authorization", tokDelayed).Post(prefix+"/api/v1/auth/logout", nil).AssertStatus(http.StatusNoContent)
	wsDelayed := delayedBeforeRestart.completeSubscribe(t)
	if err := proc2.Tick(bootstrap.RealtimeSweepTickName); err != nil {
		t.Fatalf("proc2 sweep after delayed subscribe: %v", err)
	}
	wsDelayed.assertClosed(t, 3*time.Second)

	// 4. Max connection TTL expiry after restart closes the pre-restart WebSocket.
	proc2.Travel(31 * time.Minute)
	if err := proc2.Tick(bootstrap.RealtimeSweepTickName); err != nil {
		t.Fatalf("proc2 sweep after TTL expiry: %v", err)
	}
	wsTTL.assertClosed(t, 3*time.Second)
}
