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

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	"meshvpn.local/admin-api/bootstrap"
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
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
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
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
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

func subscribePrivateNetwork(t *testing.T, apiClient *laraveltest.Client, reverbAddr, prefix, bearerToken, networkID string) *wsTestConn {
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

	subReq, err := json.Marshal(map[string]any{
		"event": "pusher:subscribe",
		"data": map[string]string{
			"channel":      channel,
			"auth":         grant.Auth,
			"channel_data": grant.ChannelData,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ws.sendText(t, subReq)
	subAck := ws.readTextJSON(t, 3*time.Second)
	if subAck["event"] != "pusher_internal:subscription_succeeded" || subAck["channel"] != channel {
		t.Fatalf("expected subscription_succeeded on %s, got %+v", channel, subAck)
	}
	return ws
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

	// 6. Exceeding REVERB_MAX_CONNECTION_TTL (30m) + sweep tick forces re-authorization.
	_, tokTTL, _ := createAndLogin("rt-ttl")
	wsTTL := subscribePrivateNetwork(t, client, reverbAddr, prefix, tokTTL, netID)
	client.Travel(31 * time.Minute)
	if err := client.Tick(bootstrap.RealtimeSweepTickName); err != nil {
		t.Fatalf("realtime sweep after max connection TTL: %v", err)
	}
	wsTTL.assertClosed(t, 3*time.Second)
}
