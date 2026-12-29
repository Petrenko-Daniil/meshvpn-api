package broadcaster

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/broadcast"
	"go.laravel.com/config"

	"meshvpn.local/admin-api/internal/adapter/httpx"
	"meshvpn.local/admin-api/internal/domain/realtime"
)

// ReverbTerminator calls the Reverb HTTP API to close active WebSocket
// connections bound to a session's member ID.
type ReverbTerminator struct {
	AppID   string
	Key     string
	Secret  string
	URL     string
	Prefix  string
	Timeout time.Duration
	Client  *http.Client
}

// NewReverbTerminator builds a ReverbTerminator for conn, routing requests
// through any configured ACCESS_PATH_PREFIX and REVERB_SERVER_PATH while
// keeping the Pusher HMAC signature computed over the unprefixed API path.
func NewReverbTerminator(conn config.BroadcastConnection, accessPrefix, serverPath string) *ReverbTerminator {
	if conn.AppID == "" || conn.Key == "" || conn.Secret == "" || conn.URL == "" {
		return nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &ReverbTerminator{
		AppID:   conn.AppID,
		Key:     conn.Key,
		Secret:  conn.Secret,
		URL:     conn.URL,
		Prefix:  httpx.NormalizeSecretPrefix(accessPrefix) + httpx.NormalizeSecretPrefix(serverPath),
		Timeout: conn.Timeout,
		Client: &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// TerminateSession closes all Reverb WebSocket connections bound to sessionID.
func (t *ReverbTerminator) TerminateSession(ctx context.Context, sessionID int64) error {
	if t == nil || sessionID <= 0 {
		return nil
	}
	reverbConn := broadcast.Reverb{
		AppID:  t.AppID,
		Key:    t.Key,
		Secret: t.Secret,
		URL:    t.URL,
	}
	if err := reverbConn.Validate(); err != nil {
		return err
	}

	memberID := realtime.SessionMemberID(sessionID)
	signedPath := "/apps/" + t.AppID + "/users/" + memberID + "/terminate_connections"
	wirePath := t.Prefix + signedPath
	body := []byte("{}")
	query := signedReverbQuery(t.Key, t.Secret, http.MethodPost, signedPath, body, time.Now().Unix())
	endpoint := strings.TrimRight(t.URL, "/") + wirePath + "?" + query

	reqCtx, cancel := context.WithTimeout(ctx, cmp.Or(t.Timeout, 10*time.Second))
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("broadcaster: invalid terminate_connections URL: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	client := t.Client
	if client == nil {
		client = http.DefaultClient
	}
	res, err := client.Do(req)
	if err != nil {
		if urlErr, ok := errors.AsType[*url.Error](err); ok {
			err = urlErr.Err
		}
		return fmt.Errorf("broadcaster: terminate_connections failed: %w", err)
	}
	defer res.Body.Close()

	if res.StatusCode < 200 || res.StatusCode > 299 {
		snippet, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		return fmt.Errorf("broadcaster: Reverb refused terminate_connections with HTTP %d: %s", res.StatusCode, strings.TrimSpace(string(snippet)))
	}
	return nil
}

// AuthorizePrivateMember signs a private-channel subscription grant that binds
// the subscriber to memberID in channel_data so Reverb can later terminate the
// connection via POST /apps/{app}/users/{user}/terminate_connections without
// exposing presence rosters to other subscribers.
func AuthorizePrivateMember(conn config.BroadcastConnection, socket, channelName, memberID string) (broadcast.Grant, error) {
	if err := broadcast.ValidateSocket(socket); err != nil {
		return broadcast.Grant{}, err
	}
	if memberID == "" {
		return broadcast.Grant{}, errors.New("broadcaster: member ID is required")
	}
	reverbConn := broadcast.Reverb{
		AppID:  conn.AppID,
		Key:    conn.Key,
		Secret: conn.Secret,
		URL:    conn.URL,
	}
	if err := reverbConn.Validate(); err != nil {
		return broadcast.Grant{}, err
	}

	channelDataBytes, err := json.Marshal(struct {
		UserID string `json:"user_id"`
	}{UserID: memberID})
	if err != nil {
		return broadcast.Grant{}, err
	}
	channelData := string(channelDataBytes)
	sig := signHMACSHA256(conn.Secret, socket+":"+channelName+":"+channelData)
	return broadcast.Grant{
		Auth:        conn.Key + ":" + sig,
		ChannelData: channelData,
	}, nil
}

func signedReverbQuery(key, secret, method, path string, body []byte, timestamp int64) string {
	digest := md5.Sum(body) //nolint:gosec // required by Pusher/Reverb HTTP API signature specification
	query := "auth_key=" + url.QueryEscape(key) +
		"&auth_timestamp=" + strconv.FormatInt(timestamp, 10) +
		"&auth_version=1.0" +
		"&body_md5=" + hex.EncodeToString(digest[:])
	return query + "&auth_signature=" + signHMACSHA256(secret, method+"\n"+path+"\n"+query)
}

func signHMACSHA256(secret, payload string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}
