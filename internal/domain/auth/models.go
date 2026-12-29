// Package auth implements operator authentication, sessions, and account creation.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"time"

	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/fleet"
)

// Operator is an admin console operator account stored in the admin database.
type Operator struct {
	ID           int64
	Handle       string
	Role         authz.Role
	PasswordHash string
	DisabledAt   *time.Time
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// Session is a hashed bearer token session in operator_sessions.
type Session struct {
	ID         int64
	OperatorID int64
	NetworkID  string
	TokenHash  string
	ExpiresAt  time.Time
	RevokedAt  *time.Time
	LastUsedAt *time.Time
	CreatedIP  *string
	CreatedAt  time.Time
}

// Device is a known browser of an operator, proven by a long-lived random
// cookie. Only the hash of the cookie value is stored.
type Device struct {
	ID         int64
	OperatorID int64
	TokenHash  string
	ExpiresAt  time.Time
	RevokedAt  *time.Time
	LastUsedAt *time.Time
	CreatedIP  *string
	CreatedAt  time.Time
}

// RealtimeLease is a persisted Reverb private-channel subscription lease
// bound to one (session_id, network_id, socket_id) triple.
type RealtimeLease struct {
	ID           int64
	SessionID    int64
	OperatorID   int64
	NetworkID    string
	SocketID     string
	MemberID     string
	AuthorizedAt time.Time
	ExpiresAt    time.Time
	RevokedAt    *time.Time
	RetainUntil  *time.Time
}

// ChangePasswordInput carries the parameters of Service.ChangePassword.
type ChangePasswordInput struct {
	OperatorID int64
	Current    string
	New        string
	RemoteIP   string
}

// Principal is the authenticated operator and active session attached to a request.
type Principal struct {
	SessionID int64
	NetworkID string
	ExpiresAt time.Time
	Subject   authz.Subject
}

// OperatorSummary is the public JSON view of an operator in session responses.
type OperatorSummary struct {
	Handle string     `json:"handle"`
	Role   authz.Role `json:"role"`
}

// LoginInput carries credentials for POST /auth/login.
type LoginInput struct {
	NetworkID  string
	Handle     string
	Credential string
	RemoteIP   string
	// DeviceToken is the raw device cookie value presented by the browser, if any.
	DeviceToken string
}

// LoginResult matches AuthSession returned once on POST /auth/login.
type LoginResult struct {
	Token     string          `json:"token"`
	ExpiresAt int64           `json:"expiresAt"`
	Operator  OperatorSummary `json:"operator"`
	Network   fleet.Network   `json:"network"`

	// DeviceToken is set only when a new device cookie must be issued. It is
	// never serialized into the JSON body; the transport layer sets a cookie.
	DeviceToken     string    `json:"-"`
	DeviceExpiresAt time.Time `json:"-"`
}

// SessionView is returned by GET /auth/session. It intentionally omits the
// bearer token because tokens are stored only as hashes.
type SessionView struct {
	ExpiresAt int64           `json:"expiresAt"`
	Operator  OperatorSummary `json:"operator"`
	Network   fleet.Network   `json:"network"`
}

// SessionSummary is one entry of GET /api/v1/auth/sessions. It describes an
// active operator session and deliberately carries no token or token hash.
type SessionSummary struct {
	ID         int64   `json:"id"`
	OperatorID int64   `json:"operatorId"`
	NetworkID  string  `json:"networkId"`
	CreatedAt  int64   `json:"createdAt"`
	ExpiresAt  int64   `json:"expiresAt"`
	LastUsedAt *int64  `json:"lastUsedAt"`
	CreatedIP  *string `json:"createdIp"`
	Current    bool    `json:"current"`
}

// CreateOperatorInput describes parameters for creating an operator from CLI.
type CreateOperatorInput struct {
	Handle         string
	Role           authz.Role
	Password       string
	GrantNetworkID string
	ActorHandle    string
}

// HashToken returns the SHA-256 hex digest of a raw bearer token.
func HashToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

// GenerateOpaqueToken generates a cryptographically random 256-bit bearer token.
func GenerateOpaqueToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

const (
	tokenPurposeSession = "session"
	tokenPurposeDevice  = "device"
	tokenMACTagBytes    = 16
	tokenMACTagChars    = 22 // base64.RawURLEncoding.EncodedLen(16)
)

// DeriveTokenMACKey derives a 32-byte domain-separated HMAC key from secret
// (such as APP_KEY). Returns nil when secret is empty.
func DeriveTokenMACKey(secret string) []byte {
	if secret == "" {
		return nil
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("meshvpn-admin-api:token-mac-v1"))
	return mac.Sum(nil)
}

func signToken(key []byte, purpose, payload string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(purpose))
	mac.Write([]byte{':'})
	mac.Write([]byte(payload))
	tag := mac.Sum(nil)[:tokenMACTagBytes]
	return payload + "." + base64.RawURLEncoding.EncodeToString(tag)
}

func verifyToken(keys [][]byte, purpose, raw string) bool {
	payload, sig, ok := strings.Cut(raw, ".")
	if !ok || len(payload) != base64.RawURLEncoding.EncodedLen(32) || len(sig) != tokenMACTagChars {
		return false
	}
	// The database and rate limits key on the exact token text. Reject
	// alternate base64 spellings of the same tag before any store lookup.
	gotTag, err := base64.RawURLEncoding.Strict().DecodeString(sig)
	if err != nil || len(gotTag) != tokenMACTagBytes {
		return false
	}
	for _, key := range keys {
		if len(key) == 0 {
			continue
		}
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(purpose))
		mac.Write([]byte{':'})
		mac.Write([]byte(payload))
		if hmac.Equal(gotTag, mac.Sum(nil)[:tokenMACTagBytes]) {
			return true
		}
	}
	return false
}
