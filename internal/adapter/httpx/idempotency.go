package httpx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"go.laravel.com/web"

	"meshvpn.local/admin-api/internal/domain"
)

const (
	// IdempotencyKeyHeader names the HTTP request header carrying a client-chosen
	// idempotency token for mutating POST requests.
	IdempotencyKeyHeader = "Idempotency-Key"
	// IdempotentReplayedHeader is set to "true" on replayed responses.
	IdempotentReplayedHeader = "Idempotent-Replayed"

	maxIdempotencyKeyLen  = 128
	defaultIdempotencyTTL = 24 * time.Hour
)

var (
	// ErrIdempotencyConflict indicates the same key was reused by the same actor
	// with a different request payload.
	ErrIdempotencyConflict = errors.New("idempotency key reused with a different request body")
	// ErrIdempotencyUnresolved indicates another request with the same key and
	// actor is executing or has an unresolved outcome.
	ErrIdempotencyUnresolved = errors.New("request with this idempotency key has an unresolved outcome")
)

// IdempotencyKey identifies a stored idempotent request scoped to actor, HTTP
// method, normalized path, and client-supplied key header.
type IdempotencyKey struct {
	ActorOperatorID int64
	Method          string
	Path            string
	Key             string
	RequestHash     string
	Now             time.Time
	ExpiresAt       time.Time
}

// StoredIdempotentResponse holds a completed 2xx response to replay for
// duplicate requests sharing the same IdempotencyKey and request hash.
type StoredIdempotentResponse struct {
	StatusCode  int
	ContentType string
	Body        []byte
}

// IdempotencyClaimResult is returned by IdempotencyStore.Claim.
type IdempotencyClaimResult struct {
	// Acquired is true when the caller owns execution and may record a completed response.
	Acquired bool
	ClaimID  int64
	// Replay is non-nil when a completed response is already stored for the key.
	Replay *StoredIdempotentResponse
}

// IdempotencyStore persists unresolved claims and completed responses for
// mutating POST endpoints using Idempotency-Key.
type IdempotencyStore interface {
	Claim(ctx context.Context, key IdempotencyKey) (IdempotencyClaimResult, error)
	Release(ctx context.Context, key IdempotencyKey, claimID int64) error
	Complete(ctx context.Context, key IdempotencyKey, resp StoredIdempotentResponse) error
}

// Idempotency enforces optional Idempotency-Key semantics on authenticated
// mutating POST routes:
//   - missing header: request proceeds normally without persistence
//   - same key + same actor + same body: replays stored 2xx response
//   - same key + same actor + different body: rejects with 409 conflict
//   - confirmed pre-mutation failure: releases this execution's claim
//   - unknown outcome, crash or panic: retains an unresolved claim
type Idempotency struct {
	resolveStore func(r *web.Request) IdempotencyStore
	now          func() time.Time
	ttl          time.Duration
}

// NewIdempotency constructs an Idempotency middleware using resolveStore.
func NewIdempotency(resolveStore func(r *web.Request) IdempotencyStore) Idempotency {
	return Idempotency{
		resolveStore: resolveStore,
		now:          func() time.Time { return time.Now().UTC() },
		ttl:          defaultIdempotencyTTL,
	}
}

type releaseMarkerKey struct{}
type releaseMarker struct{ response *web.Response }

// Handle enforces Idempotency-Key handling for the current request.
func (m Idempotency) Handle(r *web.Request, next web.Next) *web.Response {
	vals, present := r.Header[http.CanonicalHeaderKey(IdempotencyKeyHeader)]
	if !present {
		return next(r)
	}
	if len(vals) != 1 || !isValidIdempotencyKey(vals[0]) {
		return Error(r, &domain.ValidationError{
			Field:   IdempotencyKeyHeader,
			Message: "Idempotency-Key must be 1..128 printable ASCII characters without spaces",
		})
	}
	principal := Principal(r)
	if principal == nil {
		return Error(r, domain.ErrUnauthorized)
	}
	store := m.resolveStore(r)
	if store == nil {
		return Error(r, domain.ErrUnavailable)
	}

	reqHash, ok := readAndHashJSONBody(r)
	if !ok {
		return Error(r, &domain.ValidationError{Message: "Expected a single JSON object with unique, unambiguous keys within the body size limit."})
	}

	now := m.now()
	ttl := m.ttl
	if ttl <= 0 {
		ttl = defaultIdempotencyTTL
	}
	key := IdempotencyKey{
		ActorOperatorID: principal.Subject.OperatorID,
		Method:          r.Method,
		Path:            r.URL.Path,
		Key:             vals[0],
		RequestHash:     reqHash,
		Now:             now,
		ExpiresAt:       now.Add(ttl),
	}

	claim, err := store.Claim(r, key)
	if err != nil {
		switch {
		case errors.Is(err, ErrIdempotencyConflict):
			return JSON(http.StatusConflict, APIError{
				Code:    "conflict",
				Message: "Idempotency-Key was already used with a different request body.",
			})
		case errors.Is(err, ErrIdempotencyUnresolved):
			return JSON(http.StatusConflict, APIError{
				Code:    "conflict",
				Message: "This request is still running or its outcome is unknown. Check the original operation before retrying with another key.",
			})
		default:
			return Error(r, err)
		}
	}
	if !claim.Acquired {
		if claim.Replay == nil {
			return Error(r, domain.ErrUnavailable)
		}
		return buildReplayResponse(claim.Replay)
	}

	// A timeout, failed projection, audit error or panic can follow a
	// successful mutation. HTTP status cannot prove that a retry is safe.
	var marker releaseMarker
	res := next(r.WithContext(context.WithValue(r.Context(), releaseMarkerKey{}, &marker)))
	if res == nil {
		return nil
	}
	if marker.response == res {
		if err := store.Release(context.WithoutCancel(r), key, claim.ClaimID); err != nil {
			slog.ErrorContext(r, "Idempotency claim release failed", "operator_id", key.ActorOperatorID)
			res.WithHeader("Idempotency-Status", "unresolved")
		}
		return res
	}
	status := res.Status
	if status == 0 {
		status = http.StatusOK
	}
	if status >= 200 && status < 300 && res.Cause() == nil {
		bodyCopy := bytes.Clone(res.Body)
		if bodyCopy == nil {
			bodyCopy = []byte{}
		}
		ct := ""
		if res.Header != nil {
			ct = res.Header.Get("Content-Type")
		}
		if err := store.Complete(context.WithoutCancel(r), key, StoredIdempotentResponse{
			StatusCode:  status,
			ContentType: ct,
			Body:        bodyCopy,
		}); err != nil {
			// Preserve a successful response and avoid logging the key,
			// response, or database error (which can include SQL parameters).
			slog.ErrorContext(r, "Idempotency response persistence failed", "operator_id", key.ActorOperatorID)
			if res.Header == nil {
				res.Header = make(http.Header)
			}
			res.Header.Set("Idempotency-Status", "unresolved")
		}
	}
	return res
}

func isValidIdempotencyKey(s string) bool {
	if len(s) == 0 || len(s) > maxIdempotencyKeyLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if c < 0x21 || c > 0x7E {
			return false
		}
	}
	return true
}

func readAndHashJSONBody(r *web.Request) (string, bool) {
	if r.Body == nil {
		return "", false
	}
	body := r.Body
	defer func() { _ = body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(body, maxJSONBodyBytes+1))
	if err != nil || len(raw) > maxJSONBodyBytes || !utf8.Valid(raw) {
		return "", false
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	value, err := readUniqueJSON(dec, 0)
	if err != nil {
		return "", false
	}
	if _, ok := value.(map[string]any); !ok {
		return "", false
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", false
	}
	canon, err := json.Marshal(value)
	if err != nil {
		return "", false
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), true
}

// Read keys before decoding into a map can discard duplicates. The three
// request schemas use ASCII field names. Disallow Unicode aliases that
// encoding/json would fold onto an ASCII struct field.
func readUniqueJSON(dec *json.Decoder, depth int) (any, error) {
	if depth > 64 {
		return nil, domain.ErrConflict
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch tok {
	case json.Delim('{'):
		obj := make(map[string]any)
		seen := make(map[string]bool)
		for dec.More() {
			t, err := dec.Token()
			name, ok := t.(string)
			if err != nil || !ok || len(name) != utf8.RuneCountInString(name) {
				return nil, domain.ErrConflict
			}
			folded := strings.ToLower(name)
			if seen[folded] {
				return nil, domain.ErrConflict
			}
			seen[folded] = true
			obj[name], err = readUniqueJSON(dec, depth+1)
			if err != nil {
				return nil, err
			}
		}
		_, err = dec.Token()
		return obj, err
	case json.Delim('['):
		arr := []any{}
		for dec.More() {
			v, err := readUniqueJSON(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		_, err = dec.Token()
		return arr, err
	default:
		return tok, nil
	}
}

func buildReplayResponse(replay *StoredIdempotentResponse) *web.Response {
	h := http.Header{}
	if replay.ContentType != "" {
		h.Set("Content-Type", replay.ContentType)
	}
	h.Set(IdempotentReplayedHeader, "true")
	status := replay.StatusCode
	if status == 0 {
		status = http.StatusOK
	}
	var body []byte
	if status != http.StatusNoContent {
		body = bytes.Clone(replay.Body)
	}
	return &web.Response{
		Status: status,
		Header: h,
		Body:   body,
	}
}
