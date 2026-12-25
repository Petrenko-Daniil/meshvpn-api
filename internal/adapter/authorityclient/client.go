// Package authorityclient implements the MeshVPN v1 HTTPS/TLS 1.3 mTLS
// canonical CBOR client for authority endpoints SubmitOp, SyncDigest, and
// SyncOps (ADR-0031, spec/proto/authority/README.md).
//
// Every configured peer must carry a pinned Ed25519 SignKey and/or NodeID.
// Server certificate verification fails closed on any missing pin, wrong TLS
// version, non-Ed25519 leaf key, or pin mismatch.
package authorityclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	gosync "sync"
	"time"

	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/core/authurl"
	"meshvpn.local/core/creds"
	meshcrypto "meshvpn.local/core/crypto"
	"meshvpn.local/core/sync"
)

const (
	cborMediaType            = "application/cbor"
	defaultRequestTimeout    = 15 * time.Second
	defaultSyncOpsTimeout    = 30 * time.Second
	defaultHandshakeTimeout  = 10 * time.Second
	defaultIdleConnTimeout   = 90 * time.Second
	maxSubmitOpResponseSize  = 64 << 10
	maxHealthResponseSize    = 64 << 10
)

var (
	// ErrNoPeers indicates no enabled authority peers were configured.
	ErrNoPeers = errors.New("authorityclient: at least one authority peer is required")
	// ErrInvalidClientKey indicates a zero or malformed Ed25519 client key.
	ErrInvalidClientKey = errors.New("authorityclient: valid Ed25519 client key is required")
	// ErrInsecureScheme indicates a peer URL does not use https://.
	ErrInsecureScheme = errors.New("authorityclient: authority peer URL must use https")
	// ErrMissingPin indicates a peer has neither SignKey nor NodeID pinned.
	ErrMissingPin = errors.New("authorityclient: authority peer must pin sign_key or node_id")
	// ErrInvalidPin indicates a malformed hex SignKey or NodeID pin.
	ErrInvalidPin = errors.New("authorityclient: invalid authority peer pin")
	// ErrPinMismatch indicates the server TLS leaf key failed pin verification.
	ErrPinMismatch = errors.New("authorityclient: authority TLS pin mismatch")
	// ErrResponseTooLarge indicates an authority response exceeded the spec cap.
	ErrResponseTooLarge = errors.New("authorityclient: response exceeds maximum size")
	// ErrUnexpectedContentType indicates a non-CBOR authority response.
	ErrUnexpectedContentType = errors.New("authorityclient: expected application/cbor response")
	// ErrWrongNetwork indicates the authority returned a response for a different network.
	ErrWrongNetwork = errors.New("authorityclient: response network_id mismatch")
	// ErrUnauthenticatedHealth indicates GET /v1/health omitted mTLS metadata fields.
	ErrUnauthenticatedHealth = errors.New("authorityclient: health response omitted authenticated metadata")
)

// Peer configures one pinned authority endpoint.
type Peer struct {
	URL      string
	NodeID   string // 64 lowercase/uppercase hex chars of 32-byte node_id
	SignKey  string // 64 lowercase/uppercase hex chars of 32-byte Ed25519 public key
	Priority int    // lower values are tried first
}

// Config configures a Client.
type Config struct {
	ClientKey      meshcrypto.PrivateKey
	Peers          []Peer
	RequestTimeout time.Duration
	SyncOpsTimeout time.Duration
	Now            func() time.Time
	NowContext     func(context.Context) time.Time
	Rand           io.Reader
}

type pinnedPeer struct {
	baseURL       string
	redactedURL   string
	host          string
	derivedNodeID string
	hasNodeID     bool
	nodeID        [32]byte
	hasSignKey    bool
	signKey       [32]byte
	priority      int
	httpClient    *http.Client
}

// PeerHealth holds the result of GET /v1/health against a single pinned peer.
type PeerHealth struct {
	URL         string
	Host        string
	AuthorityID string
	Priority    int
	ObservedAt  time.Time
	Response    *sync.HealthResponse
	Err         error
}

// Client calls authority control-plane endpoints over TLS 1.3 mTLS with
// canonical CBOR payloads, pinned server verification, and ordered failover.
type Client struct {
	peers          []pinnedPeer
	requestTimeout time.Duration
	syncOpsTimeout time.Duration
	now            func() time.Time
	nowContext     func(context.Context) time.Time
	certNotAfter   time.Time
}

var _ controlplane.AuthorityClient = (*Client)(nil)

// New creates a new Client after validating the mTLS key and all peer pins.
func New(cfg Config) (*Client, error) {
	if len(cfg.Peers) == 0 {
		return nil, ErrNoPeers
	}
	seed := cfg.ClientKey.Seed()
	if len(seed) != meshcrypto.SeedSize {
		return nil, ErrInvalidClientKey
	}
	defer clear(seed)

	rng := cfg.Rand
	if rng == nil {
		rng = rand.Reader
	}
	nowFn := cfg.Now
	if nowFn == nil && cfg.NowContext != nil {
		nowFn = func() time.Time { return cfg.NowContext(context.Background()) }
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	cert, certNotAfter, err := buildEd25519LeafCert(seed, rng, nowFn().UTC())
	if err != nil {
		return nil, err
	}

	reqTimeout := cfg.RequestTimeout
	if reqTimeout <= 0 {
		reqTimeout = defaultRequestTimeout
	}
	opsTimeout := cfg.SyncOpsTimeout
	if opsTimeout <= 0 {
		opsTimeout = defaultSyncOpsTimeout
	}

	peers := make([]pinnedPeer, 0, len(cfg.Peers))
	for i, raw := range cfg.Peers {
		pp, err := compilePeer(raw, cert, reqTimeout, opsTimeout)
		if err != nil {
			return nil, fmt.Errorf("peer[%d]: %w", i, err)
		}
		peers = append(peers, pp)
	}
	slices.SortStableFunc(peers, func(a, b pinnedPeer) int {
		if a.priority < b.priority {
			return -1
		}
		if a.priority > b.priority {
			return 1
		}
		return 0
	})

	return &Client{
		peers:          peers,
		requestTimeout: reqTimeout,
		syncOpsTimeout: opsTimeout,
		now:            nowFn,
		nowContext:     cfg.NowContext,
		certNotAfter:   certNotAfter,
	}, nil
}

// CertNotAfter returns the UTC expiration timestamp of the client's self-signed mTLS leaf certificate.
func (c *Client) CertNotAfter() time.Time {
	if c == nil {
		return time.Time{}
	}
	return c.certNotAfter
}

func (c *Client) nowUTC(ctx context.Context) time.Time {
	if c != nil {
		if c.nowContext != nil {
			return c.nowContext(ctx).UTC()
		}
		if c.now != nil {
			return c.now().UTC()
		}
	}
	return time.Now().UTC()
}

// Close closes idle connections across all peer transports.
func (c *Client) Close() {
	if c == nil {
		return
	}
	for _, p := range c.peers {
		p.httpClient.CloseIdleConnections()
	}
}

// SubmitOp calls POST /v1/ops with failover across pinned peers using the
// exact same encoded request bytes on every attempt.
// A protocol-level SubmitRejected (HTTP 422 with a valid SubmitOpResponse) is
// returned as (resp, nil) and does not trigger failover when no earlier peer
// may have already received the request. If any request may have been sent
// without a definitive response, the returned error wraps
// controlplane.ErrAmbiguousSubmit.
func (c *Client) SubmitOp(ctx context.Context, req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
	if req == nil {
		return nil, sync.ErrBadOp
	}
	payload, err := req.Encode()
	if err != nil {
		return nil, err
	}
	if len(payload) > sync.MaxSubmitOpRequestBytes {
		return nil, sync.ErrPayloadTooLarge
	}

	var out *sync.SubmitOpResponse
	var maybeSent bool
	err = c.callWithFailover(ctx, sync.PathSubmitOp, payload, maxSubmitOpResponseSize, c.requestTimeout, func(status int, body []byte, priorAmbiguous bool) error {
		switch status {
		case sync.HTTPStatusOK:
			resp, err := sync.DecodeSubmitOpResponse(body)
			if err != nil {
				maybeSent = true
				return err
			}
			out = resp
			return nil
		case sync.HTTPStatusUnprocessableEntity:
			if resp, err := sync.DecodeSubmitOpResponse(body); err == nil && resp.Status == sync.SubmitRejected {
				if priorAmbiguous {
					maybeSent = true
					return fmt.Errorf("peer rejected op after an earlier peer attempt failed (%s)", resp.Reason)
				}
				out = resp
				return nil
			}
			return decodeErrorResponse(status, body, 0)
		default:
			if priorAmbiguous {
				maybeSent = true
			}
			return decodeErrorResponse(status, body, 0)
		}
	}, &maybeSent)
	if err != nil {
		if maybeSent {
			return nil, fmt.Errorf("%w: %w", controlplane.ErrAmbiguousSubmit, err)
		}
		return nil, err
	}
	return out, nil
}

// SyncDigest calls POST /v1/sync/digest with failover across pinned peers.
func (c *Client) SyncDigest(ctx context.Context, req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
	if req == nil {
		return nil, sync.ErrBadValue
	}
	payload, err := req.Encode()
	if err != nil {
		return nil, err
	}
	if len(payload) > sync.MaxSyncDigestRequestBytes {
		return nil, sync.ErrPayloadTooLarge
	}

	var out *sync.SyncDigestResponse
	err = c.callWithFailover(ctx, sync.PathSyncDigest, payload, sync.MaxSyncDigestResponseBytes, c.requestTimeout, func(status int, body []byte, _ bool) error {
		if status != sync.HTTPStatusOK {
			return decodeErrorResponse(status, body, 0)
		}
		resp, err := sync.DecodeSyncDigestResponse(body)
		if err != nil {
			return err
		}
		if !bytes.Equal(resp.NetworkID, req.NetworkID) {
			return ErrWrongNetwork
		}
		out = resp
		return nil
	}, nil)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SyncOps calls POST /v1/sync/ops with failover across pinned peers.
func (c *Client) SyncOps(ctx context.Context, req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
	if req == nil {
		return nil, sync.ErrBadValue
	}
	payload, err := req.Encode()
	if err != nil {
		return nil, err
	}
	if len(payload) > sync.MaxSyncOpsRequestBytes {
		return nil, sync.ErrPayloadTooLarge
	}

	var out *sync.SyncOpsResponse
	err = c.callWithFailover(ctx, sync.PathSyncOps, payload, sync.MaxSyncOpsResponseBytes, c.syncOpsTimeout, func(status int, body []byte, _ bool) error {
		if status != sync.HTTPStatusOK {
			return decodeErrorResponse(status, body, 0)
		}
		resp, err := sync.DecodeSyncOpsResponse(body)
		if err != nil {
			return err
		}
		if !bytes.Equal(resp.NetworkID, req.NetworkID) {
			return ErrWrongNetwork
		}
		out = resp
		return nil
	}, nil)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Health calls GET /v1/health with failover across pinned peers.
// When expectedNetworkID is 32 bytes, it rejects responses from another network.
func (c *Client) Health(ctx context.Context, expectedNetworkID []byte) (*sync.HealthResponse, error) {
	if len(expectedNetworkID) != 0 && len(expectedNetworkID) != 32 {
		return nil, sync.ErrBadLength
	}
	var out *sync.HealthResponse
	err := c.callMethodWithFailover(ctx, http.MethodGet, sync.PathHealth, nil, maxHealthResponseSize, c.requestTimeout, func(peer pinnedPeer, status int, body []byte, _ bool) error {
		resp, err := decodeAndVerifyHealth(peer, status, body, expectedNetworkID)
		if err != nil {
			return err
		}
		out = resp
		return nil
	}, nil)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// HealthAll queries GET /v1/health on every configured pinned peer over TLS 1.3 mTLS
// and returns one PeerHealth per peer in configured priority order.
// AuthorityID always comes from the configured pin (never from the unsigned response),
// and ObservedAt is recorded when that peer's response/error completes.
func (c *Client) HealthAll(ctx context.Context, expectedNetworkID []byte) []PeerHealth {
	if len(expectedNetworkID) != 0 && len(expectedNetworkID) != 32 {
		observedAt := c.nowUTC(ctx)
		out := make([]PeerHealth, len(c.peers))
		for i, peer := range c.peers {
			out[i] = PeerHealth{
				URL:         peer.redactedURL,
				Host:        peer.host,
				AuthorityID: peer.derivedNodeID,
				Priority:    peer.priority,
				ObservedAt:  observedAt,
				Err:         sync.ErrBadLength,
			}
		}
		return out
	}

	out := make([]PeerHealth, len(c.peers))
	var wg gosync.WaitGroup
	for i, peer := range c.peers {
		wg.Go(func() {
			res := PeerHealth{
				URL:         peer.redactedURL,
				Host:        peer.host,
				AuthorityID: peer.derivedNodeID,
				Priority:    peer.priority,
			}
			status, body, retryAfter, err := doCBOR(ctx, peer, http.MethodGet, sync.PathHealth, nil, maxHealthResponseSize, c.requestTimeout)
			res.ObservedAt = c.nowUTC(ctx)
			if err != nil {
				res.Err = err
				out[i] = res
				return
			}
			if status != sync.HTTPStatusOK {
				res.Err = decodeErrorResponse(status, body, retryAfter)
				out[i] = res
				return
			}
			resp, err := decodeAndVerifyHealth(peer, status, body, expectedNetworkID)
			if err != nil {
				res.Err = err
				out[i] = res
				return
			}
			res.Response = resp
			out[i] = res
		})
	}
	wg.Wait()
	return out
}

func decodeAndVerifyHealth(peer pinnedPeer, status int, body, expectedNetworkID []byte) (*sync.HealthResponse, error) {
	if status != sync.HTTPStatusOK {
		return nil, decodeErrorResponse(status, body, 0)
	}
	resp, err := sync.DecodeHealthResponse(body)
	if err != nil {
		return nil, err
	}
	if len(resp.NetworkID) != 32 || len(resp.AuthorityID) != 32 {
		return nil, ErrUnauthenticatedHealth
	}
	if len(resp.ChainHead) != 32 || len(resp.OpsDigest) != 32 {
		return nil, fmt.Errorf("%w: health chain_head and ops_digest must be 32 bytes", sync.ErrBadLength)
	}
	if len(expectedNetworkID) == 32 && !bytes.Equal(resp.NetworkID, expectedNetworkID) {
		return nil, ErrWrongNetwork
	}
	if peer.hasNodeID && subtle.ConstantTimeCompare(resp.AuthorityID, peer.nodeID[:]) != 1 {
		return nil, fmt.Errorf("%w: health authority_id mismatch", ErrPinMismatch)
	}
	return resp, nil
}

func (c *Client) callWithFailover(
	ctx context.Context,
	path string,
	payload []byte,
	maxRespBytes int,
	timeout time.Duration,
	handle func(status int, body []byte, priorAmbiguous bool) error,
	maybeSent *bool,
) error {
	return c.callMethodWithFailover(ctx, http.MethodPost, path, payload, maxRespBytes, timeout, func(_ pinnedPeer, status int, body []byte, priorAmbiguous bool) error {
		return handle(status, body, priorAmbiguous)
	}, maybeSent)
}

func (c *Client) callMethodWithFailover(
	ctx context.Context,
	method string,
	path string,
	payload []byte,
	maxRespBytes int,
	timeout time.Duration,
	handle func(peer pinnedPeer, status int, body []byte, priorAmbiguous bool) error,
	maybeSent *bool,
) error {
	var errs []error
	priorAmbiguous := false
	for _, peer := range c.peers {
		if err := ctx.Err(); err != nil {
			if maybeSent != nil && priorAmbiguous {
				*maybeSent = true
			}
			return err
		}
		status, body, retryAfter, err := doCBOR(ctx, peer, method, path, payload, maxRespBytes, timeout)
		if err != nil {
			if !errors.Is(err, ErrPinMismatch) {
				priorAmbiguous = true
				if maybeSent != nil {
					*maybeSent = true
				}
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			errs = append(errs, fmt.Errorf("%s: %w", peer.redactedURL, err))
			continue
		}
		if isRetryableStatus(status) {
			priorAmbiguous = true
			if maybeSent != nil {
				*maybeSent = true
			}
			errs = append(errs, fmt.Errorf("%s: %w", peer.redactedURL, decodeErrorResponse(status, body, retryAfter)))
			continue
		}
		if err := handle(peer, status, body, priorAmbiguous); err != nil {
			return err
		}
		return nil
	}
	return errors.Join(errs...)
}

func isRetryableStatus(status int) bool {
	return status == http.StatusTooManyRequests || status >= 500
}

func doCBOR(
	ctx context.Context,
	peer pinnedPeer,
	method string,
	path string,
	payload []byte,
	maxRespBytes int,
	timeout time.Duration,
) (int, []byte, int, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var bodyReader io.Reader
	if payload != nil {
		bodyReader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, peer.baseURL+path, bodyReader)
	if err != nil {
		return 0, nil, 0, redactURLError(err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", cborMediaType)
	}
	req.Header.Set("Accept", cborMediaType)

	resp, err := peer.httpClient.Do(req)
	if err != nil {
		return 0, nil, 0, redactURLError(err)
	}
	defer func() { _ = resp.Body.Close() }()

	ct := resp.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil || mediaType != cborMediaType {
		return 0, nil, 0, fmt.Errorf("%w: %q", ErrUnexpectedContentType, truncateForError(ct, 64))
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxRespBytes)+1))
	if err != nil {
		return 0, nil, 0, err
	}
	if len(body) > maxRespBytes {
		return 0, nil, 0, ErrResponseTooLarge
	}

	var retryAfter int
	if raw := strings.TrimSpace(resp.Header.Get("Retry-After")); raw != "" {
		if n, parseErr := strconv.Atoi(raw); parseErr == nil && n > 0 {
			retryAfter = n
		}
	}
	return resp.StatusCode, body, retryAfter, nil
}

func redactURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return &url.Error{
			Op:  ue.Op,
			URL: authurl.Redact(ue.URL),
			Err: ue.Err,
		}
	}
	return err
}

func decodeErrorResponse(status int, body []byte, retryAfter int) error {
	if er, err := sync.DecodeErrorResponse(body); err == nil {
		detail := er.Detail
		if detail == "" {
			detail = er.Message
		}
		return &sync.Error{
			Code:       er.Code,
			Detail:     detail,
			HTTPStatus: status,
			RetryAfter: retryAfter,
		}
	}
	return &sync.Error{
		Code:       sync.CodeUnavailable,
		Detail:     fmt.Sprintf("http %d", status),
		HTTPStatus: status,
		RetryAfter: retryAfter,
	}
}

func compilePeer(raw Peer, clientCert tls.Certificate, reqTimeout, opsTimeout time.Duration) (pinnedPeer, error) {
	u, err := url.Parse(strings.TrimSpace(raw.URL))
	if err != nil || u.Host == "" {
		return pinnedPeer{}, fmt.Errorf("%w: invalid authority peer URL", ErrInsecureScheme)
	}
	if u.Scheme != "https" {
		return pinnedPeer{}, fmt.Errorf("%w: got %q", ErrInsecureScheme, u.Scheme)
	}
	if u.User != nil {
		return pinnedPeer{}, fmt.Errorf("%w: authority peer URL must not include userinfo", ErrInsecureScheme)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return pinnedPeer{}, fmt.Errorf("%w: authority peer URL must not include query or fragment", ErrInsecureScheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return pinnedPeer{}, fmt.Errorf("%w: authority peer URL must include host", ErrInsecureScheme)
	}
	if raw.NodeID == "" && raw.SignKey == "" {
		return pinnedPeer{}, ErrMissingPin
	}

	pp := pinnedPeer{
		baseURL:     strings.TrimRight(u.String(), "/"),
		redactedURL: authurl.Redact(u.String()),
		host:        host,
		priority:    raw.Priority,
	}
	if raw.SignKey != "" {
		b, err := decodePin32(raw.SignKey)
		if err != nil {
			return pinnedPeer{}, fmt.Errorf("%w: sign_key: %w", ErrInvalidPin, err)
		}
		pp.hasSignKey = true
		pp.signKey = b
	}
	if raw.NodeID != "" {
		b, err := decodePin32(raw.NodeID)
		if err != nil {
			return pinnedPeer{}, fmt.Errorf("%w: node_id: %w", ErrInvalidPin, err)
		}
		pp.hasNodeID = true
		pp.nodeID = b
		pp.derivedNodeID = hex.EncodeToString(b[:])
	} else if pp.hasSignKey {
		nid, err := creds.NodeID(pp.signKey[:])
		if err != nil {
			return pinnedPeer{}, fmt.Errorf("%w: sign_key node_id: %w", ErrInvalidPin, err)
		}
		pp.derivedNodeID = hex.EncodeToString(nid)
	}

	tlsTimeout := min(reqTimeout, defaultHandshakeTimeout)
	respHeaderTimeout := max(reqTimeout, opsTimeout)
	pinCopy := pp
	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   tlsTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   tlsTimeout,
		ResponseHeaderTimeout: respHeaderTimeout,
		IdleConnTimeout:       defaultIdleConnTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		MaxIdleConns:          10,
		MaxIdleConnsPerHost:   4,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
			Certificates:       []tls.Certificate{clientCert},
			InsecureSkipVerify: true, //nolint:gosec // self-signed authority certs; verified fail-closed in VerifyConnection
			VerifyConnection: func(cs tls.ConnectionState) error {
				return verifyServerPin(cs, pinCopy)
			},
		},
	}
	pp.httpClient = &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return pp, nil
}

func verifyServerPin(cs tls.ConnectionState, peer pinnedPeer) error {
	if cs.Version != tls.VersionTLS13 || len(cs.PeerCertificates) == 0 {
		return fmt.Errorf("%w: server must negotiate TLS 1.3 and present a leaf certificate", ErrPinMismatch)
	}
	if !peer.hasSignKey && !peer.hasNodeID {
		return ErrMissingPin
	}
	edPub, ok := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok || len(edPub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: server certificate key must be Ed25519", ErrPinMismatch)
	}
	if peer.hasSignKey && subtle.ConstantTimeCompare(edPub, peer.signKey[:]) != 1 {
		return fmt.Errorf("%w: sign_key mismatch", ErrPinMismatch)
	}
	if peer.hasNodeID {
		nid, err := creds.NodeID(edPub)
		if err != nil || subtle.ConstantTimeCompare(nid, peer.nodeID[:]) != 1 {
			return fmt.Errorf("%w: node_id mismatch", ErrPinMismatch)
		}
	}
	return nil
}

func truncateForError(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func decodePin32(s string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return out, err
	}
	if len(b) != len(out) {
		return out, fmt.Errorf("got %d bytes, want 32", len(b))
	}
	copy(out[:], b)
	return out, nil
}

func buildEd25519LeafCert(seed []byte, rng io.Reader, now time.Time) (tls.Certificate, time.Time, error) {
	stdPriv := ed25519.NewKeyFromSeed(seed)
	var serialBuf [16]byte
	if _, err := io.ReadFull(rng, serialBuf[:]); err != nil {
		clear(stdPriv)
		return tls.Certificate{}, time.Time{}, fmt.Errorf("authorityclient: cert serial: %w", err)
	}
	serialBuf[0] &= 0x7f
	if serialBuf[0] == 0 {
		serialBuf[0] = 1
	}
	notAfter := now.Add(365 * 24 * time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(serialBuf[:]),
		Subject:      pkix.Name{CommonName: "meshvpn-admin"},
		NotBefore:    now.Add(-1 * time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rng, tmpl, tmpl, stdPriv.Public(), stdPriv)
	if err != nil {
		clear(stdPriv)
		return tls.Certificate{}, time.Time{}, fmt.Errorf("authorityclient: self-signed cert: %w", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  stdPriv,
	}, notAfter, nil
}
