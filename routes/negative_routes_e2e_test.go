package routes_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	"meshvpn.local/admin-api/bootstrap"
	"meshvpn.local/admin-api/internal/adapter/dbstore"
	"meshvpn.local/admin-api/internal/domain"
	domainauth "meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/fleet"
	"meshvpn.local/admin-api/internal/domain/seats"
	"meshvpn.local/admin-api/internal/domain/users"
	"meshvpn.local/admin-api/services"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

// Fixed identifiers for the negative-path fixture. They are syntactically valid
// (lowercase hex of the documented lengths) but never exist unless seeded below.
const (
	negUnknownNetwork  = "ff"
	negUnknownResource = "cccccccccccccccccccccccccccccccc" // 16 bytes
	negUnknownServer   = "abababababababababababababababababababababababababababababababab"
	negUnknownSeat     = "dededededededededededededededededededededededededededededededede"
	negUnknownUser     = "abababababababababababababababab" // 16 bytes
	negUnknownDevice   = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd" // 16 bytes
)

// stubSubmitter stands in for the delegated res:lease signer. Negative requests
// must be rejected before any oplog is signed or submitted, so any call here is
// a defect and is counted.
type stubSubmitter struct{ calls *atomic.Int64 }

func (s stubSubmitter) SubmitSeatLeasePut(context.Context, controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	s.calls.Add(1)
	return nil, oplog.Hash{}, errors.New("negative test reached submit")
}

func (s stubSubmitter) SubmitSeatLeaseTombstone(context.Context, controlplane.SeatLeaseTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
	s.calls.Add(1)
	return nil, oplog.Hash{}, errors.New("negative test reached submit")
}

type stubUsersSubmitter struct{ calls *atomic.Int64 }

func (s stubUsersSubmitter) KeyID() chain.KeyID { return chain.KeyID{} }
func (s stubUsersSubmitter) KeyDef() chain.KeyDef {
	return chain.KeyDef{Role: chain.RoleAdmin, Scopes: []string{"users:write"}}
}
func (s stubUsersSubmitter) SubmitUserPut(context.Context, controlplane.UserPut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	s.calls.Add(1)
	return nil, oplog.Hash{}, errors.New("negative test reached user submit")
}
func (s stubUsersSubmitter) SubmitUserTombstone(context.Context, controlplane.UserTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
	s.calls.Add(1)
	return nil, oplog.Hash{}, errors.New("negative test reached user tombstone")
}
func (s stubUsersSubmitter) SubmitDevicePut(context.Context, controlplane.DevicePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	s.calls.Add(1)
	return nil, oplog.Hash{}, errors.New("negative test reached device submit")
}
func (s stubUsersSubmitter) SubmitDeviceTombstone(context.Context, controlplane.DeviceTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
	s.calls.Add(1)
	return nil, oplog.Hash{}, errors.New("negative test reached device tombstone")
}
func (s stubUsersSubmitter) SubmitDeviceRevoke(context.Context, controlplane.DeviceRevoke) (*sync.SubmitOpResponse, oplog.Hash, error) {
	s.calls.Add(1)
	return nil, oplog.Hash{}, errors.New("negative test reached device revoke")
}
func (s stubUsersSubmitter) SyncOplog(context.Context) (*controlplane.OplogSnapshot, error) {
	return nil, errors.New("negative test reached oplog sync")
}

type negFixture struct {
	client  *laraveltest.Client
	netA    string
	netB    string
	resA    string
	resB    string
	seatA   string
	userA   string
	userB   string
	devA    string
	devB    string
	tokenA  string // "Bearer <token>" for operator granted network A only
	tokenB  string // "Bearer <token>" for operator granted network B only
	submits *atomic.Int64
}

type negOptions struct {
	// policy replaces the default authorization policy (wrong-role scenarios).
	policy *authz.Policy
	// signerDown makes the seat submitter resolver unavailable.
	signerDown bool
}

func newNegFixture(t *testing.T, o negOptions) *negFixture {
	t.Helper()
	f := &negFixture{
		netA:    strings.Repeat("aa", 32),
		netB:    strings.Repeat("bb", 32),
		resA:    strings.Repeat("c1", 16),
		resB:    strings.Repeat("c2", 16),
		seatA:   strings.Repeat("d1", 32),
		userA:   strings.Repeat("a1", 16),
		userB:   strings.Repeat("b1", 16),
		devA:    strings.Repeat("a2", 16),
		devB:    strings.Repeat("b2", 16),
		submits: new(atomic.Int64),
	}

	opts, _ := bootstrap.BuildOptions()
	opts.Services = laravel.BuildServices(func(e *config.Env, app *laravel.App) services.Services {
		svcs := services.New(e, app)
		pol := svcs.Policy
		if o.policy != nil {
			pol = o.policy
			svcs.Policy = pol
			svcs.Fleet = fleet.NewService(dbstore.FleetStore{}, pol)
			svcs.Auth = newAuthServiceWithPolicy(pol)
		}
		resolver := func(context.Context, string) (seats.Submitter, error) {
			if o.signerDown {
				return nil, domain.ErrUnavailable
			}
			return stubSubmitter{calls: f.submits}, nil
		}
		usersResolver := func(context.Context, string) (users.Submitter, error) {
			if o.signerDown {
				return nil, domain.ErrUnavailable
			}
			return stubUsersSubmitter{calls: f.submits}, nil
		}
		svcs.Seats = seats.NewService(dbstore.SeatsStore{}, dbstore.AuthStore{}, resolver, pol, nil)
		svcs.Users = users.NewService(dbstore.UsersStore{}, dbstore.AuthStore{}, usersResolver, pol, nil, nil)
		return svcs
	})

	f.client = laraveltest.New(t, opts, laraveltest.Env(map[string]string{
		"APP_ENV":                             "testing",
		"DATABASE_URL":                        "sqlite::memory:",
		"CACHE_STORE":                         "memory",
		"QUEUE_CONNECTION":                    "sync",
		"BROADCAST_CONNECTION":                "discard",
		"OTEL_SDK_DISABLED":                   "true",
		"LOGIN_RATE_LIMIT_ACCOUNT_PER_MINUTE": "100000",
		"LOGIN_RATE_LIMIT_IP_PER_MINUTE":      "100000",
	}), laraveltest.RefreshDatabase)

	ctx := f.client.Context()
	now := time.Now().UTC()
	for _, n := range []struct{ id, name string }{{f.netA, "neg-net-a"}, {f.netB, "neg-net-b"}} {
		if _, err := db.Table("networks").InsertGetID(ctx, db.Values{
			"id":             n.id,
			"name":           n.name,
			"authority_node": "192.0.2.10:8443",
			"peers_count":    1,
			"region":         "eu-central",
			"created_at":     now,
			"updated_at":     now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range []struct{ net, id string }{{f.netA, f.resA}, {f.netB, f.resB}} {
		if _, err := db.Table("resources").InsertGetID(ctx, db.Values{
			"network_id":    r.net,
			"resource_id":   r.id,
			"label":         "neg-" + r.id[:4],
			"provider":      "example-provider",
			"kind":          "ext_sub",
			"delivery":      "gateway",
			"capacity_mode": "fixed",
			"capacity":      4,
			"source_gen":    0,
			"status":        "active",
			"tags_json":     "[]",
			"updated_at_ms": now.UnixMilli(),
			"created_at":    now,
			"updated_at":    now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// One active node-held seat on resource A, so revoke paths have a real target.
	if _, err := db.Table("seat_leases").InsertGetID(ctx, db.Values{
		"network_id":    f.netA,
		"resource_id":   f.resA,
		"seat_id":       f.seatA,
		"seat_idx":      0,
		"lease_epoch":   1,
		"holder_kind":   "node",
		"holder_id":     strings.Repeat("ee", 32),
		"state":         "active",
		"source_gen":    0,
		"op_hash":       "",
		"updated_at_ms": now.UnixMilli(),
		"created_at":    now,
		"updated_at":    now,
	}); err != nil {
		t.Fatal(err)
	}
	// Seed one user and one device per network so user/device negative paths have real targets.
	for _, u := range []struct{ net, uid, did string }{
		{f.netA, f.userA, f.devA},
		{f.netB, f.userB, f.devB},
	} {
		if _, err := db.Table("users").InsertGetID(ctx, db.Values{
			"network_id":     u.net,
			"user_id":        u.uid,
			"display_name":   "neg-" + u.uid[:4],
			"status":         "active",
			"cred_gen":       0,
			"groups_json":    "[]",
			"tags_json":      "[]",
			"revoked":        false,
			"creator_key":    "",
			"id_nonce":       "",
			"create_op_hash": "",
			"op_hash":        "",
			"updated_at_ms":  now.UnixMilli(),
			"created_at":     now,
			"updated_at":     now,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Table("devices").InsertGetID(ctx, db.Values{
			"network_id":    u.net,
			"device_id":     u.did,
			"user_id":       u.uid,
			"kind":          "linux",
			"label":         "neg-dev",
			"box_key":       strings.Repeat("55", 32),
			"slot":          0,
			"slot_gen":      0,
			"manual":        false,
			"revoked":       false,
			"creator_key":   "",
			"id_nonce":      "",
			"op_hash":       "",
			"updated_at_ms": now.UnixMilli(),
			"created_at":    now,
			"updated_at":    now,
		}); err != nil {
			t.Fatal(err)
		}
	}

	auth := services.From(ctx).Auth
	for _, op := range []struct {
		handle, grant string
		dst           *string
	}{
		{"neg-owner-a", f.netA, &f.tokenA},
		{"neg-owner-b", f.netB, &f.tokenB},
	} {
		if _, err := auth.CreateOperator(ctx, domainauth.CreateOperatorInput{
			Handle:         op.handle,
			Password:       "fake-test-password-123",
			Role:           authz.RoleOwner,
			GrantNetworkID: op.grant,
		}); err != nil {
			t.Fatal(err)
		}
		res, err := auth.Login(ctx, domainauth.LoginInput{
			NetworkID:  op.grant,
			Handle:     op.handle,
			Credential: "fake-test-password-123",
			RemoteIP:   "192.0.2.5",
		})
		if err != nil {
			t.Fatal(err)
		}
		*op.dst = "Bearer " + res.Token
	}
	return f
}

type negCase struct {
	name   string
	method string
	path   string
	auth   string // full Authorization header value; "" sends none
	ctype  string
	body   []byte
	want   int
	code   string // expected ApiError.code; "" skips the check
}

func (f *negFixture) run(t *testing.T, c negCase) {
	t.Helper()
	cl := f.client
	if c.auth != "" {
		cl = cl.WithHeader("Authorization", c.auth)
	}
	var body string
	switch c.method {
	case http.MethodGet:
		body = cl.Get(c.path).AssertStatus(c.want).Body
	case http.MethodDelete:
		if len(c.body) > 0 || c.ctype != "" {
			req := httptest.NewRequest(http.MethodDelete, c.path, bytes.NewReader(c.body))
			if c.ctype != "" {
				req.Header.Set("Content-Type", c.ctype)
			}
			body = cl.Do(req).AssertStatus(c.want).Body
		} else {
			body = cl.Delete(c.path).AssertStatus(c.want).Body
		}
	case http.MethodPost:
		body = cl.PostBody(c.path, c.ctype, c.body).AssertStatus(c.want).Body
	case http.MethodPatch:
		body = cl.PatchBody(c.path, c.ctype, c.body).AssertStatus(c.want).Body
	default:
		t.Fatalf("unsupported method %s", c.method)
	}
	if c.code == "" {
		return
	}
	var got struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("response is not an ApiError JSON (%q): %v", body, err)
	}
	if got.Code != c.code {
		t.Fatalf("code = %q, want %q (body %s)", got.Code, c.code, body)
	}
}

const jsonCType = "application/json"

// Seat requests share one shape; bodies are built per case.
func seatBody(extra string) []byte {
	return []byte(`{"seatIdx":0,"holderKind":"node","holderId":"` + strings.Repeat("ee", 32) + `"` + extra + `}`)
}

func oversizedBody() []byte {
	return []byte(`{"seatIdx":0,"pad":"` + strings.Repeat("x", 70<<10) + `"}`)
}

// TestNegativeRoutesNoAuthWrongRoleAndForeignTenant covers every registered
// route with unauthenticated, malformed-token, wrong-role and cross-network
// requests. Every case must be rejected before any seat is submitted.
func TestNegativeRoutesNoAuthWrongRoleAndForeignTenant(t *testing.T) {
	f := newNegFixture(t, negOptions{})

	cases := []negCase{
		// POST /auth/login: input validation and credential failures.
		{name: "login malformed json", method: http.MethodPost, path: "/api/v1/auth/login", ctype: jsonCType, body: []byte(`{"networkId":`), want: 400, code: "bad_request"},
		{name: "login empty body", method: http.MethodPost, path: "/api/v1/auth/login", ctype: jsonCType, body: nil, want: 422, code: "validation_error"},
		{name: "login unknown field", method: http.MethodPost, path: "/api/v1/auth/login", ctype: jsonCType, body: []byte(`{"networkId":"` + f.netA + `","handle":"neg-owner-a","credential":"x","role":"owner"}`), want: 422, code: "validation_error"},
		{name: "login trailing data", method: http.MethodPost, path: "/api/v1/auth/login", ctype: jsonCType, body: []byte(`{} {}`), want: 400, code: "bad_request"},
		{name: "login oversized body", method: http.MethodPost, path: "/api/v1/auth/login", ctype: jsonCType, body: oversizedBody(), want: 422, code: "validation_error"},
		{name: "login missing handle", method: http.MethodPost, path: "/api/v1/auth/login", ctype: jsonCType, body: []byte(`{"networkId":"` + f.netA + `","credential":"fake-test-password-123"}`), want: 422, code: "validation_error"},
		{name: "login credential too long", method: http.MethodPost, path: "/api/v1/auth/login", ctype: jsonCType, body: []byte(`{"networkId":"` + f.netA + `","handle":"neg-owner-a","credential":"` + strings.Repeat("p", 73) + `"}`), want: 422, code: "validation_error"},
		{name: "login wrong credential", method: http.MethodPost, path: "/api/v1/auth/login", ctype: jsonCType, body: []byte(`{"networkId":"` + f.netA + `","handle":"neg-owner-a","credential":"wrong-password-000"}`), want: 401, code: "invalid_credentials"},
		{name: "login unknown operator", method: http.MethodPost, path: "/api/v1/auth/login", ctype: jsonCType, body: []byte(`{"networkId":"` + f.netA + `","handle":"nobody","credential":"fake-test-password-123"}`), want: 401, code: "invalid_credentials"},
		{name: "login operator on ungranted network", method: http.MethodPost, path: "/api/v1/auth/login", ctype: jsonCType, body: []byte(`{"networkId":"` + f.netA + `","handle":"neg-owner-b","credential":"fake-test-password-123"}`), want: 401, code: "invalid_credentials"},
		{name: "login unknown network", method: http.MethodPost, path: "/api/v1/auth/login", ctype: jsonCType, body: []byte(`{"networkId":"` + negUnknownNetwork + `","handle":"neg-owner-a","credential":"fake-test-password-123"}`), want: 401, code: "invalid_credentials"},

		// POST /auth/logout, GET /auth/session: authentication.
		{name: "logout no auth", method: http.MethodPost, path: "/api/v1/auth/logout", want: 401, code: "unauthorized"},
		{name: "logout malformed bearer", method: http.MethodPost, path: "/api/v1/auth/logout", auth: "Bearer not-a-token", want: 401, code: "unauthorized"},
		{name: "logout non-bearer scheme", method: http.MethodPost, path: "/api/v1/auth/logout", auth: "Basic Zm9vOmJhcg==", want: 401, code: "unauthorized"},
		{name: "session no auth", method: http.MethodGet, path: "/api/v1/auth/session", want: 401, code: "unauthorized"},
		{name: "session malformed bearer", method: http.MethodGet, path: "/api/v1/auth/session", auth: "Bearer ", want: 401, code: "unauthorized"},

		// GET /networks.
		{name: "networks no auth", method: http.MethodGet, path: "/api/v1/networks", want: 401, code: "unauthorized"},
		{name: "networks bogus token", method: http.MethodGet, path: "/api/v1/networks", auth: "Bearer 0000000000000000000000000000000000000000000000000000000000000000", want: 401, code: "unauthorized"},

		// GET /networks/{networkId}/servers and /servers/{serverId}.
		{name: "servers no auth", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/servers", want: 401, code: "unauthorized"},
		{name: "servers foreign network", method: http.MethodGet, path: "/api/v1/networks/" + f.netB + "/servers", auth: f.tokenA, want: 404, code: "not_found"},
		{name: "servers unknown network", method: http.MethodGet, path: "/api/v1/networks/" + negUnknownNetwork + "/servers", auth: f.tokenA, want: 404, code: "not_found"},
		{name: "servers oversized network id", method: http.MethodGet, path: "/api/v1/networks/" + strings.Repeat("a", 5000) + "/servers", auth: f.tokenA, want: 404, code: "not_found"},
		{name: "server show no auth", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/servers/" + negUnknownServer, want: 401, code: "unauthorized"},
		{name: "server show unknown id", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/servers/" + negUnknownServer, auth: f.tokenA, want: 404, code: "not_found"},
		{name: "server show malformed id", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/servers/..%2Fetc", auth: f.tokenA, want: 404, code: "not_found"},
		{name: "server show foreign network", method: http.MethodGet, path: "/api/v1/networks/" + f.netB + "/servers/" + negUnknownServer, auth: f.tokenA, want: 404, code: "not_found"},
		{name: "fleet summary no auth", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/fleet/summary", want: 401, code: "unauthorized"},
		{name: "fleet summary foreign network", method: http.MethodGet, path: "/api/v1/networks/" + f.netB + "/fleet/summary", auth: f.tokenA, want: 404, code: "not_found"},
		{name: "fleet summary unknown network", method: http.MethodGet, path: "/api/v1/networks/" + negUnknownNetwork + "/fleet/summary", auth: f.tokenA, want: 404, code: "not_found"},

		// GET /networks/{networkId}/resources and seats.
		{name: "resources no auth", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/resources", want: 401, code: "unauthorized"},
		{name: "resources foreign network", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/resources", auth: f.tokenB, want: 404, code: "not_found"},
		{name: "seats no auth", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats", want: 401, code: "unauthorized"},
		{name: "seats foreign network", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats", auth: f.tokenB, want: 404, code: "not_found"},
		{name: "seats unknown resource", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/resources/" + negUnknownResource + "/seats", auth: f.tokenA, want: 404, code: "not_found"},
		{name: "seats malformed resource id", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/resources/NOT-HEX/seats", auth: f.tokenA, want: 422, code: "validation_error"},
		{name: "seats resource of other network", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resB + "/seats", auth: f.tokenA, want: 404, code: "not_found"},

		// POST /networks/{networkId}/resources/{resourceId}/seats.
		{name: "seat create no auth", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats", ctype: jsonCType, body: seatBody(""), want: 401, code: "unauthorized"},
		{name: "seat create oversized body", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats", auth: f.tokenA, ctype: jsonCType, body: oversizedBody(), want: 422, code: "validation_error"},
		{name: "seat create malformed json", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats", auth: f.tokenA, ctype: jsonCType, body: []byte(`{"seatIdx":`), want: 400, code: "bad_request"},
		{name: "seat create unknown field", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats", auth: f.tokenA, ctype: jsonCType, body: seatBody(`,"force":true`), want: 422, code: "validation_error"},
		{name: "seat create seatIdx out of range", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats", auth: f.tokenA, ctype: jsonCType, body: []byte(`{"seatIdx":65535,"holderKind":"node","holderId":"` + strings.Repeat("ee", 32) + `"}`), want: 422, code: "validation_error"},
		{name: "seat create bad holder kind", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats", auth: f.tokenA, ctype: jsonCType, body: []byte(`{"seatIdx":0,"holderKind":"root","holderId":"` + strings.Repeat("ee", 32) + `"}`), want: 422, code: "validation_error"},
		{name: "seat create malformed holder hex", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats", auth: f.tokenA, ctype: jsonCType, body: []byte(`{"seatIdx":0,"holderKind":"node","holderId":"ZZ"}`), want: 422, code: "validation_error"},
		{name: "seat create malformed resource id", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/resources/not-hex/seats", auth: f.tokenA, ctype: jsonCType, body: seatBody(""), want: 422, code: "validation_error"},
		{name: "seat create foreign network", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats", auth: f.tokenB, ctype: jsonCType, body: seatBody(""), want: 404, code: "not_found"},
		{name: "seat create resource of other network", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resB + "/seats", auth: f.tokenA, ctype: jsonCType, body: seatBody(""), want: 404, code: "not_found"},
		{name: "seat create unknown resource", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/resources/" + negUnknownResource + "/seats", auth: f.tokenA, ctype: jsonCType, body: seatBody(""), want: 404, code: "not_found"},

		// DELETE /networks/{networkId}/resources/{resourceId}/seats/{seatId}.
		{name: "seat revoke no auth", method: http.MethodDelete, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats/" + f.seatA, want: 401, code: "unauthorized"},
		{name: "seat revoke foreign network", method: http.MethodDelete, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats/" + f.seatA, auth: f.tokenB, want: 404, code: "not_found"},
		{name: "seat revoke unknown seat", method: http.MethodDelete, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats/" + negUnknownSeat, auth: f.tokenA, want: 404, code: "not_found"},
		{name: "seat revoke malformed seat id", method: http.MethodDelete, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats/short", auth: f.tokenA, want: 422, code: "validation_error"},
		{name: "seat revoke seat of other resource", method: http.MethodDelete, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resB + "/seats/" + f.seatA, auth: f.tokenA, want: 404, code: "not_found"},
		{name: "seat revoke unknown resource", method: http.MethodDelete, path: "/api/v1/networks/" + f.netA + "/resources/" + negUnknownResource + "/seats/" + f.seatA, auth: f.tokenA, want: 404, code: "not_found"},

		// POST /broadcasting/auth.
		{name: "broadcast auth no auth", method: http.MethodPost, path: "/api/v1/broadcasting/auth", ctype: "application/x-www-form-urlencoded", body: []byte("socket_id=1.1&channel_name=private-networks." + f.netA), want: 401, code: "unauthorized"},
		{name: "broadcast auth foreign network channel", method: http.MethodPost, path: "/api/v1/broadcasting/auth", auth: f.tokenB, ctype: "application/x-www-form-urlencoded", body: []byte("socket_id=1.1&channel_name=private-networks." + f.netA), want: 403},

		// Users & devices endpoints: auth, tenant isolation, and input validation.
		{name: "users index no auth", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/users", want: 401, code: "unauthorized"},
		{name: "users index foreign network", method: http.MethodGet, path: "/api/v1/networks/" + f.netB + "/users", auth: f.tokenA, want: 404, code: "not_found"},
		{name: "users index bad status filter", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/users?status=deleted", auth: f.tokenA, want: 422, code: "validation_error"},
		{name: "users create no auth", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/users", ctype: jsonCType, body: []byte(`{"displayName":"alice"}`), want: 401, code: "unauthorized"},
		{name: "users create foreign network", method: http.MethodPost, path: "/api/v1/networks/" + f.netB + "/users", auth: f.tokenA, ctype: jsonCType, body: []byte(`{"displayName":"alice"}`), want: 404, code: "not_found"},
		{name: "users create malformed json", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/users", auth: f.tokenA, ctype: jsonCType, body: []byte(`{"displayName":`), want: 400, code: "bad_request"},
		{name: "users create unknown field", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/users", auth: f.tokenA, ctype: jsonCType, body: []byte(`{"displayName":"alice","unknownField":true}`), want: 422, code: "validation_error"},
		{name: "users create oversized body", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/users", auth: f.tokenA, ctype: jsonCType, body: oversizedBody(), want: 422, code: "validation_error"},
		{name: "users show no auth", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/users/" + f.userA, want: 401, code: "unauthorized"},
		{name: "users show foreign network", method: http.MethodGet, path: "/api/v1/networks/" + f.netB + "/users/" + f.userB, auth: f.tokenA, want: 404, code: "not_found"},
		{name: "users show user of other network", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/users/" + f.userB, auth: f.tokenA, want: 404, code: "not_found"},
		{name: "users show malformed id", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/users/NOT-HEX", auth: f.tokenA, want: 422, code: "validation_error"},
		{name: "users update no auth", method: http.MethodPatch, path: "/api/v1/networks/" + f.netA + "/users/" + f.userA, ctype: jsonCType, body: []byte(`{"status":"suspended"}`), want: 401, code: "unauthorized"},
		{name: "users update foreign network", method: http.MethodPatch, path: "/api/v1/networks/" + f.netB + "/users/" + f.userB, auth: f.tokenA, ctype: jsonCType, body: []byte(`{"status":"suspended"}`), want: 404, code: "not_found"},
		{name: "users update empty patch", method: http.MethodPatch, path: "/api/v1/networks/" + f.netA + "/users/" + f.userA, auth: f.tokenA, ctype: jsonCType, body: []byte(`{}`), want: 422, code: "validation_error"},
		{name: "users update credGrace without bump", method: http.MethodPatch, path: "/api/v1/networks/" + f.netA + "/users/" + f.userA, auth: f.tokenA, ctype: jsonCType, body: []byte(`{"credGraceSec":60}`), want: 422, code: "validation_error"},
		{name: "users update unknown user", method: http.MethodPatch, path: "/api/v1/networks/" + f.netA + "/users/" + negUnknownUser, auth: f.tokenA, ctype: jsonCType, body: []byte(`{"status":"suspended"}`), want: 404, code: "not_found"},
		{name: "users revoke no auth", method: http.MethodDelete, path: "/api/v1/networks/" + f.netA + "/users/" + f.userA, want: 401, code: "unauthorized"},
		{name: "users revoke foreign network", method: http.MethodDelete, path: "/api/v1/networks/" + f.netB + "/users/" + f.userB, auth: f.tokenA, want: 404, code: "not_found"},
		{name: "users revoke unknown user", method: http.MethodDelete, path: "/api/v1/networks/" + f.netA + "/users/" + negUnknownUser, auth: f.tokenA, want: 404, code: "not_found"},
		{name: "users revoke malformed id", method: http.MethodDelete, path: "/api/v1/networks/" + f.netA + "/users/ZZ", auth: f.tokenA, want: 422, code: "validation_error"},
		{name: "devices index no auth", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/users/" + f.userA + "/devices", want: 401, code: "unauthorized"},
		{name: "devices index foreign network", method: http.MethodGet, path: "/api/v1/networks/" + f.netB + "/users/" + f.userB + "/devices", auth: f.tokenA, want: 404, code: "not_found"},
		{name: "devices index unknown user", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/users/" + negUnknownUser + "/devices", auth: f.tokenA, want: 404, code: "not_found"},
		{name: "devices create no auth", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/users/" + f.userA + "/devices", ctype: jsonCType, body: []byte(`{"kind":"linux","label":"box","manual":true}`), want: 401, code: "unauthorized"},
		{name: "devices create foreign network", method: http.MethodPost, path: "/api/v1/networks/" + f.netB + "/users/" + f.userB + "/devices", auth: f.tokenA, ctype: jsonCType, body: []byte(`{"kind":"linux","label":"box","manual":true}`), want: 404, code: "not_found"},
		{name: "devices create native missing boxKey", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/users/" + f.userA + "/devices", auth: f.tokenA, ctype: jsonCType, body: []byte(`{"kind":"linux","label":"box"}`), want: 422, code: "validation_error"},
		{name: "devices create manual with boxKey", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/users/" + f.userA + "/devices", auth: f.tokenA, ctype: jsonCType, body: []byte(`{"kind":"linux","label":"box","manual":true,"boxKey":"` + strings.Repeat("55", 32) + `"}`), want: 422, code: "validation_error"},
		{name: "devices create unknown user", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/users/" + negUnknownUser + "/devices", auth: f.tokenA, ctype: jsonCType, body: []byte(`{"kind":"linux","label":"box","manual":true}`), want: 404, code: "not_found"},
		{name: "devices revoke no auth", method: http.MethodDelete, path: "/api/v1/networks/" + f.netA + "/devices/" + f.devA, want: 401, code: "unauthorized"},
		{name: "devices revoke foreign network", method: http.MethodDelete, path: "/api/v1/networks/" + f.netB + "/devices/" + f.devB, auth: f.tokenA, want: 404, code: "not_found"},
		{name: "devices revoke device of other network", method: http.MethodDelete, path: "/api/v1/networks/" + f.netA + "/devices/" + f.devB, auth: f.tokenA, want: 404, code: "not_found"},
		{name: "devices revoke unknown device", method: http.MethodDelete, path: "/api/v1/networks/" + f.netA + "/devices/" + negUnknownDevice, auth: f.tokenA, want: 404, code: "not_found"},
		{name: "devices revoke bad mode", method: http.MethodDelete, path: "/api/v1/networks/" + f.netA + "/devices/" + f.devA, auth: f.tokenA, ctype: jsonCType, body: []byte(`{"mode":"drop"}`), want: 422, code: "validation_error"},
		{name: "devices revoke unknown field", method: http.MethodDelete, path: "/api/v1/networks/" + f.netA + "/devices/" + f.devA, auth: f.tokenA, ctype: jsonCType, body: []byte(`{"mode":"revoke","force":true}`), want: 422, code: "validation_error"},

		// Unknown paths and wrong methods never reach a handler.
		{name: "unknown api path", method: http.MethodGet, path: "/api/v1/does-not-exist", auth: f.tokenA, want: 404},
		{name: "wrong method on networks", method: http.MethodPost, path: "/api/v1/networks", auth: f.tokenA, want: 405},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f.run(t, c)
		})
	}

	if n := f.submits.Load(); n != 0 {
		t.Fatalf("negative requests reached seat submission %d time(s)", n)
	}
}

// TestNegativeRoutesWrongRoleIsForbidden replaces the policy so the owner role
// lacks every permission except session:read. Protected routes must answer 403
// for an operator that is authenticated and granted the network.
func TestNegativeRoutesWrongRoleIsForbidden(t *testing.T) {
	pol := authz.NewPolicy(map[authz.Role][]authz.Permission{
		authz.RoleOwner: {authz.PermSessionRead},
	})
	f := newNegFixture(t, negOptions{policy: pol})

	cases := []negCase{
		{name: "session still readable", method: http.MethodGet, path: "/api/v1/auth/session", auth: f.tokenA, want: 200},
		{name: "logout without session:revoke", method: http.MethodPost, path: "/api/v1/auth/logout", auth: f.tokenA, want: 403, code: "forbidden"},
		{name: "networks without networks:list", method: http.MethodGet, path: "/api/v1/networks", auth: f.tokenA, want: 403, code: "forbidden"},
		{name: "servers without servers:read", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/servers", auth: f.tokenA, want: 403, code: "forbidden"},
		{name: "server show without servers:read", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/servers/" + negUnknownServer, auth: f.tokenA, want: 403, code: "forbidden"},
		{name: "fleet summary without servers:read", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/fleet/summary", auth: f.tokenA, want: 403, code: "forbidden"},
		{name: "resources without resources:read", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/resources", auth: f.tokenA, want: 403, code: "forbidden"},
		{name: "seats without seats:read", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats", auth: f.tokenA, want: 403, code: "forbidden"},
		{name: "seat create without seats:create", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats", auth: f.tokenA, ctype: jsonCType, body: seatBody(""), want: 403, code: "forbidden"},
		{name: "seat revoke without seats:revoke", method: http.MethodDelete, path: "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats/" + f.seatA, auth: f.tokenA, want: 403, code: "forbidden"},
		{name: "users list without users:read", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/users", auth: f.tokenA, want: 403, code: "forbidden"},
		{name: "users create without users:create", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/users", auth: f.tokenA, ctype: jsonCType, body: []byte(`{"displayName":"alice"}`), want: 403, code: "forbidden"},
		{name: "users show without users:read", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/users/" + f.userA, auth: f.tokenA, want: 403, code: "forbidden"},
		{name: "users update without users:update", method: http.MethodPatch, path: "/api/v1/networks/" + f.netA + "/users/" + f.userA, auth: f.tokenA, ctype: jsonCType, body: []byte(`{"status":"suspended"}`), want: 403, code: "forbidden"},
		{name: "users revoke without users:revoke", method: http.MethodDelete, path: "/api/v1/networks/" + f.netA + "/users/" + f.userA, auth: f.tokenA, want: 403, code: "forbidden"},
		{name: "devices list without devices:read", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/users/" + f.userA + "/devices", auth: f.tokenA, want: 403, code: "forbidden"},
		{name: "devices create without devices:create", method: http.MethodPost, path: "/api/v1/networks/" + f.netA + "/users/" + f.userA + "/devices", auth: f.tokenA, ctype: jsonCType, body: []byte(`{"kind":"linux","label":"box","manual":true}`), want: 403, code: "forbidden"},
		{name: "devices revoke without devices:revoke", method: http.MethodDelete, path: "/api/v1/networks/" + f.netA + "/devices/" + f.devA, auth: f.tokenA, want: 403, code: "forbidden"},
		{name: "broadcast without realtime:subscribe", method: http.MethodPost, path: "/api/v1/broadcasting/auth", auth: f.tokenA, ctype: "application/x-www-form-urlencoded", body: []byte("socket_id=1.1&channel_name=private-networks." + f.netA), want: 403},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f.run(t, c)
		})
	}
	if n := f.submits.Load(); n != 0 {
		t.Fatalf("forbidden seat requests reached submission %d time(s)", n)
	}
}

// TestNegativeLogoutRevokesToken checks that a token stops working after logout
// and that the revoked token cannot be replayed on any protected route.
func TestNegativeLogoutRevokesToken(t *testing.T) {
	f := newNegFixture(t, negOptions{})
	ctx := f.client.Context()
	res, err := services.From(ctx).Auth.Login(ctx, domainauth.LoginInput{
		NetworkID:  f.netA,
		Handle:     "neg-owner-a",
		Credential: "fake-test-password-123",
		RemoteIP:   "192.0.2.6",
	})
	if err != nil {
		t.Fatal(err)
	}
	tok := "Bearer " + res.Token

	f.client.WithHeader("Authorization", tok).Get("/api/v1/auth/session").AssertStatus(http.StatusOK)
	f.client.WithHeader("Authorization", tok).Post("/api/v1/auth/logout", nil).AssertStatus(http.StatusNoContent)

	for _, path := range []string{
		"/api/v1/auth/session",
		"/api/v1/networks",
		"/api/v1/networks/" + f.netA + "/resources",
	} {
		f.client.WithHeader("Authorization", tok).Get(path).AssertStatus(http.StatusUnauthorized)
	}
	// Logging out must not affect a separate session of the same operator.
	f.client.WithHeader("Authorization", f.tokenA).Get("/api/v1/auth/session").AssertStatus(http.StatusOK)
}

// TestNegativeSeatCreateWhenSignerUnavailable checks the error contract for
// unknown resources when no signer is available: the documented 404 must win
// over a 503, because the resource lookup does not need the signer.
func TestNegativeSeatCreateWhenSignerUnavailable(t *testing.T) {
	f := newNegFixture(t, negOptions{signerDown: true})
	f.run(t, negCase{
		name: "unknown resource with signer down", method: http.MethodPost,
		path: "/api/v1/networks/" + f.netA + "/resources/" + negUnknownResource + "/seats",
		auth: f.tokenA, ctype: jsonCType, body: seatBody(""), want: 404, code: "not_found",
	})
	f.run(t, negCase{
		name: "revoke unknown seat with signer down", method: http.MethodDelete,
		path: "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats/" + negUnknownSeat,
		auth: f.tokenA, want: 404, code: "not_found",
	})
	f.run(t, negCase{
		name: "update unknown user with signer down", method: http.MethodPatch,
		path: "/api/v1/networks/" + f.netA + "/users/" + negUnknownUser,
		auth: f.tokenA, ctype: jsonCType, body: []byte(`{"status":"suspended"}`), want: 404, code: "not_found",
	})
	f.run(t, negCase{
		name: "revoke unknown user with signer down", method: http.MethodDelete,
		path: "/api/v1/networks/" + f.netA + "/users/" + negUnknownUser,
		auth: f.tokenA, want: 404, code: "not_found",
	})
	f.run(t, negCase{
		name: "create device for unknown user with signer down", method: http.MethodPost,
		path: "/api/v1/networks/" + f.netA + "/users/" + negUnknownUser + "/devices",
		auth: f.tokenA, ctype: jsonCType, body: []byte(`{"kind":"linux","label":"box","manual":true}`), want: 404, code: "not_found",
	})
	f.run(t, negCase{
		name: "revoke unknown device with signer down", method: http.MethodDelete,
		path: "/api/v1/networks/" + f.netA + "/devices/" + negUnknownDevice,
		auth: f.tokenA, want: 404, code: "not_found",
	})
}
