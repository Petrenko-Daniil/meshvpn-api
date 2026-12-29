package routes_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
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
	"meshvpn.local/admin-api/internal/adapter/httpx"
	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/audit"
	domainauth "meshvpn.local/admin-api/internal/domain/auth"
	"meshvpn.local/admin-api/internal/domain/authz"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/seats"
	"meshvpn.local/admin-api/internal/domain/users"
	"meshvpn.local/admin-api/internal/testenv"
	"meshvpn.local/admin-api/services"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

type countingSeatsSubmitter struct {
	puts      *atomic.Int64
	available *atomic.Bool
}

func (s countingSeatsSubmitter) SubmitSeatLeasePut(_ context.Context, _ controlplane.SeatLeasePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	if !s.available.Load() {
		return nil, oplog.Hash{}, domain.ErrUnavailable
	}
	n := s.puts.Add(1)
	h := oplog.Hash(bytes.Repeat([]byte{byte(n)}, 32)) //nolint:gosec // test data
	return &sync.SubmitOpResponse{Version: sync.ProtocolVersion, Status: sync.SubmitAccepted, OpHash: h[:]}, h, nil
}

func (s countingSeatsSubmitter) SubmitSeatLeaseTombstone(context.Context, controlplane.SeatLeaseTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
	h := oplog.Hash(bytes.Repeat([]byte{0xee}, 32))
	return &sync.SubmitOpResponse{Version: sync.ProtocolVersion, Status: sync.SubmitAccepted, OpHash: h[:]}, h, nil
}

func TestIdempotencyKeyAcrossMutatingPostEndpoints(t *testing.T) {
	seatPuts := new(atomic.Int64)
	seatAvail := new(atomic.Bool)
	seatAvail.Store(true)
	userPuts := new(atomic.Int64)
	devPuts := new(atomic.Int64)

	var netID string
	resID := strings.Repeat("c1", 16)
	node1 := strings.Repeat("11", 32)
	node2 := strings.Repeat("22", 32)

	// Build a real authority harness for user/device POST idempotency so oplog
	// projection works identically to production.
	rootKey := testKey(t, 121)
	authKey := testKey(t, 122)
	adminKey := testKey(t, 123)
	h := newUsersAuthorityHarness(t, rootKey, authKey, adminKey, chain.RoleAdmin, "users:write")
	netID = h.netIDHex

	opts, _ := bootstrap.BuildOptions()
	opts.Services = laravel.BuildServices(func(e *config.Env, app *laravel.App) services.Services {
		svcs := services.New(e, app)
		seatResolver := func(context.Context, string) (seats.Submitter, error) {
			return countingSeatsSubmitter{puts: seatPuts, available: seatAvail}, nil
		}
		svcs.Seats = seats.NewService(dbstore.SeatsStore{}, dbstore.AuthStore{}, seatResolver, svcs.Policy, nil)
		// Wrap Users service resolver so we count real authority SubmitUserPut / SubmitDevicePut calls.
		svcs.Users = users.NewService(dbstore.UsersStore{}, dbstore.AuthStore{}, func(ctx context.Context, requestedNet string) (users.Submitter, error) {
			sub, err := svcs.Signers.ResolveUsers(ctx, requestedNet)
			if err != nil {
				return nil, err
			}
			return &countingUsersSubmitter{inner: sub, userPuts: userPuts, devPuts: devPuts}, nil
		}, svcs.Policy, nil, nil)
		return svcs
	})

	kekHex := strings.Repeat("9a", 32)
	client := laraveltest.New(t, opts, laraveltest.Env(testenv.AppEnv(map[string]string{
		"LOGIN_RATE_LIMIT_ACCOUNT_PER_MINUTE": "100000",
		"LOGIN_RATE_LIMIT_IP_PER_MINUTE":      "100000",
		"SIGNER_MASTER_KEY":                   kekHex,
	})), laraveltest.RefreshDatabase)
	t.Cleanup(func() { services.From(client.Context()).Signers.Close() })

	ctx := client.Context()
	now := time.Now().UTC()
	if err := db.Table("networks").Insert(ctx, db.Values{
		"id": netID, "name": "idemp-net", "authority_node": "192.0.2.10:8443",
		"peers_count": 1, "region": "eu-central", "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("resources").InsertGetID(ctx, db.Values{
		"network_id": netID, "resource_id": resID, "label": "pool-idemp",
		"kind": "ext_sub", "delivery": "gateway", "capacity_mode": "fixed", "capacity": 4,
		"source_gen": 1, "status": "active", "tags_json": "[]", "updated_at_ms": now.UnixMilli(),
		"created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := runImportSigner(t, client, hex.EncodeToString(adminKey.Seed()),
		"--network", netID, "--role", "admin", "--peers", h.peersJSON, "--key-stdin"); err != nil {
		t.Fatalf("import admin key: %v", err)
	}

	makeToken := func(handle string) string {
		if _, err := services.From(ctx).Auth.CreateOperator(ctx, domainauth.CreateOperatorInput{
			Handle: handle, Password: "fake-test-password-123", Role: authz.RoleOwner, GrantNetworkID: netID,
		}); err != nil {
			t.Fatal(err)
		}
		res, err := services.From(ctx).Auth.Login(ctx, domainauth.LoginInput{
			NetworkID: netID, Handle: handle, Credential: "fake-test-password-123", RemoteIP: "192.0.2.5",
		})
		if err != nil {
			t.Fatal(err)
		}
		return "Bearer " + res.Token
	}
	tokA := makeToken("idemp-owner-a")
	tokB := makeToken("idemp-owner-b")

	// 1. POST /seats with Idempotency-Key.
	seatsPath := "/api/v1/networks/" + netID + "/resources/" + resID + "/seats"
	body1 := `{"seatIdx":0,"holderKind":"node","holderId":"` + node1 + `"}`
	body1Reordered := `{ "holderId": "` + node1 + `", "holderKind": "node", "seatIdx": 0 }`
	bodyDifferent := `{"seatIdx":1,"holderKind":"node","holderId":"` + node1 + `"}`

	// Invalid key returns 422 before hitting the submitter.
	client.WithHeader("Authorization", tokA).
		WithHeader(httpx.IdempotencyKeyHeader, "bad key with spaces").
		PostBody(seatsPath, jsonCType, []byte(body1)).
		AssertStatus(http.StatusUnprocessableEntity)
	if seatPuts.Load() != 0 {
		t.Fatalf("invalid Idempotency-Key reached submitter")
	}

	// A pre-submit error releases both the seat and the claim.
	seatAvail.Store(false)
	client.WithHeader("Authorization", tokA).
		WithHeader(httpx.IdempotencyKeyHeader, "seat-key-success").
		PostBody(seatsPath, jsonCType, []byte(body1)).
		AssertStatus(http.StatusServiceUnavailable)
	seatAvail.Store(true)
	first := client.WithHeader("Authorization", tokA).
		WithHeader(httpx.IdempotencyKeyHeader, "seat-key-success").
		PostBody(seatsPath, jsonCType, []byte(body1)).
		AssertStatus(http.StatusCreated)
	if seatPuts.Load() != 1 {
		t.Fatalf("seatPuts = %d, want 1", seatPuts.Load())
	}

	// Replay with same actor + same key + canonical-equal body returns stored 201.
	replay := client.WithHeader("Authorization", tokA).
		WithHeader(httpx.IdempotencyKeyHeader, "seat-key-success").
		PostBody(seatsPath, jsonCType, []byte(body1Reordered)).
		AssertStatus(http.StatusCreated)
	if replay.Body != first.Body {
		t.Fatalf("replay body mismatch:\ngot:  %s\nwant: %s", replay.Body, first.Body)
	}
	if replay.Header.Get(httpx.IdempotentReplayedHeader) != "true" {
		t.Fatalf("expected %s=true on replay, got %q", httpx.IdempotentReplayedHeader, replay.Header.Get(httpx.IdempotentReplayedHeader))
	}
	if seatPuts.Load() != 1 {
		t.Fatalf("replay reached submitter: seatPuts = %d, want 1", seatPuts.Load())
	}

	// Same actor + same key + different body is rejected with 409 Conflict.
	conflict := client.WithHeader("Authorization", tokA).
		WithHeader(httpx.IdempotencyKeyHeader, "seat-key-success").
		PostBody(seatsPath, jsonCType, []byte(bodyDifferent)).
		AssertStatus(http.StatusConflict)
	if !strings.Contains(conflict.Body, `"code":"conflict"`) {
		t.Fatalf("unexpected conflict body: %s", conflict.Body)
	}
	if seatPuts.Load() != 1 {
		t.Fatalf("conflicting idempotency key reached submitter")
	}

	// Different actor + same key is isolated and succeeds independently.
	bodyB := `{"seatIdx":1,"holderKind":"node","holderId":"` + node2 + `"}`
	client.WithHeader("Authorization", tokB).
		WithHeader(httpx.IdempotencyKeyHeader, "seat-key-success").
		PostBody(seatsPath, jsonCType, []byte(bodyB)).
		AssertStatus(http.StatusCreated)
	if seatPuts.Load() != 2 {
		t.Fatalf("different actor should execute independently: seatPuts = %d, want 2", seatPuts.Load())
	}

	// 2. POST /users with Idempotency-Key.
	usersPath := "/api/v1/networks/" + netID + "/users"
	uFirst := client.WithHeader("Authorization", tokA).
		WithHeader(httpx.IdempotencyKeyHeader, "user-key-1").
		PostJSON(usersPath, map[string]any{"displayName": "alice"}).
		AssertStatus(http.StatusCreated)
	uReplay := client.WithHeader("Authorization", tokA).
		WithHeader(httpx.IdempotencyKeyHeader, "user-key-1").
		PostJSON(usersPath, map[string]any{"displayName": "alice"}).
		AssertStatus(http.StatusCreated)
	if uReplay.Body != uFirst.Body || userPuts.Load() != 1 {
		t.Fatalf("users replay failed: puts=%d got=%s want=%s", userPuts.Load(), uReplay.Body, uFirst.Body)
	}
	client.WithHeader("Authorization", tokA).
		WithHeader(httpx.IdempotencyKeyHeader, "user-key-1").
		PostJSON(usersPath, map[string]any{"displayName": "bob"}).
		AssertStatus(http.StatusConflict)
	if userPuts.Load() != 1 {
		t.Fatalf("users conflict reached submitter: puts=%d", userPuts.Load())
	}
	var createdUser users.User
	if err := json.Unmarshal([]byte(uFirst.Body), &createdUser); err != nil {
		t.Fatal(err)
	}

	// 3. POST /users/{userId}/devices with Idempotency-Key.
	devPath := "/api/v1/networks/" + netID + "/users/" + createdUser.ID + "/devices"
	dFirst := client.WithHeader("Authorization", tokA).
		WithHeader(httpx.IdempotencyKeyHeader, "dev-key-1").
		PostJSON(devPath, map[string]any{"kind": "linux", "label": "laptop", "manual": true}).
		AssertStatus(http.StatusCreated)
	dReplay := client.WithHeader("Authorization", tokA).
		WithHeader(httpx.IdempotencyKeyHeader, "dev-key-1").
		PostJSON(devPath, map[string]any{"kind": "linux", "label": "laptop", "manual": true}).
		AssertStatus(http.StatusCreated)
	if dReplay.Body != dFirst.Body || devPuts.Load() != 1 {
		t.Fatalf("devices replay failed: puts=%d got=%s want=%s", devPuts.Load(), dReplay.Body, dFirst.Body)
	}
	client.WithHeader("Authorization", tokA).
		WithHeader(httpx.IdempotencyKeyHeader, "dev-key-1").
		PostJSON(devPath, map[string]any{"kind": "android", "label": "phone", "manual": true}).
		AssertStatus(http.StatusConflict)
	if devPuts.Load() != 1 {
		t.Fatalf("devices conflict reached submitter: puts=%d", devPuts.Load())
	}
}

type countingUsersSubmitter struct {
	inner    users.Submitter
	userPuts *atomic.Int64
	devPuts  *atomic.Int64
}

func (c *countingUsersSubmitter) KeyID() chain.KeyID   { return c.inner.KeyID() }
func (c *countingUsersSubmitter) KeyDef() chain.KeyDef { return c.inner.KeyDef() }
func (c *countingUsersSubmitter) SyncOplog(ctx context.Context) (*controlplane.OplogSnapshot, error) {
	return c.inner.SyncOplog(ctx)
}
func (c *countingUsersSubmitter) SubmitUserPut(ctx context.Context, in controlplane.UserPut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	c.userPuts.Add(1)
	return c.inner.SubmitUserPut(ctx, in)
}
func (c *countingUsersSubmitter) SubmitUserTombstone(ctx context.Context, in controlplane.UserTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
	return c.inner.SubmitUserTombstone(ctx, in)
}
func (c *countingUsersSubmitter) SubmitDevicePut(ctx context.Context, in controlplane.DevicePut) (*sync.SubmitOpResponse, oplog.Hash, error) {
	c.devPuts.Add(1)
	return c.inner.SubmitDevicePut(ctx, in)
}
func (c *countingUsersSubmitter) SubmitDeviceTombstone(ctx context.Context, in controlplane.DeviceTombstone) (*sync.SubmitOpResponse, oplog.Hash, error) {
	return c.inner.SubmitDeviceTombstone(ctx, in)
}
func (c *countingUsersSubmitter) SubmitDeviceRevoke(ctx context.Context, in controlplane.DeviceRevoke) (*sync.SubmitOpResponse, oplog.Hash, error) {
	return c.inner.SubmitDeviceRevoke(ctx, in)
}

type unavailableAudit struct{}

func (unavailableAudit) AppendAudit(context.Context, audit.Entry) error {
	return domain.ErrUnavailable
}

func TestIdempotencyAfterSeatCommittedAndAuditFailed(t *testing.T) {
	f := newNegFixture(t, negOptions{})
	ctx := f.client.Context()
	svcs := services.From(ctx)
	sub := countingSeatsSubmitter{puts: new(atomic.Int64), available: new(atomic.Bool)}
	sub.available.Store(true)
	svcs.Seats = seats.NewService(dbstore.SeatsStore{}, unavailableAudit{}, func(context.Context, string) (seats.Submitter, error) { return sub, nil }, svcs.Policy, nil)
	path := "/api/v1/networks/" + f.netA + "/resources/" + f.resA + "/seats"
	body := []byte(`{"seatIdx":1,"holderKind":"node","holderId":"` + strings.Repeat("12", 32) + `"}`)
	post := func(status int) string {
		t.Helper()
		return f.client.WithHeader("Authorization", f.tokenA).WithHeader(httpx.IdempotencyKeyHeader, "audit-failed").
			PostBody(path, jsonCType, body).AssertStatus(status).Body
	}
	post(http.StatusServiceUnavailable)
	if leases, err := (dbstore.SeatsStore{}).ListSeats(ctx, f.netA, f.resA); err != nil || len(leases) != 2 {
		t.Fatalf("expected committed lease: %+v %v", leases, err)
	}
	if reply := post(http.StatusConflict); !strings.Contains(reply, "unknown") || sub.puts.Load() != 1 {
		t.Fatalf("unexpected retry: %s", reply)
	}
}

func TestIdempotencyReleasesBeforeMutation(t *testing.T) {
	f := newNegFixture(t, negOptions{signerDown: true})
	base := "/api/v1/networks/" + f.netA
	seatsPath := base + "/resources/" + f.resA + "/seats"
	body := `{"seatIdx":1,"holderKind":"node","holderId":"` + strings.Repeat("12", 32) + `"}`
	post := func(path, payload string, want int) {
		t.Helper()
		f.client.WithHeader("Authorization", f.tokenA).WithHeader(httpx.IdempotencyKeyHeader, "preflight").
			PostBody(path, jsonCType, []byte(payload)).AssertStatus(want)
	}
	for _, tc := range []struct{ path, body string }{
		{base + "/users", `{"displayName":"alice"}`},
		{base + "/users/" + f.userA + "/devices", `{"kind":"linux","label":"laptop","manual":true}`},
		{seatsPath, body},
	} {
		post(tc.path, `{"unknown":1}`, 422)
		post(tc.path, `{}`, 422)
		post(tc.path, tc.body, 503)
		post(tc.path, tc.body, 503)
	}
	svcs := services.From(f.client.Context())
	sub := countingSeatsSubmitter{puts: new(atomic.Int64), available: new(atomic.Bool)}
	svcs.Seats = seats.NewService(dbstore.SeatsStore{}, dbstore.AuthStore{}, func(context.Context, string) (seats.Submitter, error) { return sub, nil }, svcs.Policy, nil)
	// This time the signer is resolved and fails after a local reservation.
	post(seatsPath, body, 503)
	sub.available.Store(true)
	post(seatsPath, body, 201)
	post(seatsPath, body, 201)
	if sub.puts.Load() != 1 {
		t.Fatalf("submitted %d times", sub.puts.Load())
	}
}
