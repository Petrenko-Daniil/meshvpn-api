package routes_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
)

// TestNegativeServerShowForeignObject seeds a real server in network B and
// checks that an operator of network A cannot read it through any path, while
// the owning operator can (positive control, so the 404s are meaningful).
func TestNegativeServerShowForeignObject(t *testing.T) {
	f := newNegFixture(t, negOptions{})

	serverB := strings.Repeat("5b", 32)
	now := time.Now().UTC()
	if _, err := db.Table("servers").InsertGetID(f.client.Context(), db.Values{
		"network_id":           f.netB,
		"server_id":            serverB,
		"name":                 "neg-server-b",
		"ip":                   "192.0.2.44",
		"role":                 "relay",
		"owner":                "operator",
		"owner_label":          "",
		"region":               "eu-central",
		"country_code":         "DE",
		"trust_level":          0,
		"residential":          false,
		"status":               "healthy",
		"protocols_json":       "[]",
		"pub_key_fingerprint":  "",
		"stream_frozen":        false,
		"telemetry_updated_at": now,
		"created_at":           now,
		"updated_at":           now,
	}); err != nil {
		t.Fatal(err)
	}

	cases := []negCase{
		{name: "owner B reads own server (positive control)", method: http.MethodGet, path: "/api/v1/networks/" + f.netB + "/servers/" + serverB, auth: f.tokenB, want: 200},
		{name: "operator A, network B path", method: http.MethodGet, path: "/api/v1/networks/" + f.netB + "/servers/" + serverB, auth: f.tokenA, want: 404, code: "not_found"},
		{name: "operator A, own network path, foreign server id", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/servers/" + serverB, auth: f.tokenA, want: 404, code: "not_found"},
		{name: "operator B, network A path, foreign server id", method: http.MethodGet, path: "/api/v1/networks/" + f.netA + "/servers/" + serverB, auth: f.tokenB, want: 404, code: "not_found"},
		{name: "operator A, server id upper-case variant", method: http.MethodGet, path: "/api/v1/networks/" + f.netB + "/servers/" + strings.ToUpper(serverB), auth: f.tokenA, want: 404, code: "not_found"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f.run(t, c)
		})
	}
}
