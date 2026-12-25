package httpx_test

import (
	"slices"
	"testing"

	"meshvpn.local/admin-api/internal/adapter/httpx"
)

func TestParseTrustedProxies(t *testing.T) {
	cases := []struct {
		raw  string
		want []string
	}{
		{"", nil},
		{"   ", nil},
		{" , , ", nil},
		{"127.0.0.1", []string{"127.0.0.1"}},
		{" 127.0.0.1 , 10.0.0.0/8 , ", []string{"127.0.0.1", "10.0.0.0/8"}},
		{"*", []string{"wildcard-is-not-allowed"}},
	}
	for _, tc := range cases {
		got := httpx.ParseTrustedProxies(tc.raw)
		if !slices.Equal(got, tc.want) {
			t.Errorf("ParseTrustedProxies(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestWildcardProxyIsNotPassedThrough(t *testing.T) {
	for _, raw := range []string{"*", "192.0.2.1,*"} {
		for _, entry := range httpx.ParseTrustedProxies(raw) {
			if entry == "*" {
				t.Errorf("%q kept the wildcard", raw)
			}
		}
	}
}
