package broadcaster

import (
	"net/http"

	"go.laravel.com/broadcast"
	"go.laravel.com/config"

	"meshvpn.local/admin-api/internal/adapter/httpx"
)

// NewPrefixedReverb returns a connection to a Reverb server hidden behind the
// secret path prefix, or nil when prefix is empty. The framework's connection
// accepts only an origin URL, so the path is added to each request on the wire.
// The signature stays computed over the unprefixed path, which is what the
// server verifies after stripping the prefix.
func NewPrefixedReverb(conn config.BroadcastConnection, prefix, serverPath string) *broadcast.Reverb {
	prefix = httpx.NormalizeSecretPrefix(prefix)
	if prefix == "" {
		return nil
	}
	return &broadcast.Reverb{
		AppID:   conn.AppID,
		Key:     conn.Key,
		Secret:  conn.Secret,
		URL:     conn.URL,
		Timeout: conn.Timeout,
		Client: &http.Client{Transport: pathPrefixTransport{
			prefix: prefix + httpx.NormalizeSecretPrefix(serverPath),
		}},
	}
}

type pathPrefixTransport struct{ prefix string }

// RoundTrip implements http.RoundTripper.
func (t pathPrefixTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	out := r.Clone(r.Context())
	out.URL.Path = t.prefix + out.URL.Path
	out.URL.RawPath = ""
	return http.DefaultTransport.RoundTrip(out)
}
