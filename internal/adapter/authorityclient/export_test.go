package authorityclient

import (
	"net/http"
	"time"
)

// PeerTransportTimeouts exposes transport timeout settings for unit tests.
func PeerTransportTimeouts(c *Client) (idle, tlsHandshake, respHeader time.Duration) {
	if c == nil || len(c.peers) == 0 {
		return 0, 0, 0
	}
	tr, ok := c.peers[0].httpClient.Transport.(*http.Transport)
	if !ok {
		return 0, 0, 0
	}
	return tr.IdleConnTimeout, tr.TLSHandshakeTimeout, tr.ResponseHeaderTimeout
}
