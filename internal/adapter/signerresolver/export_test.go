package signerresolver

import (
	"time"

	"meshvpn.local/admin-api/internal/adapter/authorityclient"
	"meshvpn.local/admin-api/internal/domain/fleet"
)

// ClampServerHostForTest exposes clampUTF8 for unit testing host length clamping.
func ClampServerHostForTest(h string) string {
	return clampUTF8(h, maxServerHostLen)
}

// BuildNodeReportForTest exposes buildNodeReport for unit testing response validation.
func BuildNodeReportForTest(netID []byte, r authorityclient.PeerHealth, host string, obsAt time.Time) (fleet.NodeReport, bool) {
	return buildNodeReport(netID, r, host, obsAt)
}
