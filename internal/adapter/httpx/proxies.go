package httpx

import "strings"

// TrustedProxiesEnv names the optional comma-separated list of reverse proxy
// IP addresses or CIDR ranges (or "*" to trust the calling proxy) whose
// X-Forwarded-* headers are trusted. When unset or empty, no proxies are
// trusted and forwarded headers are ignored.
const TrustedProxiesEnv = "TRUSTED_PROXIES"

// ParseTrustedProxies splits a comma-separated list of proxy IPs, CIDRs, or
// "*" into trimmed entries. Blank values return nil so no proxies are trusted.
func ParseTrustedProxies(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var proxies []string
	for part := range strings.SplitSeq(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			proxies = append(proxies, trimmed)
		}
	}
	return proxies
}
