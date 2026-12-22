// Package fleet defines network and server node domain models and ports.
package fleet

import (
	"time"

	"meshvpn.local/admin-api/internal/domain/authz"
)

// Network represents a federated MeshVPN network visible to an operator.
type Network struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	AuthorityNode string     `json:"authorityNode"`
	Role          authz.Role `json:"role"`
	PeersCount    int        `json:"peersCount"`
	Region        string     `json:"region"`
	UpdatedAt     time.Time  `json:"-"`
}

// ServerReports matches the ServerReports schema in api/openapi.yaml.
type ServerReports struct {
	Geo         GeoReport         `json:"geo"`
	Residential ResidentialReport `json:"residential"`
	Trust       TrustReport       `json:"trust"`
}

// GeoReport describes geolocation verification results for a server node.
type GeoReport struct {
	ClaimedRegion      string  `json:"claimedRegion"`
	DetectedRegion     string  `json:"detectedRegion"`
	Matched            bool    `json:"matched"`
	ASN                string  `json:"asn"`
	ISP                string  `json:"isp"`
	RTTTriangulationMs float64 `json:"rttTriangulationMs"`
	CheckedAt          int64   `json:"checkedAt"`
}

// ResidentialReport describes IP classification and reputation checks for a server node.
type ResidentialReport struct {
	IsResidential  bool   `json:"isResidential"`
	Classification string `json:"classification"`
	IPReputation   int    `json:"ipReputation"`
	ProxyDBListed  bool   `json:"proxyDbListed"`
	PTRRecord      string `json:"ptrRecord"`
	CheckedAt      int64  `json:"checkedAt"`
}

// TrustReport describes trust scoring signals for a server node.
type TrustReport struct {
	Score           int      `json:"score"`
	UptimeScore     float64  `json:"uptimeScore"`
	IntegrityScore  float64  `json:"integrityScore"`
	PeerConsensus   string   `json:"peerConsensus"`
	AuthoritySigned bool     `json:"authoritySigned"`
	Penalties       []string `json:"penalties"`
	CheckedAt       int64    `json:"checkedAt"`
}

// ServerNode matches the ServerNode schema in api/openapi.yaml.
type ServerNode struct {
	ID                string         `json:"id"`
	Name              string         `json:"name"`
	IP                string         `json:"ip"`
	Role              string         `json:"role"`
	Owner             string         `json:"owner"`
	OwnerLabel        string         `json:"ownerLabel"`
	Region            string         `json:"region"`
	CountryCode       string         `json:"countryCode"`
	TrustLevel        int            `json:"trustLevel"`
	Residential       bool           `json:"residential"`
	Status            string         `json:"status"`
	CPU               float64        `json:"cpu"`
	RAM               float64        `json:"ram"`
	RAMTotalGB        int            `json:"ramTotalGb"`
	Disk              float64        `json:"disk"`
	RxMbps            float64        `json:"rxMbps"`
	TxMbps            float64        `json:"txMbps"`
	Connections       int            `json:"connections"`
	P95LatencyMs      int            `json:"p95LatencyMs"`
	UptimeSec         int64          `json:"uptimeSec"`
	Version           string         `json:"version"`
	UpdatedAt         int64          `json:"updatedAt"`
	StreamFrozen      bool           `json:"streamFrozen,omitempty"`
	RoutingWeight     int            `json:"routingWeight"`
	BandwidthCapMbps  int            `json:"bandwidthCapMbps"`
	Protocols         []string       `json:"protocols"`
	PubKeyFingerprint string         `json:"pubKeyFingerprint"`
	Reports           *ServerReports `json:"reports"`
}

// ServerListResponse matches GET /networks/{networkId}/servers.
type ServerListResponse struct {
	Items     []ServerNode `json:"items"`
	UpdatedAt int64        `json:"updatedAt"`
}
