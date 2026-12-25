// Package fleet defines network and server node domain models, freshness state
// transitions, summary aggregation, and ports.
package fleet

import (
	"time"

	"meshvpn.local/admin-api/internal/domain/authz"
)

// Default freshness, liveness, and polling thresholds.
const (
	DefaultStaleAfter         = 90 * time.Second
	DefaultDownAfter          = 5 * time.Minute
	DefaultDownFailures       = 3
	DefaultNetworkPollTimeout = 10 * time.Second
	DefaultPollAllBudget      = 20 * time.Second
	DefaultPollConcurrency    = 4
)

// Freshness describes a node's reporting and liveness state.
type Freshness string

// Freshness values describe a node's reporting and liveness state.
const (
	FreshnessNeverReported Freshness = "never_reported"
	FreshnessFresh         Freshness = "fresh"
	FreshnessStale         Freshness = "stale"
	FreshnessConfirmedDown Freshness = "confirmed_down"
)

// Operational server statuses.
const (
	StatusHealthy  = "healthy"
	StatusDegraded = "degraded"
	StatusDown     = "down"
	StatusUnknown  = "unknown"
)

// Traffic availability statuses.
const (
	TrafficAvailable   = "available"
	TrafficPartial     = "partial"
	TrafficUnavailable = "unavailable"
)

// Authority digest convergence statuses.
const (
	DigestInSync      = "in_sync"
	DigestDivergent   = "divergent"
	DigestUnavailable = "unavailable"
)

// Realtime event types published for fleet state changes.
const (
	EventServerStale            = "fleet.server.stale"
	EventServerStatusChanged    = "fleet.server.status_changed"
	EventAuthorityDigestChanged = "fleet.authority.digest_changed"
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

// AuthorityHealth holds the last known mTLS GET /v1/health metadata for an
// authority node (spec/proto/authority §4.6).
type AuthorityHealth struct {
	OK          bool   `json:"ok"`
	NetworkID   string `json:"networkId,omitempty"`
	AuthorityID string `json:"authorityId,omitempty"`
	TimeHLC     uint64 `json:"timeHlc,omitempty"`
	ChainHead   string `json:"chainHead,omitempty"`
	OpsDigest   string `json:"opsDigest,omitempty"`
	ProtoMin    uint16 `json:"protoMin,omitempty"`
	ProtoMax    uint16 `json:"protoMax,omitempty"`
}

// ServerNode matches the ServerNode schema in api/openapi.yaml.
type ServerNode struct {
	ID                string           `json:"id"`
	Name              string           `json:"name"`
	IP                string           `json:"ip"`
	Role              string           `json:"role"`
	Owner             string           `json:"owner"`
	OwnerLabel        string           `json:"ownerLabel"`
	Region            string           `json:"region"`
	CountryCode       string           `json:"countryCode"`
	TrustLevel        int              `json:"trustLevel"`
	Residential       bool             `json:"residential"`
	Status            string           `json:"status"`
	Freshness         Freshness        `json:"freshness"`
	LastContactAt     *int64           `json:"lastContactAt"`
	Stale             bool             `json:"stale"`
	StaleSince        *int64           `json:"staleSince"`
	TrafficStatus     string           `json:"trafficStatus"`
	CPU               float64          `json:"cpu"`
	RAM               float64          `json:"ram"`
	RAMTotalGB        int              `json:"ramTotalGb"`
	Disk              float64          `json:"disk"`
	RxMbps            *float64         `json:"rxMbps"`
	TxMbps            *float64         `json:"txMbps"`
	Connections       int              `json:"connections"`
	P95LatencyMs      int              `json:"p95LatencyMs"`
	UptimeSec         int64            `json:"uptimeSec"`
	Version           string           `json:"version"`
	UpdatedAt         int64            `json:"updatedAt"`
	StreamFrozen      bool             `json:"streamFrozen,omitempty"`
	RoutingWeight     int              `json:"routingWeight"`
	BandwidthCapMbps  int              `json:"bandwidthCapMbps"`
	Protocols         []string         `json:"protocols"`
	PubKeyFingerprint string           `json:"pubKeyFingerprint"`
	Reports           *ServerReports   `json:"reports"`
	Authority         *AuthorityHealth `json:"authority"`

	// Internal failure and ownership tracking persisted in store and omitted from JSON.
	ConsecutiveFailures int    `json:"-"`
	FirstFailureAt      *int64 `json:"-"`
	PollManaged         bool   `json:"-"`
}

// ServerListResponse matches GET /networks/{networkId}/servers.
type ServerListResponse struct {
	Items     []ServerNode `json:"items"`
	UpdatedAt int64        `json:"updatedAt"`
}

// StatusCounts reports node counts broken down by liveness/freshness state.
type StatusCounts struct {
	Total         int `json:"total"`
	Fresh         int `json:"fresh"`
	Stale         int `json:"stale"`
	ConfirmedDown int `json:"confirmedDown"`
	NeverReported int `json:"neverReported"`
}

// Coverage summarizes how many fleet nodes have any reported contact data.
type Coverage struct {
	TotalNodes    int     `json:"totalNodes"`
	ReportedNodes int     `json:"reportedNodes"`
	FreshNodes    int     `json:"freshNodes"`
	CoverageRatio float64 `json:"coverageRatio"`
	DataSource    string  `json:"dataSource"`
}

// AuthorityNodeDigest captures the last known digest state of an authority node.
type AuthorityNodeDigest struct {
	ServerID      string    `json:"serverId"`
	Name          string    `json:"name"`
	Address       string    `json:"address"`
	Freshness     Freshness `json:"freshness"`
	LastContactAt *int64    `json:"lastContactAt"`
	Stale         bool      `json:"stale"`
	StaleSince    *int64    `json:"staleSince"`
	OK            *bool     `json:"ok"`
	ChainHead     *string   `json:"chainHead"`
	OpsDigest     *string   `json:"opsDigest"`
	TimeHLC       *uint64   `json:"timeHlc"`
	ProtoMin      *uint16   `json:"protoMin"`
	ProtoMax      *uint16   `json:"protoMax"`
}

// AuthorityDigestSummary reports authority digest convergence or divergence across peers.
type AuthorityDigestSummary struct {
	Status          string                `json:"status"`
	Divergent       bool                  `json:"divergent"`
	ChainHeadMatch  bool                  `json:"chainHeadMatch"`
	OpsDigestMatch  bool                  `json:"opsDigestMatch"`
	AuthorityCount  int                   `json:"authorityCount"`
	ReportingCount  int                   `json:"reportingCount"`
	DistinctHeads   []string              `json:"distinctChainHeads"`
	DistinctDigests []string              `json:"distinctOpsDigests"`
	Authorities     []AuthorityNodeDigest `json:"authorities"`
}

// TrafficSummary reports aggregate fleet traffic or explicitly indicates
// unavailability without fabricating zeros.
type TrafficSummary struct {
	Status        string   `json:"status"`
	RxMbps        *float64 `json:"rxMbps"`
	TxMbps        *float64 `json:"txMbps"`
	ReportedNodes int      `json:"reportedNodes"`
	TotalNodes    int      `json:"totalNodes"`
	Reason        string   `json:"reason,omitempty"`
}

// Summary matches GET /networks/{networkId}/fleet/summary.
type Summary struct {
	NetworkID       string                 `json:"networkId"`
	GeneratedAt     int64                  `json:"generatedAt"`
	UpdatedAt       int64                  `json:"updatedAt"`
	StaleAfterMs    int64                  `json:"staleAfterMs"`
	StatusCounts    StatusCounts           `json:"statusCounts"`
	Coverage        Coverage               `json:"coverage"`
	AuthorityDigest AuthorityDigestSummary `json:"authorityDigest"`
	Traffic         TrafficSummary         `json:"traffic"`
}

// NodeReport is a single observation returned by a ReportSource.
type NodeReport struct {
	ServerID   string
	Name       string
	Address    string
	Role       string
	Healthy    bool
	Reachable  bool
	ObservedAt time.Time
	Authority  *AuthorityHealth
	Err        error
}

// NetworkPollResult holds node observations gathered during one network poll.
// When HasConfiguredPeers is true, ConfiguredAuthorityIDs lists the pinned
// authority IDs currently configured for the network so removed poll-managed
// rows can be pruned without affecting operator- or projection-owned rows.
type NetworkPollResult struct {
	NetworkID              string
	Reports                []NodeReport
	ConfiguredAuthorityIDs []string
	HasConfiguredPeers     bool
}

// FreshnessPolicy configures staleness and confirmed-down transition thresholds.
type FreshnessPolicy struct {
	StaleAfter   time.Duration
	DownAfter    time.Duration
	DownFailures int
}

// Normalized returns a copy of p with valid defaults applied.
// A negative DownAfter disables the duration floor (requiring only DownFailures);
// a zero DownAfter defaults to DefaultDownAfter.
func (p FreshnessPolicy) Normalized() FreshnessPolicy {
	if p.StaleAfter <= 0 {
		p.StaleAfter = DefaultStaleAfter
	}
	if p.DownAfter < 0 {
		p.DownAfter = 0
	} else if p.DownAfter == 0 {
		p.DownAfter = DefaultDownAfter
	}
	if p.DownFailures <= 0 {
		p.DownFailures = DefaultDownFailures
	}
	return p
}

// ServerTransition records a persisted node freshness or status change.
type ServerTransition struct {
	NetworkID         string
	ServerID          string
	PreviousFreshness Freshness
	NewFreshness      Freshness
	PreviousStatus    string
	NewStatus         string
	Stale             bool
	StaleSince        *int64
	LastContactAt     *int64
	Reason            string
}

// PollTransitionResult summarizes changes persisted during ApplyNetworkPoll.
type PollTransitionResult struct {
	Transitions []ServerTransition
	PrevDigest  AuthorityDigestSummary
	NextDigest  AuthorityDigestSummary
}

// PollReport summarizes a PollAllNetworks run across configured networks.
type PollReport struct {
	Networks int
	Polled   int
	Failed   int
	Events   int
	Errors   []error
}
