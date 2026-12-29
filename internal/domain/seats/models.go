// Package seats implements read access to network resources and seat-lease
// issuance/revocation backed by delegated res:lease oplog signing and
// authority submission (ADR-0032, ADR-0034 §4, ADR-0037 §3).
//
// This package is plain Go with no go.laravel.com or engine imports.
package seats

// Resource matches components.schemas.Resource in api/openapi.yaml.
type Resource struct {
	ID           string   `json:"id"`
	Label        string   `json:"label"`
	Provider     *string  `json:"provider"`
	Kind         string   `json:"kind"`
	Delivery     string   `json:"delivery"`
	CapacityMode string   `json:"capacityMode"`
	Capacity     *int     `json:"capacity"`
	ActiveSeats  int      `json:"activeSeats"`
	SourceGen    int64    `json:"sourceGen"`
	ExpireAt     *int64   `json:"expireAt"`
	Status       string   `json:"status"`
	Tags         []string `json:"tags"`
	UpdatedAt    int64    `json:"updatedAt"`
}

// ResourceListResponse matches GET /networks/{networkId}/resources.
type ResourceListResponse struct {
	Items     []Resource `json:"items"`
	UpdatedAt int64      `json:"updatedAt"`
}

// SeatLease matches components.schemas.SeatLease in api/openapi.yaml.
type SeatLease struct {
	ID                string  `json:"id"`
	ResourceID        string  `json:"resourceId"`
	SeatIdx           uint64  `json:"seatIdx"`
	LeaseEpoch        uint64  `json:"leaseEpoch"`
	HolderKind        string  `json:"holderKind"`
	HolderID          string  `json:"holderId"`
	Slot              *uint64 `json:"slot"`
	State             string  `json:"state"`
	CooldownUntil     *int64  `json:"cooldownUntil"`
	BeneficiaryUserID *string `json:"beneficiaryUserId"`
	SourceGen         int64   `json:"sourceGen"`
	NotAfter          *int64  `json:"notAfter"`
	LoanOfEpoch       *int64  `json:"loanOfEpoch"`
	UpdatedAt         int64   `json:"updatedAt"`
	// OpHash is the lowercase hex hash of the EntitySeatLease Put op; kept
	// internal so revocations can include it in Deps without exposing it on the API.
	OpHash string `json:"-"`
}

// SeatLeaseListResponse matches GET /networks/{networkId}/resources/{resourceId}/seats.
type SeatLeaseListResponse struct {
	Items     []SeatLease `json:"items"`
	UpdatedAt int64       `json:"updatedAt"`
}

// CreateSeatLeaseInput matches components.schemas.CreateSeatLeaseRequest.
type CreateSeatLeaseInput struct {
	SeatIdx           uint64  `json:"seatIdx"`
	HolderKind        string  `json:"holderKind"`
	HolderID          string  `json:"holderId"`
	Slot              *uint64 `json:"slot,omitempty"`
	BeneficiaryUserID *string `json:"beneficiaryUserId,omitempty"`
	NotAfter          *uint64 `json:"notAfter,omitempty"`
	LoanOfEpoch       *uint64 `json:"loanOfEpoch,omitempty"`
}

// Seat holder kinds and lifecycle states.
const (
	HolderKindDevice = "device"
	HolderKindNode   = "node"

	SeatStateActive   = "active"
	SeatStateCooldown = "cooldown"
	SeatStateReleased = "released"
	SeatStateDraining = "draining"

	SeatReservationActionIssue  = "issue"
	SeatReservationActionRevoke = "revoke"

	SeatReservationStateLegacy    = "legacy"
	SeatReservationStatePending   = "pending"
	SeatReservationStateAmbiguous = "ambiguous"
)
