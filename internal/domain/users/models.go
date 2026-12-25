// Package users implements authorized user and device lifecycle management
// backed by delegated core/oplog signing and authority submission (ADR-0036,
// ADR-0037, ADR-0041).
//
// This package is plain Go with no go.laravel.com or engine imports.
package users

// User statuses matching spec/oplog EntityUser field 2 and api/openapi.yaml.
const (
	UserStatusActive    = "active"
	UserStatusSuspended = "suspended"
)

// Device kinds matching spec/oplog EntityDevice field 3 and api/openapi.yaml.
const (
	DeviceKindAndroid = "android"
	DeviceKindWindows = "windows"
	DeviceKindLinux   = "linux"
	DeviceKindOpenWrt = "openwrt"
)

// Device revocation modes matching api/openapi.yaml RevokeDeviceRequest.mode.
const (
	RevokeModeRevoke    = "revoke"
	RevokeModeTombstone = "tombstone"
)

// Entity mutation reservation actions matching entity_mutation_reservations.action.
const (
	MutationActionUpdate    = "update"
	MutationActionRevoke    = "revoke"
	MutationActionTombstone = "tombstone"
)

// Entity mutation reservation entity types matching entity_mutation_reservations.entity_type.
const (
	EntityTypeUser   = "user"
	EntityTypeDevice = "device"
)

// Entity mutation reservation states matching entity_mutation_reservations.state.
const (
	ReservationStatePending   = "pending"
	ReservationStateAmbiguous = "ambiguous"
)

// PendingUserUpdate captures the target user fields persisted on a pending
// EntityUser Put reservation before authority submission so crash/conflict
// reconciliation can commit the exact accepted state.
type PendingUserUpdate struct {
	DisplayName  string   `json:"display_name"`
	Status       string   `json:"status"`
	CredGen      uint64   `json:"cred_gen"`
	CredGraceSec *int64   `json:"cred_grace_sec,omitempty"`
	Groups       []string `json:"groups"`
	Tags         []string `json:"tags"`
}

// ReserveMutationInput configures atomic acquisition of a per-entity mutation
// reservation.
type ReserveMutationInput struct {
	Action                string
	CandidateOpTime       uint64
	AuthorKey             string
	ReservedAt            int64
	SupersedeUpdateResvID int64 // non-zero only when a revoke/tombstone supersedes an existing update reservation
}

// PendingMutationOp carries pre-submit op identity and target state persisted
// onto a held reservation before network submission.
type PendingMutationOp struct {
	OpHash    string
	OpTime    uint64
	AuthorKey string
	UpdatedAt int64
	UserState *PendingUserUpdate
}

// MutationReservation represents one persisted row in entity_mutation_reservations.
type MutationReservation struct {
	ID               int64
	NetworkID        string
	EntityType       string
	EntityID         string
	Action           string
	State            string
	ExpectedOpHash   string
	ExpectedOpTime   uint64
	PendingOpHash    string
	PendingOpTime    uint64
	PendingAuthorKey string
	PendingUpdatedAt int64
	PendingUserState *PendingUserUpdate
	CreatedAt        int64
	UpdatedAt        int64
}

// ReconcileReport summarizes one pass of reservation reconciliation against
// network authorities.
type ReconcileReport struct {
	Checked   int
	Committed int
	Released  int
	Deferred  int
	Errors    []error
}

// User matches components.schemas.User in api/openapi.yaml.
type User struct {
	ID           string   `json:"id"`
	DisplayName  string   `json:"displayName"`
	Status       string   `json:"status"`
	CredGen      uint64   `json:"credGen"`
	CredGraceSec *int64   `json:"credGraceSec"`
	Groups       []string `json:"groups"`
	Tags         []string `json:"tags"`
	Revoked      bool     `json:"revoked"`
	UpdatedAt    int64    `json:"updatedAt"`

	// Internal oplog metadata kept out of API responses.
	CreatorKey   string `json:"-"`
	IDNonce      string `json:"-"`
	CreateOpHash string `json:"-"`
	OpHash       string `json:"-"`
	OpTime       uint64 `json:"-"`
}

// UserListResponse matches GET /networks/{networkId}/users.
type UserListResponse struct {
	Items     []User `json:"items"`
	UpdatedAt int64  `json:"updatedAt"`
}

// CreateUserInput matches components.schemas.CreateUserRequest.
type CreateUserInput struct {
	DisplayName string   `json:"displayName"`
	Status      string   `json:"status,omitempty"`
	Groups      []string `json:"groups,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

// UpdateUserInput matches components.schemas.UpdateUserRequest.
type UpdateUserInput struct {
	DisplayName  *string   `json:"displayName,omitempty"`
	Status       *string   `json:"status,omitempty"`
	BumpCredGen  *bool     `json:"bumpCredGen,omitempty"`
	CredGraceSec *uint64   `json:"credGraceSec,omitempty"`
	Groups       *[]string `json:"groups,omitempty"`
	Tags         *[]string `json:"tags,omitempty"`
}

// Device matches components.schemas.Device in api/openapi.yaml.
type Device struct {
	ID           string  `json:"id"`
	UserID       string  `json:"userId"`
	Kind         string  `json:"kind"`
	Label        string  `json:"label"`
	BoxKey       *string `json:"boxKey"`
	Slot         uint64  `json:"slot"`
	SlotGen      uint64  `json:"slotGen"`
	SlotGraceSec *int64  `json:"slotGraceSec"`
	Manual       bool    `json:"manual"`
	Revoked      bool    `json:"revoked"`
	UpdatedAt    int64   `json:"updatedAt"`

	// Internal oplog metadata kept out of API responses.
	CreatorKey string `json:"-"`
	IDNonce    string `json:"-"`
	OpHash     string `json:"-"`
	OpTime     uint64 `json:"-"`
}

// DeviceListResponse matches GET /networks/{networkId}/users/{userId}/devices.
type DeviceListResponse struct {
	Items     []Device `json:"items"`
	UpdatedAt int64    `json:"updatedAt"`
}

// CreateDeviceInput matches components.schemas.CreateDeviceRequest.
type CreateDeviceInput struct {
	Kind   string  `json:"kind"`
	Label  string  `json:"label"`
	BoxKey *string `json:"boxKey,omitempty"`
	Manual bool    `json:"manual,omitempty"`
}

// RevokeDeviceInput matches components.schemas.RevokeDeviceRequest.
type RevokeDeviceInput struct {
	Mode string `json:"mode,omitempty"`
}
