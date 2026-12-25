// Package users implements authorized user and device lifecycle management
// backed by delegated core/oplog signing and authority submission (ADR-0036,
// ADR-0037, ADR-0041). The authority oplog is the sole source of truth; DB
// rows are an idempotent projection evaluated via core/oplog.Evaluator.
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

// Entity types matching oplog projections.
const (
	EntityTypeUser   = "user"
	EntityTypeDevice = "device"
)

// User matches components.schemas.User in api/openapi.yaml.
type User struct {
	ID           string   `json:"id"`
	DisplayName  string   `json:"displayName"`
	Status       string   `json:"status"`
	CredGen      uint64   `json:"credGen"`
	CredGraceSec *int64   `json:"credGraceSec"`
	Groups       []string `json:"groups"`
	Tags         []string `json:"tags"`
	DeviceCount  int      `json:"deviceCount"`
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
