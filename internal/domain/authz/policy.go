// Package authz implements deny-by-default role and permission authorization.
package authz

import "meshvpn.local/admin-api/internal/domain"

// Role names an operator role. Only "owner" is defined today; additional roles
// can be added to the policy table without changing enforcement points.
type Role string

// Built-in operator roles.
const (
	RoleOwner Role = "owner"
)

// Permission names an atomic authorization capability required by an endpoint
// or channel.
type Permission string

// Atomic authorization permissions enforced by Policy.
const (
	PermSessionRead       Permission = "session:read"
	PermSessionRevoke     Permission = "session:revoke"
	PermSessionRevokeAny  Permission = "session:revoke-any"
	PermNetworksList      Permission = "networks:list"
	PermUsersRead         Permission = "users:read"
	PermUsersCreate       Permission = "users:create"
	PermUsersUpdate       Permission = "users:update"
	PermUsersRevoke       Permission = "users:revoke"
	PermDevicesRead       Permission = "devices:read"
	PermDevicesCreate     Permission = "devices:create"
	PermDevicesRevoke     Permission = "devices:revoke"
	PermServersRead       Permission = "servers:read"
	PermServersCreate     Permission = "servers:create"
	PermServersRevoke     Permission = "servers:revoke"
	PermResourcesRead     Permission = "resources:read"
	PermSeatsRead         Permission = "seats:read"
	PermSeatsCreate       Permission = "seats:create"
	PermSeatsRevoke       Permission = "seats:revoke"
	PermRealtimeSubscribe Permission = "realtime:subscribe"
)

// Subject is the authenticated operator evaluated by Policy.
type Subject struct {
	OperatorID   int64
	Handle       string
	GlobalRole   Role
	NetworkRoles map[string]Role
}

// Policy is the single deny-by-default authorization decision point.
type Policy struct {
	roles       map[Role]map[Permission]struct{}
	permissions map[Permission]struct{}
}

// NewDefaultPolicy returns the production deny-by-default policy with the
// initial "owner" role.
func NewDefaultPolicy() *Policy {
	return NewPolicy(map[Role][]Permission{
		RoleOwner: {
			PermSessionRead,
			PermSessionRevoke,
			PermSessionRevokeAny,
			PermNetworksList,
			PermUsersRead,
			PermUsersCreate,
			PermUsersUpdate,
			PermUsersRevoke,
			PermDevicesRead,
			PermDevicesCreate,
			PermDevicesRevoke,
			PermServersRead,
			PermServersCreate,
			PermServersRevoke,
			PermResourcesRead,
			PermSeatsRead,
			PermSeatsCreate,
			PermSeatsRevoke,
			PermRealtimeSubscribe,
		},
	})
}

// NewPolicy constructs a deny-by-default Policy from explicit role-to-permission
// mappings.
func NewPolicy(grants map[Role][]Permission) *Policy {
	roles := make(map[Role]map[Permission]struct{}, len(grants))
	perms := make(map[Permission]struct{})
	for role, list := range grants {
		if role == "" {
			continue
		}
		set := make(map[Permission]struct{}, len(list))
		for _, p := range list {
			if p == "" {
				continue
			}
			set[p] = struct{}{}
			perms[p] = struct{}{}
		}
		roles[role] = set
	}
	return &Policy{roles: roles, permissions: perms}
}

// IsKnownRole reports whether role is registered in the policy.
func (p *Policy) IsKnownRole(role Role) bool {
	if p == nil || role == "" {
		return false
	}
	_, ok := p.roles[role]
	return ok
}

// IsKnownPermission reports whether perm is registered in the policy.
func (p *Policy) IsKnownPermission(perm Permission) bool {
	if p == nil || perm == "" {
		return false
	}
	_, ok := p.permissions[perm]
	return ok
}

// Can reports whether role is explicitly granted perm. Everything not granted
// is denied by default.
func (p *Policy) Can(role Role, perm Permission) bool {
	if p == nil || role == "" || perm == "" {
		return false
	}
	allowed, ok := p.roles[role]
	if !ok {
		return false
	}
	_, granted := allowed[perm]
	return granted
}

// Authorize checks a global (non-network-scoped) permission for sub.
func (p *Policy) Authorize(sub *Subject, perm Permission) error {
	if sub == nil || sub.OperatorID <= 0 {
		return domain.ErrUnauthorized
	}
	if !p.Can(sub.GlobalRole, perm) {
		return domain.ErrForbidden
	}
	return nil
}

// AuthorizeNetwork checks a network-scoped permission for sub on networkID.
// If sub is not granted access to networkID, it returns domain.ErrNotFound
// (404 rather than 403) so ungranted network IDs cannot be enumerated.
func (p *Policy) AuthorizeNetwork(sub *Subject, networkID string, perm Permission) error {
	if sub == nil || sub.OperatorID <= 0 {
		return domain.ErrUnauthorized
	}
	if networkID == "" {
		return domain.ErrNotFound
	}
	role, granted := sub.NetworkRoles[networkID]
	if !granted {
		return domain.ErrNotFound
	}
	if !p.Can(role, perm) {
		return domain.ErrForbidden
	}
	return nil
}
