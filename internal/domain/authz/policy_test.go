package authz_test

import (
	"errors"
	"testing"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/authz"
)

func TestDefaultPolicyDenyByDefault(t *testing.T) {
	p := authz.NewDefaultPolicy()

	owner := &authz.Subject{
		OperatorID:   1,
		Handle:       "op-owner",
		GlobalRole:   authz.RoleOwner,
		NetworkRoles: map[string]authz.Role{"net-eu-01": authz.RoleOwner},
	}

	if err := p.Authorize(owner, authz.PermNetworksList); err != nil {
		t.Fatalf("expected owner to list networks, got %v", err)
	}
	if err := p.Authorize(owner, authz.Permission("unknown:perm")); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected unknown permission to be denied with ErrForbidden, got %v", err)
	}
	if err := p.Authorize(nil, authz.PermNetworksList); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected nil subject to fail with ErrUnauthorized, got %v", err)
	}

	unknownRole := &authz.Subject{
		OperatorID:   2,
		Handle:       "op-unknown",
		GlobalRole:   authz.Role("guest"),
		NetworkRoles: map[string]authz.Role{"net-eu-01": authz.Role("guest")},
	}
	if err := p.Authorize(unknownRole, authz.PermNetworksList); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected unknown role to be denied with ErrForbidden, got %v", err)
	}
	if err := p.AuthorizeNetwork(unknownRole, "net-eu-01", authz.PermServersRead); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected unknown network role to fail with ErrForbidden, got %v", err)
	}
}

func TestAuthorizeNetworkReturnsNotFoundForUngrantedNetwork(t *testing.T) {
	p := authz.NewDefaultPolicy()
	owner := &authz.Subject{
		OperatorID:   1,
		Handle:       "op-owner",
		GlobalRole:   authz.RoleOwner,
		NetworkRoles: map[string]authz.Role{"net-eu-01": authz.RoleOwner},
	}

	if err := p.AuthorizeNetwork(owner, "net-eu-01", authz.PermServersRead); err != nil {
		t.Fatalf("expected granted network access, got %v", err)
	}
	if err := p.AuthorizeNetwork(owner, "net-us-02", authz.PermServersRead); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ungranted network to return ErrNotFound (404), got %v", err)
	}
	if err := p.AuthorizeNetwork(owner, "", authz.PermServersRead); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected empty network id to return ErrNotFound, got %v", err)
	}
}

func TestPolicySupportsAdditionalRoles(t *testing.T) {
	roleViewer := authz.Role("viewer")
	p := authz.NewPolicy(map[authz.Role][]authz.Permission{
		authz.RoleOwner: {authz.PermServersRead, authz.PermSessionRevoke},
		roleViewer:      {authz.PermServersRead},
	})

	viewer := &authz.Subject{
		OperatorID:   3,
		Handle:       "op-viewer",
		GlobalRole:   roleViewer,
		NetworkRoles: map[string]authz.Role{"net-eu-01": roleViewer},
	}

	if err := p.AuthorizeNetwork(viewer, "net-eu-01", authz.PermServersRead); err != nil {
		t.Fatalf("expected viewer to read servers, got %v", err)
	}
	if err := p.Authorize(viewer, authz.PermSessionRevoke); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected viewer to be forbidden from session:revoke, got %v", err)
	}
}
