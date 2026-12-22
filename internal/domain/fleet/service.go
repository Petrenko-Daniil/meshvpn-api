package fleet

import (
	"context"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/authz"
)

// Store provides read access to networks and servers.
type Store interface {
	ListNetworksForOperator(ctx context.Context, operatorID int64) ([]Network, error)
	ListServers(ctx context.Context, networkID string) ([]ServerNode, error)
	GetServer(ctx context.Context, networkID, serverID string) (ServerNode, error)
}

// Service implements authorized reads of networks and servers.
type Service struct {
	store  Store
	policy *authz.Policy
}

// NewService constructs a fleet Service.
func NewService(store Store, policy *authz.Policy) *Service {
	return &Service{store: store, policy: policy}
}

// ListNetworks returns only networks granted to sub.
func (s *Service) ListNetworks(ctx context.Context, sub *authz.Subject) ([]Network, error) {
	if err := s.policy.Authorize(sub, authz.PermNetworksList); err != nil {
		return nil, err
	}
	items, err := s.store.ListNetworksForOperator(ctx, sub.OperatorID)
	if err != nil {
		return nil, err
	}
	if items == nil {
		items = []Network{}
	}
	return items, nil
}

// ListServers returns servers in networkID if sub is granted access to networkID.
// An ungranted networkID returns domain.ErrNotFound (404), never 403.
func (s *Service) ListServers(ctx context.Context, sub *authz.Subject, networkID string) (ServerListResponse, error) {
	if err := s.policy.AuthorizeNetwork(sub, networkID, authz.PermServersRead); err != nil {
		return ServerListResponse{}, err
	}
	items, err := s.store.ListServers(ctx, networkID)
	if err != nil {
		return ServerListResponse{}, err
	}
	if items == nil {
		items = []ServerNode{}
	}
	var newest int64
	for _, item := range items {
		if item.UpdatedAt > newest {
			newest = item.UpdatedAt
		}
	}
	return ServerListResponse{
		Items:     items,
		UpdatedAt: newest,
	}, nil
}

const maxServerIDLen = 128

// GetServer returns one server in networkID if sub is granted access to networkID.
// An ungranted networkID or unknown serverID returns domain.ErrNotFound (404).
func (s *Service) GetServer(ctx context.Context, sub *authz.Subject, networkID, serverID string) (ServerNode, error) {
	if err := s.policy.AuthorizeNetwork(sub, networkID, authz.PermServersRead); err != nil {
		return ServerNode{}, err
	}
	if serverID == "" || len(serverID) > maxServerIDLen {
		return ServerNode{}, domain.ErrNotFound
	}
	return s.store.GetServer(ctx, networkID, serverID)
}
