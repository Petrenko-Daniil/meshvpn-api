package httpx

import (
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"go.laravel.com/routing"
	"go.laravel.com/web"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/authz"
)

// Middleware names observed on web.Route.Middleware for route authorization audits.
var (
	PublicRouteMiddlewareName    = middlewareTypeName(PublicRoute{})
	BearerAuthMiddlewareName     = middlewareTypeName(BearerAuth{})
	RequirePermMiddlewareName    = middlewareTypeName(RequirePermission{})
	RequireNetPermMiddlewareName = middlewareTypeName(RequireNetworkPermission{})
)

func middlewareTypeName(m web.Middleware) string {
	t := reflect.TypeOf(m)
	return t.PkgPath() + "." + t.Name()
}

// PublicRoute explicitly marks a route as intentionally unauthenticated.
type PublicRoute struct{}

// Handle passes the request through unchanged for explicitly public routes.
func (PublicRoute) Handle(r *web.Request, next web.Next) *web.Response {
	return next(r)
}

// RequirePermission enforces a global permission via the single authz.Policy.
type RequirePermission struct {
	Permission authz.Permission
	Policy     func(r *web.Request) *authz.Policy
}

// Handle authorizes the authenticated principal for the configured global permission.
func (m RequirePermission) Handle(r *web.Request, next web.Next) *web.Response {
	principal := Principal(r)
	if principal == nil {
		return Error(r, domain.ErrUnauthorized)
	}
	policy := m.Policy(r)
	if policy == nil {
		return Error(r, domain.ErrForbidden)
	}
	if err := policy.Authorize(&principal.Subject, m.Permission); err != nil {
		return Error(r, err)
	}
	return next(r)
}

// RequireNetworkPermission enforces a network-scoped permission via the single
// authz.Policy. An operator without a grant for the path's network receives 404.
type RequireNetworkPermission struct {
	Permission authz.Permission
	Param      string
	Policy     func(r *web.Request) *authz.Policy
}

// Handle authorizes the authenticated principal for the configured network permission.
func (m RequireNetworkPermission) Handle(r *web.Request, next web.Next) *web.Response {
	principal := Principal(r)
	if principal == nil {
		return Error(r, domain.ErrUnauthorized)
	}
	policy := m.Policy(r)
	if policy == nil {
		return Error(r, domain.ErrForbidden)
	}
	networkID := PathParam(r, m.Param)
	if err := policy.AuthorizeNetwork(&principal.Subject, networkID, m.Permission); err != nil {
		return Error(r, err)
	}
	return next(r)
}

// RouteAccess records the declared authorization contract for one route.
type RouteAccess struct {
	Method        string
	Path          string
	Public        bool
	Permission    authz.Permission
	NetworkScoped bool
}

// Router wraps Laravel's routing.Router so every route explicitly declares
// either a required permission or an explicit public mark.
type Router struct {
	raw        *routing.Router
	prefix     string
	bearerAuth BearerAuth
	policy     func(r *web.Request) *authz.Policy
	declared   []RouteAccess
}

// NewRouter creates a thin route registration wrapper around r.
func NewRouter(
	r *routing.Router,
	prefix string,
	resolveAuth func(r *web.Request) TokenAuthenticator,
	resolvePolicy func(r *web.Request) *authz.Policy,
) *Router {
	return &Router{
		raw:        r,
		prefix:     strings.TrimRight(prefix, "/"),
		bearerAuth: NewBearerAuth(resolveAuth).WithFailRateLimit(DefaultBearerAuthFailPerMinute),
		policy:     resolvePolicy,
	}
}

// WithTokenPrecheck attaches an in-memory Bearer token signature precheck to
// the router's BearerAuth middleware before routes are registered.
func (rt *Router) WithTokenPrecheck(precheck TokenPrecheck) *Router {
	rt.bearerAuth = rt.bearerAuth.WithTokenPrecheck(precheck)
	return rt
}

// Public registers an explicitly public (unauthenticated) route.
func (rt *Router) Public(method, path string, handler web.Handler, extra ...web.Middleware) *routing.Route {
	mw := append([]web.Middleware{PublicRoute{}}, extra...)
	rt.declared = append(rt.declared, RouteAccess{
		Method: strings.ToUpper(method),
		Path:   joinPath(rt.prefix, path),
		Public: true,
	})
	return rt.register(method, path, handler, mw...)
}

// Protected registers an authenticated route requiring a global permission.
func (rt *Router) Protected(method, path string, perm authz.Permission, handler web.Handler, extra ...web.Middleware) *routing.Route {
	if perm == "" {
		panic("httpx: Protected route requires a non-empty permission")
	}
	mw := append([]web.Middleware{
		rt.bearerAuth,
		RequirePermission{Permission: perm, Policy: rt.policy},
	}, extra...)
	rt.declared = append(rt.declared, RouteAccess{
		Method:     strings.ToUpper(method),
		Path:       joinPath(rt.prefix, path),
		Permission: perm,
	})
	return rt.register(method, path, handler, mw...)
}

// NetworkProtected registers an authenticated route scoped to a network path
// parameter (e.g. "networkId"), returning 404 when the operator has no grant.
func (rt *Router) NetworkProtected(method, path, networkParam string, perm authz.Permission, handler web.Handler, extra ...web.Middleware) *routing.Route {
	if perm == "" {
		panic("httpx: NetworkProtected route requires a non-empty permission")
	}
	if networkParam == "" {
		panic("httpx: NetworkProtected route requires a non-empty networkParam")
	}
	mw := append([]web.Middleware{
		rt.bearerAuth,
		RequireNetworkPermission{Permission: perm, Param: networkParam, Policy: rt.policy},
	}, extra...)
	rt.declared = append(rt.declared, RouteAccess{
		Method:        strings.ToUpper(method),
		Path:          joinPath(rt.prefix, path),
		Permission:    perm,
		NetworkScoped: true,
	})
	return rt.register(method, path, handler, mw...)
}

// Declared returns all routes registered through this wrapper.
func (rt *Router) Declared() []RouteAccess {
	out := make([]RouteAccess, len(rt.declared))
	copy(out, rt.declared)
	return out
}

func (rt *Router) register(method, path string, handler web.Handler, mw ...web.Middleware) *routing.Route {
	group := rt.raw.Middleware(mw...)
	switch strings.ToUpper(method) {
	case http.MethodGet:
		return group.Get(path, handler)
	case http.MethodPost:
		return group.Post(path, handler)
	case http.MethodPut:
		return group.Put(path, handler)
	case http.MethodPatch:
		return group.Patch(path, handler)
	case http.MethodDelete:
		return group.Delete(path, handler)
	default:
		return group.Match([]string{strings.ToUpper(method)}, path, handler)
	}
}

func joinPath(prefix, path string) string {
	joined := strings.TrimRight(prefix, "/") + "/" + strings.TrimLeft(path, "/")
	if joined == "/" {
		return "/"
	}
	return "/" + strings.Trim(joined, "/")
}

// AuditRegisteredRoutes verifies that EVERY registered route in the application
// has either an explicit public mark OR both bearer authentication and a
// permission-enforcing middleware backed by a declared, valid permission.
func AuditRegisteredRoutes(routes []web.Route, declared []RouteAccess, policy *authz.Policy) error {
	if len(routes) == 0 {
		return fmt.Errorf("no routes registered")
	}

	declaredMap := make(map[string]RouteAccess, len(declared))
	for _, d := range declared {
		declaredMap[d.Method+" "+d.Path] = d
	}

	var errs []string
	for _, r := range routes {
		// Laravel mounts a built-in JSON 404 fallback under APIPrefix for
		// unmatched routes; it serves no resource and always returns 404.
		if r.Handler == "go.laravel.com.notFound" {
			continue
		}

		hasPublic := slices.Contains(r.Middleware, PublicRouteMiddlewareName)
		hasBearer := slices.Contains(r.Middleware, BearerAuthMiddlewareName)
		hasPerm := slices.Contains(r.Middleware, RequirePermMiddlewareName) || slices.Contains(r.Middleware, RequireNetPermMiddlewareName)

		if hasPublic && (hasBearer || hasPerm) {
			errs = append(errs, fmt.Sprintf("route %v %s is marked both public and protected", r.Methods, r.URI))
			continue
		}
		if !hasPublic && (!hasBearer || !hasPerm) {
			errs = append(errs, fmt.Sprintf("route %v %s lacks both an explicit public mark and bearer+permission middleware (middleware=%v)", r.Methods, r.URI, r.Middleware))
			continue
		}

		for _, method := range r.Methods {
			if method == http.MethodHead && slices.Contains(r.Methods, http.MethodGet) {
				continue
			}
			key := method + " " + r.URI
			decl, ok := declaredMap[key]
			if !ok {
				errs = append(errs, fmt.Sprintf("route %s is registered on the router without a RouteAccess declaration", key))
				continue
			}
			if hasPublic && !decl.Public {
				errs = append(errs, fmt.Sprintf("route %s has PublicRoute middleware but is not declared public", key))
			}
			if hasPerm {
				if decl.Public || decl.Permission == "" {
					errs = append(errs, fmt.Sprintf("route %s has permission middleware but no declared permission", key))
				} else if policy != nil && !policy.IsKnownPermission(decl.Permission) {
					errs = append(errs, fmt.Sprintf("route %s declares unknown permission %q", key, decl.Permission))
				}
			}
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("route authorization audit failed:\n- %s", strings.Join(errs, "\n- "))
	}
	return nil
}
