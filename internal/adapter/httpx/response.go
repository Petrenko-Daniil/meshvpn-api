package httpx

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"

	"go.laravel.com/auth"
	"go.laravel.com/rate"
	"go.laravel.com/web"

	"meshvpn.local/admin-api/internal/domain"
)

// APIError matches components.schemas.ApiError in api/openapi.yaml.
type APIError struct {
	Code    string              `json:"code"`
	Message string              `json:"message"`
	Errors  map[string][]string `json:"errors,omitempty"`
}

// OK returns a 200 JSON response.
func OK(payload any) *web.Response {
	return web.JSON(payload)
}

// JSON returns a JSON response with an explicit HTTP status code.
func JSON(status int, payload any) *web.Response {
	return web.JSON(payload).WithStatus(status)
}

// NoContent returns a 204 response with an empty body.
func NoContent() *web.Response {
	return web.NoContent()
}

// PathParam returns a route path parameter using r.PathValue (never r.RouteField).
func PathParam(r *web.Request, name string) string {
	return r.PathValue(name)
}

// ClientIP returns the client IP address as resolved by the HTTP adapter.
func ClientIP(r *web.Request) string {
	return r.IP()
}

const maxJSONBodyBytes = 64 << 10

// DecodeJSON decodes a single JSON object from the request body into dst.
func DecodeJSON(r *web.Request, dst any) error {
	if r == nil || r.Body == nil {
		return &domain.ValidationError{Message: "invalid JSON request body"}
	}
	defer func() { _ = r.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxJSONBodyBytes+1))
	if err != nil {
		return &domain.ValidationError{Message: "invalid JSON request body"}
	}
	if len(raw) > maxJSONBodyBytes {
		return &domain.ValidationError{Message: "request body too large"}
	}
	return decodeStrictJSON(raw, dst)
}

// DecodeOptionalJSON decodes an optional JSON object from the request body into
// dst, leaving dst untouched when the body is absent or empty.
func DecodeOptionalJSON(r *web.Request, dst any) error {
	if r == nil || r.Body == nil {
		return nil
	}
	defer func() { _ = r.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxJSONBodyBytes+1))
	if err != nil {
		return &domain.ValidationError{Message: "invalid JSON request body"}
	}
	if len(raw) > maxJSONBodyBytes {
		return &domain.ValidationError{Message: "request body too large"}
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	return decodeStrictJSON(raw, dst)
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return &domain.ValidationError{Message: "invalid JSON request body"}
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return &domain.ValidationError{Message: "request body must contain a single JSON object"}
	}
	return nil
}

// Error translates domain errors into ApiError JSON responses with stable HTTP
// status codes and headers. Unexpected errors are delegated to web.Fail so
// Laravel logs and hides internal details outside debug mode.
func Error(r *web.Request, err error) *web.Response {
	res := errorResponse(err)
	if r != nil && domain.IsBeforeMutation(err) {
		if marker, ok := r.Value(releaseMarkerKey{}).(*releaseMarker); ok {
			marker.response = res
		}
	}
	return res
}

func errorResponse(err error) *web.Response {
	if err == nil {
		return NoContent()
	}

	var rlErr *domain.RateLimitedError
	if errors.As(err, &rlErr) {
		seconds := max(int(math.Ceil(rlErr.RetryAfter.Seconds())), 1)
		return JSON(http.StatusTooManyRequests, APIError{
			Code:    "rate_limited",
			Message: "Too many requests. Please try again later.",
		}).WithHeader("Retry-After", strconv.Itoa(seconds))
	}

	var valErr *domain.ValidationError
	if errors.As(err, &valErr) {
		body := APIError{
			Code:    "validation_error",
			Message: valErr.Message,
		}
		if valErr.Field != "" {
			body.Errors = map[string][]string{valErr.Field: {valErr.Message}}
		}
		return JSON(http.StatusUnprocessableEntity, body)
	}

	switch {
	case errors.Is(err, domain.ErrInvalidCredentials):
		return JSON(http.StatusUnauthorized, APIError{
			Code:    "invalid_credentials",
			Message: "Invalid credentials.",
		})
	case errors.Is(err, domain.ErrUnauthorized):
		return JSON(http.StatusUnauthorized, APIError{
			Code:    "unauthorized",
			Message: "Authentication required.",
		})
	case errors.Is(err, domain.ErrForbidden):
		return JSON(http.StatusForbidden, APIError{
			Code:    "forbidden",
			Message: "Forbidden.",
		})
	case errors.Is(err, domain.ErrNotFound):
		return JSON(http.StatusNotFound, APIError{
			Code:    "not_found",
			Message: "Resource not found.",
		})
	case errors.Is(err, domain.ErrConflict):
		return JSON(http.StatusConflict, APIError{
			Code:    "conflict",
			Message: "Resource conflict.",
		})
	case errors.Is(err, domain.ErrUnavailable):
		return JSON(http.StatusServiceUnavailable, APIError{
			Code:    "service_unavailable",
			Message: "Service temporarily unavailable.",
		})
	default:
		return web.Fail(err)
	}
}

// FormatErrorResponse plugs into web.Errors.Respond so framework-generated
// errors (401 from auth.Via, 404 unmatched paths, 405, 422, 429, 500) all use
// the ApiError JSON schema and never leak secrets.
func FormatErrorResponse(r *web.Request, res *web.Response, err error) *web.Response {
	code := statusToCode(res.Status)
	msg := web.PublicMessage(r, err)

	var fields map[string][]string
	if errors.Is(err, auth.ErrUnauthenticated) {
		code = "unauthorized"
		msg = "Authentication required."
	} else if _, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
		code = "rate_limited"
		msg = "Too many requests."
	} else if invalid, ok := errors.AsType[*web.InputError](err); ok {
		code = "validation_error"
		fields = make(map[string][]string, len(invalid.Fields))
		for _, field := range invalid.Fields {
			fields[field.Field] = field.Messages
		}
	}

	body := APIError{
		Code:    code,
		Message: msg,
		Errors:  fields,
	}
	return res.WithBody(web.JSON(body)).WithHeader("Cache-Control", "no-store")
}

func statusToCode(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "bad_request"
	case http.StatusUnauthorized:
		return "unauthorized"
	case http.StatusForbidden:
		return "forbidden"
	case http.StatusNotFound:
		return "not_found"
	case http.StatusMethodNotAllowed:
		return "method_not_allowed"
	case http.StatusConflict:
		return "conflict"
	case http.StatusUnprocessableEntity:
		return "validation_error"
	case http.StatusTooManyRequests:
		return "rate_limited"
	default:
		if status >= 500 {
			return "internal_error"
		}
		return "error"
	}
}
