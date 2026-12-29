package domain

import (
	"errors"
	"fmt"
	"time"
)

var (
	// ErrUnauthorized indicates missing, expired, or revoked authentication.
	ErrUnauthorized = errors.New("unauthorized")
	// ErrInvalidCredentials indicates failed operator authentication without
	// revealing whether the account exists or the password was wrong.
	ErrInvalidCredentials = fmt.Errorf("invalid credentials: %w", ErrUnauthorized)
	// ErrForbidden indicates an authenticated operator lacks a required permission.
	ErrForbidden = errors.New("forbidden")
	// ErrNotFound indicates a resource does not exist or is outside the caller's grants.
	ErrNotFound = errors.New("not found")
	// ErrConflict indicates a uniqueness or state conflict.
	ErrConflict = errors.New("conflict")
	// ErrInvalidInput indicates invalid caller input.
	ErrInvalidInput = errors.New("invalid input")
	// ErrUnavailable indicates a required upstream dependency is unavailable or unconfigured.
	ErrUnavailable = errors.New("service unavailable")
)

// ValidationError describes a single invalid input field.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string {
	if e.Field == "" {
		return e.Message
	}
	return fmt.Sprintf("%s: %s", e.Field, e.Message)
}

func (e *ValidationError) Unwrap() error {
	return ErrInvalidInput
}

// RateLimitedError indicates an action exceeded its allowed attempt rate.
type RateLimitedError struct {
	RetryAfter time.Duration
}

func (e *RateLimitedError) Error() string {
	return "too many attempts"
}

// BeforeMutation marks a create failure for which the requested operation
// cannot take effect, including via another worker. Only mark an error after
// any temporary reservation has been successfully released.
func BeforeMutation(err error) error { return beforeMutationError{err} }

type beforeMutationError struct{ error }

func (e beforeMutationError) Unwrap() error { return e.error }

// IsBeforeMutation requires an explicit guarantee for the entire failure.
// A joined error can include a separate, unknown outcome.
func IsBeforeMutation(err error) bool {
	_, ok := err.(beforeMutationError) //nolint:errorlint // only the outermost error carries the marker
	return ok
}
