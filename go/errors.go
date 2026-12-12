package vaultic

import (
	"errors"
	"fmt"
)

// Error is returned for every server-reported failure. Messages never contain secret values.
type Error struct {
	Status  int
	Message string
	Details map[string]any
	kind    error
}

func (e *Error) Error() string { return fmt.Sprintf("vaultic: %s (HTTP %d)", e.Message, e.Status) }
func (e *Error) Unwrap() error { return e.kind }

// Sentinels for errors.Is.
var (
	ErrNotFound            = errors.New("not found")
	ErrForbidden           = errors.New("forbidden")
	ErrAuthentication      = errors.New("authentication failed")
	ErrGone                = errors.New("gone") // 410: previous value's grace window expired
	ErrPlanUpgradeRequired = errors.New("plan upgrade required")
	ErrNetwork             = errors.New("network error")
	ErrClosed              = errors.New("client closed")
)

func errorFromResponse(status int, body map[string]any) *Error {
	msg := fmt.Sprintf("request failed with status %d", status)
	details := map[string]any{}
	for k, v := range body {
		if k == "error" {
			if s, ok := v.(string); ok {
				msg = s
			}
			continue
		}
		details[k] = v
	}
	if len(details) == 0 {
		details = nil
	}
	e := &Error{Status: status, Message: msg, Details: details}
	switch status {
	case 404:
		e.kind = ErrNotFound
	case 410:
		e.kind = ErrGone
	case 401:
		e.kind = ErrAuthentication
	case 403:
		if _, ok := details["requiredPlan"]; ok {
			e.kind = ErrPlanUpgradeRequired
		} else {
			e.kind = ErrForbidden
		}
	}
	return e
}
