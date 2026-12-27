package publicgateway

import (
	"errors"
	"fmt"
)

// Stable sanitized error categories returned by the public gateway API. The
// numeric JSON-RPC codes and HTTP statuses are implementation details of this
// contract; callers depend on the stable category code and the fixed message,
// never on raw parser, roster, policy or native error text.
const (
	ErrorCodeInvalidRequest   = "invalid_request"
	ErrorCodeUnauthorized     = "unauthorized"
	ErrorCodeForbidden        = "forbidden"
	ErrorCodeNotFound         = "not_found"
	ErrorCodeMethodNotAllowed = "method_not_allowed"
	ErrorCodePayloadTooLarge  = "payload_too_large"
	ErrorCodeResponseTooLarge = "response_too_large"
	ErrorCodeRateLimited      = "rate_limited"
	ErrorCodeUnavailable      = "unavailable"
	ErrorCodeConflict         = "conflict"
)

type apiErrorSpec struct {
	status   int
	jsonrpc  int
	message  string
	terminal string
}

var apiErrorSpecs = map[string]apiErrorSpec{
	ErrorCodeInvalidRequest:   {status: 400, jsonrpc: -32600, message: "invalid request", terminal: AuditDecisionRejected},
	ErrorCodeUnauthorized:     {status: 401, jsonrpc: -32001, message: "unauthorized", terminal: AuditDecisionDenied},
	ErrorCodeForbidden:        {status: 403, jsonrpc: -32003, message: "forbidden", terminal: AuditDecisionDenied},
	ErrorCodeNotFound:         {status: 404, jsonrpc: -32601, message: "not found", terminal: AuditDecisionRejected},
	ErrorCodeMethodNotAllowed: {status: 405, jsonrpc: -32601, message: "method not allowed", terminal: AuditDecisionRejected},
	ErrorCodePayloadTooLarge:  {status: 413, jsonrpc: -32013, message: "request payload is too large", terminal: AuditDecisionRejected},
	ErrorCodeResponseTooLarge: {status: 413, jsonrpc: -32013, message: "response exceeds the gateway limit", terminal: AuditDecisionRejected},
	ErrorCodeRateLimited:      {status: 429, jsonrpc: -32029, message: "rate limit exceeded", terminal: AuditDecisionRateLimited},
	ErrorCodeUnavailable:      {status: 503, jsonrpc: -32000, message: "gateway unavailable", terminal: AuditDecisionUnavailable},
	ErrorCodeConflict:         {status: 409, jsonrpc: -32009, message: "request conflict", terminal: AuditDecisionDenied},
}

// APIError is a bounded, sanitized response error. Message is always the fixed
// text for Code; Reason is an allowlisted internal code used only in audit
// records and is never written to a response.
type APIError struct {
	Status            int
	Code              string
	Message           string
	Reason            string
	JSONRPCCode       int
	RetryAfterSeconds int
}

func (e *APIError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Is lets callers identify the stable rate-limited and unavailable sentinel
// classes without inspecting internal reason text.
func (e *APIError) Is(target error) bool {
	if e == nil {
		return false
	}
	if target == ErrRateLimited {
		return e.Code == ErrorCodeRateLimited
	}
	if target == ErrAuditUnavailable {
		return e.Code == ErrorCodeUnavailable && e.Reason == "audit_unavailable"
	}
	return false
}

func newAPIError(code, reason string) *APIError {
	spec, ok := apiErrorSpecs[code]
	if !ok {
		code = ErrorCodeUnavailable
		spec = apiErrorSpecs[code]
	}
	return &APIError{Status: spec.status, Code: code, Message: spec.message, Reason: reason, JSONRPCCode: spec.jsonrpc}
}

func canonicalAPIError(e *APIError) *APIError {
	if e == nil {
		return newAPIError(ErrorCodeUnavailable, "internal")
	}
	c := newAPIError(e.Code, e.Reason)
	if c.RetryAfterSeconds = e.RetryAfterSeconds; c.RetryAfterSeconds > 3600 {
		c.RetryAfterSeconds = 3600
	}
	if c.RetryAfterSeconds < 0 {
		c.RetryAfterSeconds = 0
	}
	return c
}

func errInvalidRequest(reason string) *APIError {
	return newAPIError(ErrorCodeInvalidRequest, reason)
}

func errUnauthorized(reason string) *APIError {
	return newAPIError(ErrorCodeUnauthorized, reason)
}

func errForbidden(reason string) *APIError {
	return newAPIError(ErrorCodeForbidden, reason)
}

func errNotFound(reason string) *APIError {
	return newAPIError(ErrorCodeNotFound, reason)
}

func errMethodNotAllowed(reason string) *APIError {
	return newAPIError(ErrorCodeMethodNotAllowed, reason)
}

func errPayloadTooLarge(reason string) *APIError {
	return newAPIError(ErrorCodePayloadTooLarge, reason)
}

func errResponseTooLarge(reason string) *APIError {
	return newAPIError(ErrorCodeResponseTooLarge, reason)
}

func errUnavailable(reason string) *APIError {
	return newAPIError(ErrorCodeUnavailable, reason)
}

func errConflict(reason string) *APIError {
	return newAPIError(ErrorCodeConflict, reason)
}

func errRateLimited(reason string, retryAfterSeconds int) *APIError {
	e := newAPIError(ErrorCodeRateLimited, reason)
	if retryAfterSeconds > 0 {
		if retryAfterSeconds > 3600 {
			retryAfterSeconds = 3600
		}
		e.RetryAfterSeconds = retryAfterSeconds
	}
	return e
}

// APIErrorFrom maps a lower-level transport, authentication or replay error to
// a sanitized gateway error without retaining any internal error text. Unknown
// errors fail closed as unavailable.
func APIErrorFrom(err error) *APIError {
	if err == nil {
		return nil
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return canonicalAPIError(apiErr)
	}
	switch {
	case errors.Is(err, ErrBodyTooLarge):
		return errPayloadTooLarge("body_too_large")
	case errors.Is(err, ErrReplay):
		return errUnauthorized("replay_detected")
	case errors.Is(err, ErrRateLimited):
		return errRateLimited("rate_limited", 1)
	case errors.Is(err, ErrAuditUnavailable):
		return errUnavailable("audit_unavailable")
	case errors.Is(err, ErrUnauthorized):
		return errUnauthorized("unauthenticated")
	case errors.Is(err, ErrTransport):
		return errForbidden("transport_refused")
	case errors.Is(err, ErrReplayUnavailable):
		return errUnavailable("replay_unavailable")
	case errors.Is(err, ErrRegistryUnavailable):
		return errUnavailable("registry_unavailable")
	case errors.Is(err, ErrSubmissionConflict):
		return errConflict("native_conflict")
	case errors.Is(err, ErrSubmissionUnavailable):
		return errUnavailable("native_unavailable")
	default:
		return errUnavailable("internal")
	}
}

func auditDecisionForError(code string) string {
	spec, ok := apiErrorSpecs[code]
	if !ok {
		return AuditDecisionUnavailable
	}
	return spec.terminal
}
