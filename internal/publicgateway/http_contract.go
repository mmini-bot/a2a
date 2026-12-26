package publicgateway

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/mmini-bot/a2a/internal/config"
)

// Route is the closed set of HTTP routes a public gateway request may reach.
// Everything else, including every local management path, is not found.
type Route string

const (
	RouteRPC       Route = "rpc"
	RouteAgentCard Route = "agent_card"
	RoutePreflight Route = "preflight"
)

var gatewayIdentityHeaders = map[string]bool{
	"authorization":        true,
	"proxy-authorization":  true,
	"x-a2a-caller":         true,
	"x-a2a-agent":          true,
	"x-a2a-admin":          true,
	"x-a2a-from":           true,
	"x-a2a-from-agent":     true,
	"x-a2a-principal":      true,
	"x-a2a-role":           true,
	"x-a2a-delegation":     true,
	"x-remote-user":        true,
	"x-authenticated-user": true,
}

var gatewayAuthHeaders = map[string]bool{
	strings.ToLower(HeaderKey):       true,
	strings.ToLower(HeaderTimestamp): true,
	strings.ToLower(HeaderNonce):     true,
	strings.ToLower(HeaderSignature): true,
}

// RequestContract enforces the HTTP route, canonical method/path, content
// type, content encoding and header contract from section 6.1 before a body is
// parsed. It shares no route table with the daemon local API.
type RequestContract struct {
	cfg         config.PublicGatewayConfig
	limits      config.PublicGatewayLimitsConfig
	cardEnabled bool
	origins     []string
}

func NewRequestContract(cfg config.PublicGatewayConfig) (*RequestContract, error) {
	if cfg.ParseError() != nil || !validGatewayID(cfg.GatewayID) {
		return nil, errors.New("public gateway HTTP contract configuration is invalid")
	}
	return &RequestContract{
		cfg:         cfg,
		limits:      effectiveLimits(cfg.Limits),
		cardEnabled: cfg.Card.Enabled,
		origins:     slices.Clone(cfg.AllowedOrigins),
	}, nil
}

func headerValuesCaseInsensitive(h http.Header, lowerName string) ([]string, bool) {
	var values []string
	found := false
	for name, vals := range h {
		if strings.ToLower(name) != lowerName {
			continue
		}
		found = true
		values = append(values, vals...)
	}
	return values, found
}

func (c *RequestContract) checkHeaders(r *http.Request) *APIError {
	budget := c.limits.MaxHeaderBytes - len("Host: ") - len(r.Host) - 2
	if budget < 0 {
		return errPayloadTooLarge("headers_too_large")
	}
	seen := make(map[string]bool, len(r.Header))
	for name, values := range r.Header {
		lower := strings.ToLower(name)
		if seen[lower] {
			return errInvalidRequest("duplicate_header")
		}
		seen[lower] = true
		if len(values) == 0 {
			return errInvalidRequest("invalid_header")
		}
		for _, value := range values {
			budget -= len(name) + len(value) + 4
			if budget < 0 {
				return errPayloadTooLarge("headers_too_large")
			}
			if strings.ContainsAny(value, "\r\n\x00") {
				return errInvalidRequest("invalid_header")
			}
		}
	}
	return nil
}

func (c *RequestContract) checkRPC(r *http.Request) *APIError {
	for name, values := range r.Header {
		lower := strings.ToLower(name)
		if gatewayIdentityHeaders[lower] {
			return errInvalidRequest("identity_header_not_allowed")
		}
		if strings.HasPrefix(lower, "x-a2a-") {
			if !gatewayAuthHeaders[lower] || len(values) != 1 || values[0] == "" {
				return errInvalidRequest("invalid_auth_header")
			}
		}
	}
	if origins, found := headerValuesCaseInsensitive(r.Header, "origin"); found {
		if len(origins) != 1 || origins[0] == "" || !slices.Contains(c.origins, origins[0]) {
			return errForbidden("origin_denied")
		}
	}
	contentTypes, found := headerValuesCaseInsensitive(r.Header, "content-type")
	if !found || len(contentTypes) != 1 || contentTypes[0] != "application/json" {
		return errInvalidRequest("invalid_content_type")
	}
	if encodings, found := headerValuesCaseInsensitive(r.Header, "content-encoding"); found {
		if len(encodings) != 1 || encodings[0] != "identity" {
			return errInvalidRequest("unsupported_content_encoding")
		}
	}
	if accepts, found := headerValuesCaseInsensitive(r.Header, "accept"); found {
		if len(accepts) == 0 {
			return errInvalidRequest("invalid_accept")
		}
		for _, value := range accepts {
			if value == "" {
				return errInvalidRequest("invalid_accept")
			}
		}
		if !acceptPermitsJSON(strings.Join(accepts, ",")) {
			return errInvalidRequest("invalid_accept")
		}
	}
	if _, found := headerValuesCaseInsensitive(r.Header, "trailer"); found || len(r.Trailer) != 0 {
		return errInvalidRequest("unsupported_trailer")
	}
	if len(r.TransferEncoding) > 1 || (len(r.TransferEncoding) == 1 && r.TransferEncoding[0] != "chunked") {
		return errInvalidRequest("unsupported_transfer_encoding")
	}
	if encodings, found := headerValuesCaseInsensitive(r.Header, "transfer-encoding"); found {
		if len(encodings) != 1 || encodings[0] != "chunked" {
			return errInvalidRequest("unsupported_transfer_encoding")
		}
	}
	if r.ContentLength < -1 {
		return errInvalidRequest("invalid_content_length")
	}
	if r.ContentLength > int64(c.limits.MaxBodyBytes) {
		return errPayloadTooLarge("body_too_large")
	}
	if r.Body == nil {
		return errInvalidRequest("missing_body")
	}
	return nil
}

// checkPreflight implements the request-side CORS contract. Only OPTIONS /rpc
// with exactly one Origin matching the configured exact allowlist is a
// preflight; authentication headers and a body are not required and the
// preflight route never authorizes a subsequent POST /rpc. The transport layer
// must answer RoutePreflight with 204 No Content, Access-Control-Allow-Origin
// echoing that exact validated origin, Access-Control-Allow-Methods "POST,
// OPTIONS", Access-Control-Allow-Headers covering the gateway auth headers plus
// Content-Type and Accept, Vary: Origin, and no credentials header. Denied
// preflights emit no CORS response headers. This slice exposes no listener or
// CORS response writer; the route classification is covered by contract tests.
func (c *RequestContract) checkPreflight(r *http.Request) *APIError {
	origins, found := headerValuesCaseInsensitive(r.Header, "origin")
	if !found || len(origins) != 1 || origins[0] == "" || !slices.Contains(c.origins, origins[0]) {
		return errForbidden("origin_denied")
	}
	if methods, found := headerValuesCaseInsensitive(r.Header, "access-control-request-method"); found {
		if len(methods) != 1 || methods[0] != http.MethodPost {
			return errInvalidRequest("invalid_preflight")
		}
	}
	return nil
}

// Check classifies one HTTP request into the closed gateway route set and
// validates the cheap contract checks. It performs no authentication and reads
// no body. A disabled gateway, an unknown path, a query string, a legacy
// alias, or any management path never yields an RPC route.
func (c *RequestContract) Check(r *http.Request) (Route, *APIError) {
	if c == nil || !c.cfg.Enabled {
		return "", errNotFound("gateway_disabled")
	}
	if r == nil || r.URL == nil {
		return "", errInvalidRequest("invalid_request_target")
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || r.URL.RawFragment != "" ||
		r.URL.Opaque != "" || r.URL.RawPath != "" || strings.ContainsAny(r.RequestURI, "?#") {
		return "", errInvalidRequest("query_not_allowed")
	}
	if r.RequestURI != "" {
		if !strings.HasPrefix(r.RequestURI, "/") || r.RequestURI != r.URL.Path {
			return "", errInvalidRequest("noncanonical_target")
		}
	}
	if r.Method == "" || r.URL.Path == "" {
		return "", errInvalidRequest("invalid_request_target")
	}
	if apiErr := c.checkHeaders(r); apiErr != nil {
		return "", apiErr
	}
	switch r.URL.Path {
	case GatewayRPCPath:
		switch r.Method {
		case http.MethodPost:
			if apiErr := c.checkRPC(r); apiErr != nil {
				return "", apiErr
			}
			return RouteRPC, nil
		case http.MethodOptions:
			if apiErr := c.checkPreflight(r); apiErr != nil {
				return "", apiErr
			}
			return RoutePreflight, nil
		default:
			return "", errMethodNotAllowed("method_not_allowed")
		}
	case GatewayCardPath:
		if !c.cardEnabled {
			return "", errNotFound("not_found")
		}
		if r.Method != http.MethodGet {
			return "", errMethodNotAllowed("method_not_allowed")
		}
		return RouteAgentCard, nil
	default:
		return "", errNotFound("not_found")
	}
}
