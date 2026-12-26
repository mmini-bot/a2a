package publicgateway

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// Fixed gateway API contract identifiers and limits.
const (
	GatewayRPCPath             = "/rpc"
	GatewayCardPath            = "/.well-known/agent-card.json"
	GatewayMethodSend          = "message/send"
	GatewayOperationSend       = "message/send"
	GatewayTextContentType     = "text/plain; charset=utf-8"
	GatewayMessageKind         = "msg.text"
	GatewayMaxJSONIDLength     = 64
	GatewayMinDeadlineSeconds  = 1
	maxGatewayJSONDepth        = 16
	maxGatewayJSONMembers      = 256
	maxGatewayJSONArrayLength  = 64
	maxGatewayJSONStringCount  = 256
	gatewayMaxSafeInteger      = int64(1<<53 - 1)
	gatewayMessagePartTextKind = "text"
	// GatewayMaxTextParts is the fixed schema maximum of 1-8 text parts.
	// Operator configuration may lower the accepted count but never raise it.
	GatewayMaxTextParts = 8
)

// JSONID is a validated JSON-RPC identifier: either a bounded safe ASCII
// string or an interoperable safe integer. It marshals back to the exact JSON
// type of the validated value.
type JSONID struct {
	IsString bool
	String   string
	Int      int64
}

func (id JSONID) valid() bool {
	if id.IsString {
		return validBoundedASCII(id.String, GatewayMaxJSONIDLength)
	}
	return id.Int >= -gatewayMaxSafeInteger && id.Int <= gatewayMaxSafeInteger
}

func (id JSONID) MarshalJSON() ([]byte, error) {
	if id.IsString {
		return json.Marshal(id.String)
	}
	return []byte(strconv.FormatInt(id.Int, 10)), nil
}

func (id *JSONID) UnmarshalJSON(data []byte) error {
	if len(data) == 0 {
		return errors.New("empty JSON-RPC id")
	}
	if data[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil || !validBoundedASCII(s, GatewayMaxJSONIDLength) {
			return errors.New("invalid JSON-RPC string id")
		}
		*id = JSONID{IsString: true, String: s}
		return nil
	}
	if data[0] == '-' || (data[0] >= '0' && data[0] <= '9') {
		s := string(data)
		if strings.ContainsAny(s, ".eE") {
			return errors.New("invalid JSON-RPC integer id")
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < -gatewayMaxSafeInteger || n > gatewayMaxSafeInteger || strconv.FormatInt(n, 10) != s {
			return errors.New("invalid JSON-RPC integer id")
		}
		*id = JSONID{Int: n}
		return nil
	}
	return errors.New("invalid JSON-RPC id type")
}

// SendRequest is the validated, closed message/send request understood by the
// gateway API. It carries only fields from the strict section 6 schema.
type SendRequest struct {
	ID           JSONID
	MessageID    string
	ContextID    string
	HasContextID bool
	Parts        []string
	Text         string
	TextBytes    int
	Peer         Destination
	HasPeer      bool
	Deadline     time.Time
	HasDeadline  bool
}

func boundedInt(value, fallback, maximum int) int {
	if value <= 0 {
		return fallback
	}
	if value > maximum {
		return maximum
	}
	return value
}

// effectiveLimits resolves operator limits to bounded values. A missing or
// invalid value never means unlimited: it falls back to the approved default
// or is clamped to the fixed hard maximum.
func effectiveLimits(l config.PublicGatewayLimitsConfig) config.PublicGatewayLimitsConfig {
	d := config.DefaultPublicGatewayLimits()
	out := config.PublicGatewayLimitsConfig{
		MaxHeaderBytes:                     boundedInt(l.MaxHeaderBytes, d.MaxHeaderBytes, MaxHeaderBytes),
		MaxBodyBytes:                       boundedInt(l.MaxBodyBytes, d.MaxBodyBytes, MaxBodyBytes),
		MaxTextBytes:                       boundedInt(l.MaxTextBytes, d.MaxTextBytes, MaxTextBytes),
		MaxResponseBytes:                   boundedInt(l.MaxResponseBytes, d.MaxResponseBytes, MaxResponseBytes),
		MaxParts:                           boundedInt(l.MaxParts, d.MaxParts, MaxParts),
		MaxContextIDBytes:                  boundedInt(l.MaxContextIDBytes, d.MaxContextIDBytes, MaxContextIDBytes),
		ReadHeaderTimeoutSeconds:           boundedInt(l.ReadHeaderTimeoutSeconds, d.ReadHeaderTimeoutSeconds, MaxTimeoutSeconds),
		ReadBodyTimeoutSeconds:             boundedInt(l.ReadBodyTimeoutSeconds, d.ReadBodyTimeoutSeconds, MaxTimeoutSeconds),
		HandlerTimeoutSeconds:              boundedInt(l.HandlerTimeoutSeconds, d.HandlerTimeoutSeconds, MaxTimeoutSeconds),
		WriteTimeoutSeconds:                boundedInt(l.WriteTimeoutSeconds, d.WriteTimeoutSeconds, MaxTimeoutSeconds),
		IdleTimeoutSeconds:                 boundedInt(l.IdleTimeoutSeconds, d.IdleTimeoutSeconds, MaxTimeoutSeconds),
		MaxConnections:                     boundedInt(l.MaxConnections, d.MaxConnections, MaxConnections),
		MaxInflightGlobal:                  boundedInt(l.MaxInflightGlobal, d.MaxInflightGlobal, MaxInflightGlobal),
		MaxInflightPerCaller:               boundedInt(l.MaxInflightPerCaller, d.MaxInflightPerCaller, MaxInflightPerCaller),
		RatePerCallerPerMinute:             boundedInt(l.RatePerCallerPerMinute, d.RatePerCallerPerMinute, MaxRatePerMinute),
		BurstPerCaller:                     boundedInt(l.BurstPerCaller, d.BurstPerCaller, MaxBurst),
		RateUnauthenticatedPerSourcePerMin: boundedInt(l.RateUnauthenticatedPerSourcePerMin, d.RateUnauthenticatedPerSourcePerMin, MaxRatePerMinute),
		BurstUnauthenticatedPerSource:      boundedInt(l.BurstUnauthenticatedPerSource, d.BurstUnauthenticatedPerSource, MaxBurst),
		MaxPendingPerCaller:                boundedInt(l.MaxPendingPerCaller, d.MaxPendingPerCaller, MaxPendingPerCaller),
		GatewayQueueSharePercent:           boundedInt(l.GatewayQueueSharePercent, d.GatewayQueueSharePercent, MaxQueueSharePercent),
		MaxDeadlineSeconds:                 boundedInt(l.MaxDeadlineSeconds, d.MaxDeadlineSeconds, MaxDeadlineSeconds),
		DefaultDeadlineSeconds:             boundedInt(l.DefaultDeadlineSeconds, d.DefaultDeadlineSeconds, MaxDeadlineSeconds),
	}
	if out.MaxTextBytes > out.MaxBodyBytes {
		out.MaxTextBytes = out.MaxBodyBytes
	}
	if out.DefaultDeadlineSeconds > out.MaxDeadlineSeconds {
		out.DefaultDeadlineSeconds = out.MaxDeadlineSeconds
	}
	if out.MaxInflightPerCaller > out.MaxInflightGlobal {
		out.MaxInflightPerCaller = out.MaxInflightGlobal
	}
	if out.BurstPerCaller > out.RatePerCallerPerMinute {
		out.BurstPerCaller = out.RatePerCallerPerMinute
	}
	if out.BurstUnauthenticatedPerSource > out.RateUnauthenticatedPerSourcePerMin {
		out.BurstUnauthenticatedPerSource = out.RateUnauthenticatedPerSourcePerMin
	}
	return out
}

// validBoundedASCII reports whether s is 1..max bytes from the documented safe
// identifier set used for JSON-RPC ids, contextId and other bounded tokens.
func validBoundedASCII(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '_' || c == '-' || c == '.' || c == ':':
		default:
			return false
		}
	}
	return true
}

func hasDisallowedControl(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if r == 0 || r == 0x7f || (r < 0x20 && r != '\t' && r != '\n' && r != '\r') {
			return true
		}
	}
	return false
}

// validMessageID accepts only canonical lowercase UUIDv4 or UUIDv7 strings.
func validMessageID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			c := s[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
	}
	if s[14] != '4' && s[14] != '7' {
		return false
	}
	switch s[19] {
	case '8', '9', 'a', 'b':
		return true
	}
	return false
}

// ParseDestination parses the exact destination selector syntax: a canonical
// roster node ID, or node/agent with a valid non-operator agent name. Unknown
// or ambiguous forms are rejected rather than guessed.
func ParseDestination(s string) (Destination, bool) {
	if len(s) == 0 || len(s) > 128 || hasDisallowedControl(s) {
		return Destination{}, false
	}
	switch strings.Count(s, "/") {
	case 0:
		if !identity.ValidNodeID(s) {
			return Destination{}, false
		}
		return Destination{Node: s}, true
	case 1:
		node, agent, _ := strings.Cut(s, "/")
		if !identity.ValidNodeID(node) || !agenttok.ValidAgent(agent) || agent == agenttok.OperatorAgent {
			return Destination{}, false
		}
		return Destination{Node: node, Agent: agent}, true
	default:
		return Destination{}, false
	}
}

func (d Destination) String() string {
	if d.Agent == "" {
		return d.Node
	}
	return d.Node + "/" + d.Agent
}

func (d Destination) valid() bool {
	if !identity.ValidNodeID(d.Node) {
		return false
	}
	if d.Agent == "" {
		return true
	}
	return agenttok.ValidAgent(d.Agent) && d.Agent != agenttok.OperatorAgent
}

func parseJSONID(value any) (JSONID, bool) {
	switch v := value.(type) {
	case string:
		if !validBoundedASCII(v, GatewayMaxJSONIDLength) {
			return JSONID{}, false
		}
		return JSONID{IsString: true, String: v}, true
	case json.Number:
		s := string(v)
		// Reject fraction and exponent forms even when their value is integral:
		// the contract accepts an integer JSON type, not a float literal.
		if strings.ContainsAny(s, ".eE") {
			return JSONID{}, false
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < -gatewayMaxSafeInteger || n > gatewayMaxSafeInteger || strconv.FormatInt(n, 10) != s {
			return JSONID{}, false
		}
		return JSONID{Int: n}, true
	default:
		return JSONID{}, false
	}
}

type jsonCounts struct {
	members int
	strings int
}

func inspectJSONValue(v any, depth int, limits config.PublicGatewayLimitsConfig, counts *jsonCounts) *APIError {
	if depth > maxGatewayJSONDepth {
		return errInvalidRequest("json_depth")
	}
	switch x := v.(type) {
	case nil, bool, json.Number:
		return nil
	case string:
		counts.strings++
		if counts.strings > maxGatewayJSONStringCount || len(x) > limits.MaxBodyBytes || hasDisallowedControl(x) {
			return errInvalidRequest("invalid_json")
		}
		return nil
	case []any:
		if len(x) > maxGatewayJSONArrayLength {
			return errInvalidRequest("json_bounds")
		}
		for _, item := range x {
			if apiErr := inspectJSONValue(item, depth+1, limits, counts); apiErr != nil {
				return apiErr
			}
		}
		return nil
	case map[string]any:
		counts.members += len(x)
		if counts.members > maxGatewayJSONMembers {
			return errInvalidRequest("json_bounds")
		}
		for k, item := range x {
			counts.strings++
			if counts.strings > maxGatewayJSONStringCount || len(k) > limits.MaxBodyBytes || hasDisallowedControl(k) {
				return errInvalidRequest("invalid_json")
			}
			if apiErr := inspectJSONValue(item, depth+1, limits, counts); apiErr != nil {
				return apiErr
			}
		}
		return nil
	default:
		return errInvalidRequest("invalid_json")
	}
}

func unknownField(m map[string]any, allowed map[string]bool) bool {
	for k := range m {
		if !allowed[k] {
			return true
		}
	}
	return false
}

// ParseSendRequest strictly validates one JSON-RPC message/send body. Every
// refusal is a fixed sanitized APIError; no parser detail, field value or raw
// input is placed in the response. limits are clamped to safe defaults and the
// fixed hard maxima when zero or out of range.
func ParseSendRequest(body []byte, limits config.PublicGatewayLimitsConfig) (*SendRequest, *APIError) {
	l := effectiveLimits(limits)
	if len(body) == 0 {
		return nil, errInvalidRequest("empty_body")
	}
	if len(body) > l.MaxBodyBytes {
		return nil, errPayloadTooLarge("body_too_large")
	}
	decoded, err := jcs.Decode(body)
	if err != nil {
		return nil, errInvalidRequest("invalid_json")
	}
	counts := &jsonCounts{}
	if apiErr := inspectJSONValue(decoded, 1, l, counts); apiErr != nil {
		return nil, apiErr
	}
	root, ok := decoded.(map[string]any)
	if !ok {
		return nil, errInvalidRequest("request_not_object")
	}
	if unknownField(root, map[string]bool{"jsonrpc": true, "method": true, "id": true, "params": true}) {
		return nil, errInvalidRequest("unknown_field")
	}
	version, ok := root["jsonrpc"].(string)
	if !ok || version != "2.0" {
		return nil, errInvalidRequest("invalid_jsonrpc_version")
	}
	method, ok := root["method"].(string)
	if !ok || method != GatewayMethodSend {
		return nil, errInvalidRequest("unsupported_method")
	}
	idValue, ok := root["id"]
	if !ok {
		return nil, errInvalidRequest("invalid_id")
	}
	id, ok := parseJSONID(idValue)
	if !ok {
		return nil, errInvalidRequest("invalid_id")
	}
	paramsValue, ok := root["params"]
	if !ok {
		return nil, errInvalidRequest("invalid_params")
	}
	params, ok := paramsValue.(map[string]any)
	if !ok {
		return nil, errInvalidRequest("invalid_params")
	}
	if unknownField(params, map[string]bool{"message": true}) {
		return nil, errInvalidRequest("unknown_field")
	}
	messageValue, ok := params["message"]
	if !ok {
		return nil, errInvalidRequest("invalid_message")
	}
	message, ok := messageValue.(map[string]any)
	if !ok {
		return nil, errInvalidRequest("invalid_message")
	}
	if unknownField(message, map[string]bool{
		"role": true, "contextId": true, "messageId": true, "parts": true, "metadata": true,
	}) {
		return nil, errInvalidRequest("unknown_field")
	}
	role, ok := message["role"].(string)
	if !ok || role != "user" {
		return nil, errInvalidRequest("invalid_role")
	}
	req := &SendRequest{ID: id}
	if contextValue, present := message["contextId"]; present {
		contextID, ok := contextValue.(string)
		maxContext := l.MaxContextIDBytes
		if maxContext > MaxContextIDBytes {
			maxContext = MaxContextIDBytes
		}
		if !ok || !validBoundedASCII(contextID, maxContext) {
			return nil, errInvalidRequest("invalid_context_id")
		}
		req.ContextID, req.HasContextID = contextID, true
	}
	if messageIDValue, present := message["messageId"]; present {
		messageID, ok := messageIDValue.(string)
		if !ok || !validMessageID(messageID) {
			return nil, errInvalidRequest("invalid_message_id")
		}
		req.MessageID = messageID
	}
	partsValue, ok := message["parts"]
	if !ok {
		return nil, errInvalidRequest("invalid_parts")
	}
	parts, ok := partsValue.([]any)
	if !ok || len(parts) == 0 {
		return nil, errInvalidRequest("invalid_parts")
	}
	maxParts := l.MaxParts
	if maxParts > GatewayMaxTextParts {
		maxParts = GatewayMaxTextParts
	}
	if len(parts) > maxParts {
		return nil, errInvalidRequest("invalid_parts")
	}
	var text strings.Builder
	req.Parts = make([]string, 0, len(parts))
	for i, partValue := range parts {
		part, ok := partValue.(map[string]any)
		if !ok {
			return nil, errInvalidRequest("invalid_part")
		}
		if unknownField(part, map[string]bool{"kind": true, "text": true}) {
			return nil, errInvalidRequest("unknown_field")
		}
		kind, ok := part["kind"].(string)
		if !ok || kind != gatewayMessagePartTextKind {
			return nil, errInvalidRequest("invalid_part")
		}
		textValue, ok := part["text"].(string)
		if !ok || textValue == "" || hasDisallowedControl(textValue) {
			return nil, errInvalidRequest("invalid_text")
		}
		if len(textValue) > l.MaxTextBytes {
			return nil, errPayloadTooLarge("text_too_large")
		}
		if i > 0 {
			if text.Len()+1 > l.MaxTextBytes {
				return nil, errPayloadTooLarge("text_too_large")
			}
			text.WriteByte('\n')
		}
		if text.Len()+len(textValue) > l.MaxTextBytes {
			return nil, errPayloadTooLarge("text_too_large")
		}
		text.WriteString(textValue)
		req.Parts = append(req.Parts, textValue)
	}
	req.Text = text.String()
	req.TextBytes = len(req.Text)
	if req.TextBytes == 0 || req.TextBytes > l.MaxTextBytes {
		return nil, errPayloadTooLarge("text_too_large")
	}
	if metadataValue, present := message["metadata"]; present {
		metadata, ok := metadataValue.(map[string]any)
		if !ok {
			return nil, errInvalidRequest("invalid_metadata")
		}
		if unknownField(metadata, map[string]bool{"peer": true, "deadline": true}) {
			return nil, errInvalidRequest("unknown_field")
		}
		if peerValue, present := metadata["peer"]; present {
			peer, ok := peerValue.(string)
			if !ok {
				return nil, errInvalidRequest("invalid_peer")
			}
			destination, ok := ParseDestination(peer)
			if !ok {
				return nil, errInvalidRequest("invalid_peer")
			}
			req.Peer, req.HasPeer = destination, true
		}
		if deadlineValue, present := metadata["deadline"]; present {
			deadlineText, ok := deadlineValue.(string)
			if !ok {
				return nil, errInvalidRequest("invalid_deadline")
			}
			deadline, ok := timestamp(deadlineText)
			if !ok {
				return nil, errInvalidRequest("invalid_deadline")
			}
			req.Deadline, req.HasDeadline = deadline, true
		}
	}
	return req, nil
}
