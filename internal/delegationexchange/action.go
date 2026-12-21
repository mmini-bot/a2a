package delegationexchange

import (
	"strings"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// ActionType is the delegation action document type (section 3.6).
const ActionType = "delegation.action"

// TextContentType is the only content type the three v1 parameter schemas
// allow.
const TextContentType = "text/plain; charset=utf-8"

var actionMembers = []string{"v", "type", "domain", "request_id",
	"idempotency_key", "subject_node", "subject_agent", "represented_agent",
	"audience_node", "destination_node", "destination_agent", "operation",
	"message_kind", "payload_digest", "parameters"}

// schemaKinds ties each parameter schema to its one v1 operation and message
// kind (sections 3.5 and 3.6).
var schemaKinds = map[string]struct{ operation, kind string }{
	"text":  {"send.text", "msg.text"},
	"task":  {"send.task", "msg.task"},
	"reply": {"send.reply", "msg.reply"},
}

var (
	textParams  = []string{"v", "schema", "content_type"}
	replyParams = []string{"v", "schema", "content_type", "in_reply_to", "correlation_id"}
)

// Action is the immutable authorization-relevant representation of the
// requested operation (section 3.6). Parameters carries the exact versioned
// parameter object of the schema named by Parameters.Schema.
type Action struct {
	V                int        `json:"v"`
	Type             string     `json:"type"`
	Domain           string     `json:"domain"`
	RequestID        string     `json:"request_id"`
	IdempotencyKey   string     `json:"idempotency_key"`
	SubjectNode      string     `json:"subject_node"`
	SubjectAgent     string     `json:"subject_agent"`
	RepresentedAgent string     `json:"represented_agent"`
	AudienceNode     string     `json:"audience_node"`
	DestinationNode  string     `json:"destination_node"`
	DestinationAgent string     `json:"destination_agent"`
	Operation        string     `json:"operation"`
	MessageKind      string     `json:"message_kind"`
	PayloadDigest    string     `json:"payload_digest"`
	Parameters       Parameters `json:"parameters"`
}

// Parameters is the versioned parameter object. Only the members of the
// selected schema may be present; the strict decoder enforces that per schema
// before this struct is filled.
type Parameters struct {
	V             int     `json:"v"`
	Schema        string  `json:"schema"`
	ContentType   string  `json:"content_type"`
	InReplyTo     string  `json:"in_reply_to,omitempty"`
	CorrelationID *string `json:"correlation_id,omitempty"`
}

// ParseAction checks the action document strictly (section 3.6): unknown,
// duplicate, wrong-case, missing, null and wrong-type members refused, the
// parameter object must contain exactly the members of its schema.
func ParseAction(raw []byte) (*Action, error) {
	if err := checkSize(raw, MaxIssuanceBytes); err != nil {
		return nil, err
	}
	var a Action
	if _, err := strictObject(raw, actionMembers); err != nil {
		return nil, err
	}
	x, err := jcs.Decode(raw)
	if err != nil {
		return nil, invalidf("%v", err)
	}
	doc := x.(map[string]any)
	params, ok := doc["parameters"].(map[string]any)
	if !ok {
		return nil, invalidf("parameters must be an object")
	}
	schema, _ := params["schema"].(string)
	switch schema {
	case "text", "task":
		if err := exactlyMembers(params, textParams); err != nil {
			return nil, err
		}
	case "reply":
		if err := exactlyMembers(params, replyParams); err != nil {
			return nil, err
		}
	default:
		return nil, invalidf("parameters.schema must be text, task or reply")
	}
	if err := jcs.Unmarshal(raw, &a); err != nil {
		return nil, invalidf("%v", err)
	}
	if err := a.validate(); err != nil {
		return nil, err
	}
	return &a, nil
}

// Digest is the action digest: D(action) = H(JCS(action)).
func (a *Action) Digest() (string, error) {
	if a == nil {
		return "", invalidf("nil action")
	}
	if err := a.validate(); err != nil {
		return "", err
	}
	body, err := jcs.Marshal(a)
	if err != nil {
		return "", invalidf("%v", err)
	}
	return digestHex(body), nil
}

func (a *Action) validate() error {
	if a.V != Version || a.Type != ActionType {
		return invalidf("expected delegation.action version 1")
	}
	if !validIdentityText(a.Domain) {
		return invalidf("domain must be nonempty UTF-8 within %d bytes without whitespace or control characters", MaxIdentityBytes)
	}
	if ids.ValidateUUIDv7(a.RequestID) != nil || a.RequestID != strings.ToLower(a.RequestID) {
		return invalidf("request_id must be a lowercase UUIDv7")
	}
	if a.IdempotencyKey != a.RequestID {
		return invalidf("idempotency_key must equal request_id")
	}
	for _, node := range []string{a.SubjectNode, a.AudienceNode, a.DestinationNode} {
		if !identity.ValidNodeID(node) {
			return invalidf("invalid node ID")
		}
	}
	if a.AudienceNode != a.DestinationNode {
		return invalidf("audience_node must equal destination_node")
	}
	for _, agent := range []string{a.SubjectAgent, a.RepresentedAgent, a.DestinationAgent} {
		if !identity.ValidAgentName(agent) {
			return invalidf("invalid agent name")
		}
	}
	kind, ok := operationKinds[a.Operation]
	if !ok || a.MessageKind != kind {
		return invalidf("invalid operation or message_kind")
	}
	if !digestRe.MatchString(a.PayloadDigest) {
		return invalidf("payload_digest must be a sha256 digest")
	}
	return a.validateParameters()
}

func (a *Action) validateParameters() error {
	p := a.Parameters
	expected, ok := schemaKinds[p.Schema]
	if !ok {
		return invalidf("parameters.schema must be text, task or reply")
	}
	if expected.operation != a.Operation || expected.kind != a.MessageKind {
		return invalidf("parameters.schema does not match the operation")
	}
	if p.V != 1 {
		return invalidf("parameters.v must be 1")
	}
	if p.ContentType != TextContentType {
		return invalidf("parameters.content_type must be %q", TextContentType)
	}
	switch p.Schema {
	case "reply":
		if ids.ValidateUUIDv7(p.InReplyTo) != nil || p.InReplyTo != strings.ToLower(p.InReplyTo) {
			return invalidf("parameters.in_reply_to must be a lowercase UUIDv7")
		}
		if p.CorrelationID == nil || !utf8.ValidString(*p.CorrelationID) {
			return invalidf("parameters.correlation_id must be a UTF-8 string")
		}
		if len(*p.CorrelationID) > MaxIdentityBytes {
			return invalidf("parameters.correlation_id exceeds %d bytes", MaxIdentityBytes)
		}
	default:
		if p.InReplyTo != "" || p.CorrelationID != nil {
			return invalidf("text and task parameters carry no reply members")
		}
	}
	return nil
}

// exactlyMembers requires the decoded object to contain exactly the listed
// members, none null.
func exactlyMembers(obj map[string]any, names []string) error {
	if len(obj) != len(names) {
		return invalidf("parameters must contain exactly %d members", len(names))
	}
	for _, name := range names {
		v, present := obj[name]
		if !present || v == nil {
			return invalidf("parameters: missing or null member %q", name)
		}
	}
	return nil
}
