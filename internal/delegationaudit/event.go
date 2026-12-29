// Package delegationaudit defines offline protected admission audit documents.
package delegationaudit

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

const MaxEventBytes = 16 * 1024

var (
	ErrInvalid = errors.New("invalid delegation audit event")
	kidRE      = regexp.MustCompile("^sha256:[0-9a-f]{32}$")
	digestRE   = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
	reasonRE   = regexp.MustCompile("^[a-z0-9_]{1,64}$")
)

// Event always includes all members. Empty strings represent unestablished values.
type Event struct {
	EventTime           string `json:"event_time"`
	EventID             string `json:"event_id"`
	ReceiverNode        string `json:"receiver_node"`
	AuthenticatedNode   string `json:"authenticated_node"`
	AuthenticatedCaller string `json:"authenticated_caller"`
	CallerKID           string `json:"caller_kid"`
	Issuer              string `json:"issuer"`
	IssuerKID           string `json:"issuer_kid"`
	RepresentedAgent    string `json:"represented_agent"`
	DestinationAgent    string `json:"destination_agent"`
	Operation           string `json:"operation"`
	MessageKind         string `json:"message_kind"`
	RequestID           string `json:"request_id"`
	MsgID               string `json:"msg_id"`
	ActionDigest        string `json:"action_digest"`
	CredentialReference string `json:"credential_reference"`
	RuleID              string `json:"rule_id"`
	RosterSeq           uint64 `json:"roster_seq"`
	RosterDigest        string `json:"roster_digest"`
	PolicySeq           uint64 `json:"policy_seq"`
	PolicyDigest        string `json:"policy_digest"`
	RevocationSequence  uint64 `json:"revocation_sequence"`
	FreshnessClass      string `json:"freshness_class"`
	Decision            string `json:"decision"`
	Reason              string `json:"reason"`
	VerificationStage   string `json:"verification_stage"`
}

func invalid(field string) error { return fmt.Errorf("%w: %s", ErrInvalid, field) }

// Parse requires one complete object with exact member names.
func Parse(raw []byte) (*Event, error) {
	if len(raw) > MaxEventBytes {
		return nil, invalid("size limit")
	}
	v, err := jcs.Decode(raw)
	if err != nil {
		return nil, invalid("malformed JSON")
	}
	obj, ok := v.(map[string]any)
	schema := reflect.TypeFor[Event]()
	if !ok || len(obj) != schema.NumField() {
		return nil, invalid("member set")
	}
	for i := 0; i < schema.NumField(); i++ {
		name := schema.Field(i).Tag.Get("json")
		if obj[name] == nil {
			return nil, invalid(name)
		}
	}
	// Decode the original tokens so uint64 rejects decimal and exponent forms.
	var e Event
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, invalid("member type")
	}
	if err := e.Validate(); err != nil {
		return nil, err
	}
	return &e, nil
}

func validID(s string) bool { return ids.ValidateUUIDv7(s) == nil && strings.ToLower(s) == s }

func validText(s string) bool {
	return len(s) > 0 && len(s) <= 128 && utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

func (e *Event) Validate() error {
	if e == nil {
		return invalid("nil event")
	}
	if !validID(e.EventID) {
		return invalid("event_id")
	}
	if t, err := ids.Parse(e.EventTime); err != nil || ids.Format(t) != e.EventTime {
		return invalid("event_time")
	}
	for _, s := range []string{e.ReceiverNode, e.AuthenticatedNode} {
		if s != "" && !identity.ValidNodeID(s) {
			return invalid("node")
		}
	}
	for _, s := range []string{e.AuthenticatedCaller, e.RepresentedAgent, e.DestinationAgent} {
		if s != "" && !identity.ValidAgentName(s) {
			return invalid("agent")
		}
	}
	for _, s := range []string{e.CallerKID, e.IssuerKID} {
		if s != "" && !kidRE.MatchString(s) {
			return invalid("key identifier")
		}
	}
	for _, s := range []string{e.Issuer, e.RuleID} {
		if s != "" && !validText(s) {
			return invalid("identity text")
		}
	}
	switch e.Operation {
	case "", "send.text", "send.task", "send.reply":
	default:
		return invalid("operation")
	}
	switch e.MessageKind {
	case "", "msg.text", "msg.task", "msg.reply":
	default:
		return invalid("message_kind")
	}
	if e.Operation != "" && e.MessageKind != "" && strings.TrimPrefix(e.Operation, "send.") != strings.TrimPrefix(e.MessageKind, "msg.") {
		return invalid("operation and message_kind mismatch")
	}
	if e.RequestID != "" && (!validID(e.RequestID) || e.RequestID == e.MsgID) {
		return invalid("request_id")
	}
	if e.MsgID != "" && !validID(e.MsgID) {
		return invalid("msg_id")
	}
	for _, s := range []string{e.ActionDigest, e.RosterDigest, e.PolicyDigest, e.CredentialReference} {
		if s != "" && !digestRE.MatchString(s) {
			return invalid("digest")
		}
	}
	// Match the integer range accepted by internal/jcs for in-memory events too.
	if e.RosterSeq >= 1<<53 || e.PolicySeq >= 1<<53 || e.RevocationSequence >= 1<<53 {
		return invalid("sequence outside JCS range")
	}
	if !reasonRE.MatchString(e.Reason) {
		return invalid("reason")
	}
	switch e.FreshnessClass {
	case "", "fresh", "bounded", "disabled":
	default:
		return invalid("freshness_class")
	}
	switch e.VerificationStage {
	case "limits", "exchange_auth", "envelope", "redelivery", "protection", "protected_envelope", "decrypt", "payload", "roster_policy", "issuer_keys", "credential", "action", "proof", "replay", "freshness", "commit", "receipt":
	default:
		return invalid("verification_stage")
	}
	switch e.Decision {
	case "admission":
		if e.ReceiverNode == "" || e.AuthenticatedNode == "" || e.AuthenticatedCaller == "" ||
			e.CallerKID == "" || e.Issuer == "" || e.IssuerKID == "" ||
			e.RepresentedAgent == "" || e.DestinationAgent == "" || e.FreshnessClass == "" ||
			e.Operation == "" || e.MessageKind == "" || e.RequestID == "" || e.MsgID == "" ||
			e.ActionDigest == "" || e.CredentialReference == "" || e.RuleID == "" ||
			e.RosterSeq == 0 || e.RosterDigest == "" || e.PolicySeq == 0 || e.PolicyDigest == "" {
			return invalid("incomplete admission")
		}
	case "fence":
		if e.ReceiverNode == "" || e.AuthenticatedNode == "" || e.RequestID == "" || e.MsgID == "" ||
			e.ActionDigest == "" || e.CredentialReference == "" || e.RuleID == "" ||
			e.VerificationStage != "commit" {
			return invalid("incomplete fence")
		}
	case "denial", "retry", "recovery", "redelivery":
	default:
		return invalid("decision")
	}
	return nil
}

func (e *Event) Canonical() ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	return jcs.Marshal(e)
}

func digest(raw []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) }

func (e *Event) Digest() (string, error) {
	raw, err := e.Canonical()
	if err != nil {
		return "", err
	}
	return digest(raw), nil
}

// CredentialReference identifies a credential without retaining its signed contents.
func CredentialReference(domain, issuer, id string) (string, error) {
	if !validText(domain) || !validText(issuer) || !validID(id) {
		return "", invalid("credential reference inputs")
	}
	raw, err := jcs.Marshal(map[string]string{"domain": domain, "issuer": issuer, "id": id})
	if err != nil {
		return "", err
	}
	return digest(raw), nil
}
