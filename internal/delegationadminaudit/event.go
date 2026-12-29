// Package delegationadminaudit defines administrative audit documents.
package delegationadminaudit

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

const MaxEventBytes = 8 * 1024

var (
	ErrInvalid = errors.New("invalid delegation audit event")
	kidRE      = regexp.MustCompile("^sha256:[0-9a-f]{32}$")
	digestRE   = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
	reasonRE   = regexp.MustCompile("^[a-z0-9_]{1,64}$")
)

const EventType = "delegation.admin_event"

// Event contains only whitelisted metadata and digests. Never include complete
// credentials, proofs, private keys, bearer tokens, issuance challenges, status
// responses, raw envelopes or application payloads.
type Event struct {
	V                  int    `json:"v"`
	Type               string `json:"type"`
	EventID            string `json:"event_id"`
	EventTime          string `json:"event_time"`
	ReceiverNode       string `json:"receiver_node"`
	ActorKID           string `json:"actor_kid"`
	Kind               string `json:"kind"`
	Domain             string `json:"domain"`
	SubjectNode        string `json:"subject_node"`
	SubjectAgent       string `json:"subject_agent"`
	CredentialID       string `json:"credential_id"`
	PolicySeq          uint64 `json:"policy_seq"`
	ProtectionRevision uint64 `json:"protection_revision"`
	FromState          string `json:"from_state"`
	ToState            string `json:"to_state"`
	Reason             string `json:"reason"`
	DetailDigest       string `json:"detail_digest"`
}

func invalid(field string) error { return fmt.Errorf("%w: %s", ErrInvalid, field) }

// ParseEvent accepts only the exact JCS representation. Comparing against the
// typed encoding also rejects aliases, duplicate, missing and unknown members.
func ParseEvent(raw []byte) (*Event, error) {
	if len(raw) > MaxEventBytes {
		return nil, invalid("size limit")
	}
	var e Event
	if json.Unmarshal(raw, &e) != nil {
		return nil, invalid("malformed event")
	}
	canonical, err := e.Canonical()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(raw, canonical) {
		return nil, invalid("noncanonical event")
	}
	return &e, nil
}

func Parse(raw []byte) (*Event, error) { return ParseEvent(raw) }

func validID(s string) bool { return ids.ValidateUUIDv7(s) == nil && strings.ToLower(s) == s }

func validText(s string) bool {
	return len(s) > 0 && len(s) <= 128 && utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

func strength(state string) int {
	switch state {
	case "disabled":
		return 1
	case "observe":
		return 2
	case "required-bounded":
		return 3
	case "required-fresh":
		return 4
	}
	return 0
}

// ValidReason accepts only bounded administrative reason codes.
func ValidReason(reason string) bool { return reasonRE.MatchString(reason) }

func (e *Event) Validate() error {
	if e == nil || e.V != 1 || e.Type != EventType {
		return invalid("header")
	}
	if !validID(e.EventID) {
		return invalid("event_id")
	}
	if t, err := ids.Parse(e.EventTime); err != nil || t.IsZero() || ids.Format(t) != e.EventTime {
		return invalid("event_time")
	}
	if !identity.ValidNodeID(e.ReceiverNode) || !kidRE.MatchString(e.ActorKID) || !validText(e.Domain) {
		return invalid("identity")
	}
	if e.SubjectNode != "" && !identity.ValidNodeID(e.SubjectNode) || e.SubjectAgent != "" && !identity.ValidAgentName(e.SubjectAgent) {
		return invalid("subject")
	}
	if !ValidReason(e.Reason) {
		return invalid("reason")
	}
	if e.DetailDigest != "" && !digestRE.MatchString(e.DetailDigest) {
		return invalid("detail_digest")
	}
	if e.PolicySeq >= 1<<53 || e.ProtectionRevision >= 1<<53 {
		return invalid("sequence")
	}
	// Opt in to each kind-specific field group. All other groups must be empty.
	var subject, credential, policy, transition, lifecycle bool
	switch e.Kind {
	case "caller_registration", "caller_removal", "credential_issuance", "credential_revocation":
		subject = true
		credential = e.Kind == "credential_issuance" || e.Kind == "credential_revocation"
		if e.SubjectNode == "" || e.SubjectAgent == "" || credential && !validID(e.CredentialID) {
			return invalid("caller or credential")
		}
	case "status_change":
		subject = true
		policy = true
		if e.DetailDigest == "" {
			return invalid("status_change")
		}
	case "policy_installation":
		policy = true
		if e.PolicySeq == 0 || e.DetailDigest == "" {
			return invalid("policy")
		}
	case "protection_state_change", "protection_downgrade":
		transition = true
		from, to := strength(e.FromState), strength(e.ToState)
		if e.ProtectionRevision == 0 || from == 0 || to == 0 || from == to || e.Kind == "protection_downgrade" && from < to {
			return invalid("transition")
		}
	case "key_rotation", "status_authority_reassignment", "storage_recovery", "integrity_failure":
		subject = true
		if e.DetailDigest == "" {
			return invalid("detail_digest")
		}
	case "send_resolution":
		subject = true
		if e.DetailDigest == "" {
			return invalid("detail_digest")
		}
	case "lifecycle_transition":
		lifecycle = true
		if e.DetailDigest == "" {
			return invalid("detail_digest")
		}
		if e.FromState != "" && !validText(e.FromState) || e.ToState != "" && !validText(e.ToState) {
			return invalid("lifecycle states")
		}
	default:
		return invalid("kind")
	}
	if !subject && (e.SubjectNode != "" || e.SubjectAgent != "") ||
		!credential && e.CredentialID != "" ||
		!policy && e.PolicySeq != 0 ||
		!transition && e.ProtectionRevision != 0 ||
		(!transition && !lifecycle) && (e.FromState != "" || e.ToState != "") {
		return invalid("unexpected kind-specific fields")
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
