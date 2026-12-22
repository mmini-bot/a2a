package delegationaudit

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/jcs"
)

const eventID = "018f1234-abcd-7000-8000-000000000001"

func admission() Event {
	kid := "sha256:" + strings.Repeat("a", 32)
	d := "sha256:" + strings.Repeat("b", 64)
	return Event{
		EventTime: "2026-01-02T03:04:05.006Z", EventID: eventID,
		ReceiverNode: "node-b", AuthenticatedNode: "node-a", AuthenticatedCaller: "agent-a",
		CallerKID: kid, Issuer: "issuer&co", IssuerKID: kid, RepresentedAgent: "agent-c", DestinationAgent: "agent-b",
		Operation: "send.text", MessageKind: "msg.text",
		RequestID: "018f1234-abcd-7000-8000-000000000002", MsgID: "018f1234-abcd-7000-8000-000000000003",
		ActionDigest: d, CredentialReference: d, RuleID: "rule-a", RosterSeq: 1, RosterDigest: d, PolicySeq: 2, PolicyDigest: d,
		RevocationSequence: 3, FreshnessClass: "fresh", Decision: "admission", Reason: "allowed", VerificationStage: "commit",
	}
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRoundTrip(t *testing.T) {
	want := admission()
	raw := encode(t, want)
	e, err := Parse(raw)
	if err != nil || *e != want {
		t.Fatalf("parse: %v, %v", e, err)
	}
	canonical, err := e.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	expected, err := jcs.Transform(raw)
	if err != nil || !bytes.Equal(canonical, expected) || !bytes.Contains(canonical, []byte("issuer&co")) {
		t.Fatalf("canonical: %s, %v", canonical, err)
	}
	again, err := Parse(canonical)
	if err != nil || *again != want {
		t.Fatalf("reparse: %v, %v", again, err)
	}
	for _, v := range []*Event{e, again} {
		if got, err := v.Digest(); err != nil || got != fmt.Sprintf("sha256:%x", sha256.Sum256(canonical)) {
			t.Fatalf("digest: %s, %v", got, err)
		}
	}
}

func TestCredentialReference(t *testing.T) {
	raw := []byte(`{"domain":"example.test","id":"018f1234-abcd-7000-8000-000000000001","issuer":"issuer&co"}`)
	got, err := CredentialReference("example.test", "issuer&co", eventID)
	if err != nil || got != fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) {
		t.Fatalf("%s, %v", got, err)
	}
	for _, v := range [][3]string{{"", "i", eventID}, {"a b", "i", eventID}, {"d", "", eventID}, {"d", "i\n", eventID}, {"d", "i", ""}, {"d", "i", "bad"}, {"d", "i", strings.ToUpper(eventID)}} {
		if _, err := CredentialReference(v[0], v[1], v[2]); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v", v, err)
		}
	}
}

func TestInvalid(t *testing.T) {
	e := admission()
	raw := encode(t, e)
	reject := func(name string, b []byte) {
		t.Helper()
		if _, err := Parse(b); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	reject("duplicate", append([]byte(`{"issuer":"x",`), raw[1:]...))
	reject("trailing", append(raw, '{', '}'))
	reject("array", []byte("[]"))
	reject("oversized", append(raw, bytes.Repeat([]byte(" "), MaxEventBytes-len(raw)+1)...))
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	if len(obj) != 26 {
		t.Fatal("unexpected field count")
	}
	for key, values := range map[string][]any{
		"unknown": {true}, "event_id": {"bad", strings.ToUpper(eventID)}, "event_time": {"bad", "2026-01-02T03:04:05Z"},
		"caller_kid": {"bad"}, "issuer_kid": {"bad"}, "issuer": {"a b", "a\x01", strings.Repeat("x", 129)}, "rule_id": {"a\u00a0b"},
		"operation": {"send.task", "send.other"}, "message_kind": {"msg.reply", "other"},
		"request_id": {e.MsgID, "bad"}, "msg_id": {"bad"}, "action_digest": {"bad"}, "credential_reference": {"bad"},
		"decision": {"other", ""}, "reason": {"", "BAD", strings.Repeat("x", 65)}, "verification_stage": {"", "unknown"},
		"freshness_class": {"other"}, "authenticated_caller": {"", "!"}, "receiver_node": {"bad node"},
		"roster_seq": {0}, "policy_seq": {0},
	} {
		old, exists := obj[key]
		for _, v := range values {
			obj[key] = v
			reject(fmt.Sprint(key, " ", v), encode(t, obj))
		}
		if exists {
			obj[key] = old
		} else {
			delete(obj, key)
		}
	}
	for _, key := range []string{"roster_seq", "policy_seq", "revocation_sequence"} {
		old := obj[key]
		for _, v := range []any{-1, 1.5, "1", json.Number("1.0"), json.Number("1e0"), 1 << 53} {
			obj[key] = v
			reject(key, encode(t, obj))
		}
		obj[key] = old
	}
	obj["caller_kid"] = nil
	reject("null", encode(t, obj))
	delete(obj, "caller_kid")
	reject("missing", encode(t, obj))
	obj["Caller_KID"] = e.CallerKID
	reject("wrong case", encode(t, obj))
}

func TestUnestablished(t *testing.T) {
	for _, decision := range []string{"denial", "retry", "recovery", "redelivery"} {
		e := Event{EventID: eventID, EventTime: admission().EventTime, Decision: decision, Reason: "unverified", VerificationStage: "limits"}
		if _, err := Parse(encode(t, e)); err != nil {
			t.Error(decision, err)
		}
	}
}
