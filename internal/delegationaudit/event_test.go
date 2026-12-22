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
	return Event{
		EventTime: "2026-01-02T03:04:05.006Z", EventID: eventID,
		ReceiverNode: "node-b", AuthenticatedNode: "node-a", AuthenticatedCaller: "agent-a",
		CallerKID: "sha256:" + strings.Repeat("a", 32), Issuer: "issuer&co", IssuerKID: "sha256:" + strings.Repeat("c", 32),
		RepresentedAgent: "agent-c", DestinationAgent: "agent-b",
		Operation: "send.text", MessageKind: "msg.text",
		RequestID: "018f1234-abcd-7000-8000-000000000002", MsgID: "018f1234-abcd-7000-8000-000000000003",
		ActionDigest: "sha256:" + strings.Repeat("1", 64), CredentialReference: "sha256:" + strings.Repeat("2", 64),
		RuleID: "rule-a", RosterSeq: 1, RosterDigest: "sha256:" + strings.Repeat("3", 64),
		PolicySeq: 2, PolicyDigest: "sha256:" + strings.Repeat("4", 64),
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
	expected := `{"action_digest":"sha256:` + strings.Repeat("1", 64) + `","authenticated_caller":"agent-a","authenticated_node":"node-a","caller_kid":"sha256:` + strings.Repeat("a", 32) + `","credential_reference":"sha256:` + strings.Repeat("2", 64) + `","decision":"admission","destination_agent":"agent-b","event_id":"` + eventID + `","event_time":"2026-01-02T03:04:05.006Z","freshness_class":"fresh","issuer":"issuer&co","issuer_kid":"sha256:` + strings.Repeat("c", 32) + `","message_kind":"msg.text","msg_id":"018f1234-abcd-7000-8000-000000000003","operation":"send.text","policy_digest":"sha256:` + strings.Repeat("4", 64) + `","policy_seq":2,"reason":"allowed","receiver_node":"node-b","represented_agent":"agent-c","request_id":"018f1234-abcd-7000-8000-000000000002","revocation_sequence":3,"roster_digest":"sha256:` + strings.Repeat("3", 64) + `","roster_seq":1,"rule_id":"rule-a","verification_stage":"commit"}`
	if string(canonical) != expected {
		t.Fatalf("canonical: %s", canonical)
	}
	if jcsOut, err := jcs.Transform(raw); err != nil || !bytes.Equal(canonical, jcsOut) {
		t.Fatalf("jcs transform: %s, %v", jcsOut, err)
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
	for _, key := range []string{"receiver_node", "authenticated_node", "authenticated_caller", "caller_kid",
		"issuer", "issuer_kid", "represented_agent", "destination_agent", "freshness_class", "operation",
		"message_kind", "request_id", "msg_id", "action_digest", "credential_reference", "rule_id",
		"roster_digest", "policy_digest"} {
		old := obj[key]
		obj[key] = ""
		reject("admission missing "+key, encode(t, obj))
		obj[key] = old
	}
	for _, key := range []string{"roster_seq", "policy_seq"} {
		old := obj[key]
		obj[key] = 0
		reject("admission missing "+key, encode(t, obj))
		obj[key] = old
	}
	boundary := admission()
	boundary.RosterSeq, boundary.PolicySeq, boundary.RevocationSequence = 1<<53-1, 1<<53-1, 1<<53-1
	if parsed, err := Parse(encode(t, boundary)); err != nil || parsed.RosterSeq != 1<<53-1 {
		t.Fatalf("max sequence: %v, %v", parsed, err)
	}
	padded := append(bytes.Repeat([]byte(" "), MaxEventBytes-len(raw)), raw...)
	if _, err := Parse(padded); err != nil {
		t.Fatalf("exact size limit: %v", err)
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
