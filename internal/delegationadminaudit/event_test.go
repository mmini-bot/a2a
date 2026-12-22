package delegationadminaudit

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/jcs"
)

func registration() Event {
	return Event{
		V: 1, Type: EventType, EventID: "018f1234-abcd-7000-8000-000000000001",
		EventTime: "2026-01-02T03:04:05.006Z", ReceiverNode: "node-b",
		ActorKID: "sha256:" + strings.Repeat("a", 32), Domain: "issuer&co",
		SubjectNode: "node-a", SubjectAgent: "agent-a", Kind: "caller_registration", Reason: "registered",
	}
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	check(t, err)
	return b
}

func canonical(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := jcs.Marshal(v)
	check(t, err)
	return raw
}

func rejectEvent(t *testing.T, raw []byte) {
	t.Helper()
	if e, err := ParseEvent(raw); e != nil || !errors.Is(err, ErrInvalid) {
		t.Fatalf("accepted invalid event: %s", raw)
	}
}

func TestStrictEvent(t *testing.T) {
	e := registration()
	raw, err := e.Canonical()
	check(t, err)
	const want = `{"actor_kid":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","credential_id":"","detail_digest":"","domain":"issuer&co","event_id":"018f1234-abcd-7000-8000-000000000001","event_time":"2026-01-02T03:04:05.006Z","from_state":"","kind":"caller_registration","policy_seq":0,"protection_revision":0,"reason":"registered","receiver_node":"node-b","subject_agent":"agent-a","subject_node":"node-a","to_state":"","type":"delegation.admin_event","v":1}`
	if string(raw) != want || reflect.TypeOf(e).NumField() != 17 {
		t.Fatal(string(raw))
	}
	d, err := e.Digest()
	check(t, err)
	if d != fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(want))) {
		t.Fatal(d)
	}
	var m map[string]any
	check(t, json.Unmarshal(raw, &m))
	for name, value := range m {
		t.Run(name, func(t *testing.T) {
			bad := maps.Clone(m)
			delete(bad, name)
			rejectEvent(t, canonical(t, bad))
			bad[strings.ToUpper(name)] = value
			rejectEvent(t, canonical(t, bad))
			for _, v := range []any{nil, true} {
				bad = maps.Clone(m)
				bad[name] = v
				rejectEvent(t, canonical(t, bad))
			}
			rejectEvent(t, []byte(fmt.Sprintf(`{"%s":%s,%s`, name, encode(t, value), raw[1:])))
		})
	}
	m["payload"] = "secret"
	rejectEvent(t, canonical(t, m))
	for _, bad := range []string{"null", "[]", " " + want, want + "\n", want + "{}", strings.Repeat(" ", MaxEventBytes) + want, strings.Replace(want, "&", `\u0026`, 1)} {
		rejectEvent(t, []byte(bad))
	}
}

func TestInvalidValues(t *testing.T) {
	e := registration()
	var m map[string]any
	check(t, json.Unmarshal(encode(t, e), &m))
	for name, values := range map[string][]any{
		"v": {0, 2}, "type": {"", "delegation.event"}, "kind": {"other", ""}, "event_id": {"", strings.ToUpper(e.EventID), strings.Replace(e.EventID, "7000", "4000", 1)},
		"event_time":    {"", "0001-01-01T00:00:00.000Z", "2026-01-02T03:04:05.006+00:00", "2026-01-02T03:04:05Z"},
		"receiver_node": {"", "bad node"}, "actor_kid": {"", e.ActorKID + "a", strings.ToUpper(e.ActorKID)},
		"domain": {"", "a b", "a\tb", "a\u0000b", strings.Repeat("a", 129)}, "subject_node": {"bad node"}, "subject_agent": {"bad agent"},
		"reason": {"", "BAD", "a-b", strings.Repeat("a", 65)}, "detail_digest": {"sha256:123", strings.ToUpper(GenesisLink)},
	} {
		for _, v := range values {
			bad := maps.Clone(m)
			bad[name] = v
			rejectEvent(t, canonical(t, bad))
		}
	}
	e.Domain = string([]byte{255})
	if e.Validate() == nil {
		t.Fatal("invalid UTF-8")
	}
}

func TestKindFields(t *testing.T) {
	// Each fixture starts with just its required fields. Toggle every field
	// independently to check omissions, forbidden additions and optional values.
	values := map[string]any{"subject_node": "node-a", "subject_agent": "agent-a", "credential_id": "018f1234-abcd-7000-8000-000000000002", "policy_seq": 1, "protection_revision": 1, "from_state": "required-fresh", "to_state": "observe", "detail_digest": GenesisLink}
	for _, tc := range []struct{ kinds, required, optional string }{
		{"caller_registration caller_removal", "subject_node subject_agent", "detail_digest"},
		{"credential_issuance credential_revocation", "subject_node subject_agent credential_id", "detail_digest"},
		{"policy_installation", "policy_seq detail_digest", ""},
		{"protection_state_change protection_downgrade", "protection_revision from_state to_state", "detail_digest"},
		{"key_rotation status_authority_reassignment storage_recovery integrity_failure", "detail_digest", "subject_node subject_agent"},
	} {
		for _, kind := range strings.Fields(tc.kinds) {
			t.Run(kind, func(t *testing.T) {
				e := registration()
				e.Kind = kind
				e.SubjectNode = ""
				e.SubjectAgent = ""
				var zero map[string]any
				check(t, json.Unmarshal(encode(t, e), &zero))
				fields := maps.Clone(zero)
				for _, k := range strings.Fields(tc.required) {
					fields[k] = values[k]
				}
				raw := canonical(t, fields)
				parsed, err := Parse(raw)
				check(t, err)
				if b, err := parsed.Canonical(); err != nil || string(b) != string(raw) {
					t.Fatal(err)
				}
				for k, v := range values {
					bad := maps.Clone(fields)
					if bad[k] != zero[k] {
						bad[k] = zero[k]
					} else {
						bad[k] = v
					}
					_, err := Parse(canonical(t, bad))
					if (err == nil) != strings.Contains(tc.optional, k) {
						t.Errorf("%s: %v", k, err)
					}
				}
				if parsed.CredentialID != "" {
					parsed.CredentialID = strings.ToUpper(parsed.CredentialID)
					if parsed.Validate() == nil {
						t.Fatal("uppercase credential")
					}
				}
				for _, seq := range []*uint64{&parsed.PolicySeq, &parsed.ProtectionRevision} {
					if *seq != 0 {
						*seq = 1<<53 - 1
						check(t, parsed.Validate())
						*seq = 1 << 53
						if parsed.Validate() == nil {
							t.Fatal("unsafe sequence")
						}
					}
				}
			})
		}
	}
}

func TestTransitions(t *testing.T) {
	e := registration()
	e.SubjectAgent = ""
	e.SubjectNode = ""
	e.ProtectionRevision = 1
	states := []string{"disabled", "observe", "required-bounded", "required-fresh", "unknown", ""}
	for i, from := range states {
		for j, to := range states {
			e.FromState, e.ToState = from, to
			for _, kind := range []string{"protection_downgrade", "protection_state_change"} {
				e.Kind = kind
				want := i < 4 && j < 4 && i != j && (kind == "protection_state_change" || i > j)
				if (e.Validate() == nil) != want {
					t.Errorf("%s %q -> %q", kind, from, to)
				}
			}
		}
	}
}
