package envelope

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/mmini-bot/a2a/internal/ids"
)

func TestProtectedKind(t *testing.T) {
	if KindProtected != "delegation.protected" || len(ProtectedKinds) != 1 || ProtectedKinds[0] != KindProtected ||
		!ValidKind(KindProtected) || !IsProtectedKind(KindProtected) || IsAccessKind(KindProtected) {
		t.Fatalf("unexpected protected kind registration: %v", ProtectedKinds)
	}
	for _, k := range Slice1Kinds {
		if !ValidKind(k) || IsProtectedKind(k) || IsAccessKind(k) {
			t.Errorf("changed slice-1 classification of %q", k)
		}
	}
	for _, k := range Slice2Kinds {
		if !ValidKind(k) || IsProtectedKind(k) || !IsAccessKind(k) {
			t.Errorf("changed access classification of %q", k)
		}
	}
	if ValidKind("delegation.future") || IsProtectedKind("delegation.future") {
		t.Fatal("recognised an undeclared kind")
	}
}

func TestValidateProtectedOuter(t *testing.T) {
	// Deliberately opaque ciphertext and signature. Neither is checked here.
	e := Envelope{
		V: Version, Kind: KindProtected, From: "a", FromAgent: "alice", To: "b", ToAgent: "bob",
		MsgID: ids.UUIDv7(), IdempotencyKey: ids.UUIDv7(), CreatedAt: ids.Now(), Deadline: ids.Now(),
		Payload: &Payload{Enc: EncScheme, RcptKey: "recipient", CT: "opaque", Size: MaxInlinePayload,
			ContentType: "application/vnd.a2a.delegation.v1+json"},
		KeyID: "sender", Sig: "opaque",
	}
	marshal := func(v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := marshal(e)
	if err := ValidateProtectedOuter(raw); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRaw(raw, nil); !errors.Is(err, ErrProtectedNotEnabled) {
		t.Fatalf("ordinary verification returned %v", err)
	}
	e.InReplyTo = ids.UUIDv7()
	e.Payload.Size = 1
	if err := ValidateProtectedOuter(marshal(e)); err != nil {
		t.Fatalf("valid reply: %v", err)
	}

	for _, tc := range []struct {
		name, field string
		value       any
	}{
		{"version", "v", 2}, {"kind", "kind", KindText},
		{"empty from", "from", ""}, {"empty to", "to", ""},
		{"empty sender agent", "from_agent", ""}, {"empty recipient agent", "to_agent", ""},
		{"empty delegation", "delegation", ""}, {"null delegation", "delegation", nil},
		{"delegation", "delegation", "record"}, {"empty refs", "payload_refs", []BlobRef{}},
		{"null refs", "payload_refs", nil}, {"refs", "payload_refs", []BlobRef{{Hash: "x"}}},
		{"null payload", "payload", nil}, {"message ID", "msg_id", "x"},
		{"idempotency key", "idempotency_key", "x"}, {"reply ID", "in_reply_to", "x"},
		{"empty reply", "in_reply_to", ""}, {"null reply", "in_reply_to", nil},
		{"creation time", "created_at", "bad"}, {"deadline", "deadline", "bad"},
		{"empty key", "key_id", ""}, {"empty signature", "sig", ""},
		{"unknown member", "extra", 1}, {"wrong case", "Kind", KindProtected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			doc[tc.field] = tc.value
			if err := ValidateProtectedOuter(marshal(doc)); err == nil {
				t.Fatalf("accepted %s = %v", tc.field, tc.value)
			}
		})
	}
	for _, field := range []string{"from", "from_agent", "to", "to_agent", "payload", "msg_id", "idempotency_key", "key_id", "sig"} {
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		delete(doc, field)
		if err := ValidateProtectedOuter(marshal(doc)); err == nil {
			t.Errorf("accepted missing %s", field)
		}
	}
	for _, tc := range []struct {
		field string
		value any
	}{
		{"enc", "other"}, {"rcpt_key", ""}, {"size", -1}, {"size", 0}, {"size", MaxInlinePayload + 1},
		{"content_type", "application/json"}, {"content_type", "application/vnd.a2a.delegation.v1+json; charset=utf-8"},
	} {
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		doc["payload"].(map[string]any)[tc.field] = tc.value
		if err := ValidateProtectedOuter(marshal(doc)); err == nil {
			t.Errorf("accepted payload.%s = %v", tc.field, tc.value)
		}
	}
	if err := ValidateProtectedOuter(append([]byte(`{"v":1,`), raw[1:]...)); err == nil {
		t.Fatal("accepted a duplicate member")
	}
}
