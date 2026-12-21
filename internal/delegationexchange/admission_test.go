package delegationexchange

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

type admissionFixture struct {
	pub  ed25519.PublicKey
	key  ed25519.PrivateKey
	q    AdmissionQuery
	resp AdmissionResponse
}

func newAdmissionFixture(t *testing.T) admissionFixture {
	t.Helper()
	pub, key := newKey(t)
	q := AdmissionQuery{
		V: Version, Type: AdmissionQueryType, Domain: "example.test", From: "node-a", To: "node-b",
		RequestID: ids.UUIDv7(), MsgID: ids.UUIDv7(), ActionDigest: hexDigest("ab"), EnvelopeDigest: hexDigest("cd"),
		Challenge: strings.Repeat("ef", 32), CreatedAt: "2026-12-20T10:00:00.000Z",
	}
	d, err := q.Digest()
	if err != nil {
		t.Fatal(err)
	}
	r := AdmissionResponse{
		V: Version, Type: AdmissionType, Domain: q.Domain, ReceiverNode: q.To, RequesterNode: q.From,
		RequestDigest: d, Challenge: q.Challenge, RequestID: q.RequestID, MsgID: q.MsgID,
		ActionDigest: q.ActionDigest, EnvelopeDigest: q.EnvelopeDigest, Decision: DecisionAdmitted,
		Receipt:  json.RawMessage(` {"sig":"original","id":1}`),
		IssuedAt: q.CreatedAt, NotAfter: "2026-12-20T10:00:30.000Z", KeyID: identity.Fingerprint(pub),
	}
	return admissionFixture{pub, key, q, r}
}

func (f admissionFixture) signed(t *testing.T) []byte {
	t.Helper()
	raw, err := SignAdmissionResponse(&f.resp, f.key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAdmissionRoundTrip(t *testing.T) {
	f := newAdmissionFixture(t)
	q, err := ParseAdmissionQuery(mustJSON(t, f.q))
	if err != nil || *q != f.q {
		t.Fatalf("query: %+v, %v", q, err)
	}
	canonical, err := jcs.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := q.Digest(); err != nil || d != digestHex(canonical) {
		t.Fatalf("digest: %s, %v", d, err)
	}
	raw := f.signed(t)
	r, err := ParseAdmissionResponse(raw)
	if err != nil || string(r.Receipt) != `{"id":1,"sig":"original"}` {
		t.Fatalf("response: %+v, %v", r, err)
	}
	r, err = VerifyAdmissionResponse(raw, f.pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.CheckBindings(q); err != nil {
		t.Fatal(err)
	}
	_, priv := newKey(t)
	if _, err := SignAdmissionResponse(&f.resp, priv); !errors.Is(err, ErrInvalid) {
		t.Fatalf("foreign signing key: %v", err)
	}
	tampered := strings.Replace(string(raw), "original", "modified", 1)
	if _, err := VerifyAdmissionResponse([]byte(tampered), f.pub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("tampered receipt: %v", err)
	}
}

func TestAdmissionForeignKey(t *testing.T) {
	f := newAdmissionFixture(t)
	pinned := f.pub
	f.pub, f.key = newKey(t)
	f.resp.KeyID = identity.Fingerprint(f.pub)
	raw := f.signed(t)
	if _, err := VerifyAdmissionResponse(raw, f.pub); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAdmissionResponse(raw, pinned); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "key_id") {
		t.Fatalf("expected foreign key_id rejection, got %v", err)
	}
}

func TestSignAdmissionResponseDepth(t *testing.T) {
	f := newAdmissionFixture(t)
	f.resp.Receipt = json.RawMessage(strings.Repeat(`{"x":`, MaxDepth) + "{}" + strings.Repeat("}", MaxDepth))
	if raw, err := SignAdmissionResponse(&f.resp, f.key); !errors.Is(err, ErrInvalid) || raw != nil {
		t.Fatalf("deep response returned %d bytes, %v", len(raw), err)
	}
}

func TestSignAdmissionResponseOversize(t *testing.T) {
	f := newAdmissionFixture(t)
	f.resp.Sig = "previous"
	f.resp.Receipt = json.RawMessage(`{"x":"` + strings.Repeat("x", MaxResponseBytes-8) + `"}`)
	if raw, err := SignAdmissionResponse(&f.resp, f.key); !errors.Is(err, ErrInvalid) || raw != nil {
		t.Fatalf("oversized response returned %d bytes, %v", len(raw), err)
	}
	if f.resp.Sig != "previous" {
		t.Fatalf("signing failure changed Sig to %q", f.resp.Sig)
	}
}

func TestAdmissionDocuments(t *testing.T) {
	f := newAdmissionFixture(t)
	for _, tc := range []struct {
		name    string
		raw     []byte
		limit   int
		parse   func([]byte) error
		invalid map[string][]any
	}{
		{"query", mustJSON(t, f.q), MaxQueryBytes, func(raw []byte) error { _, err := ParseAdmissionQuery(raw); return err },
			map[string][]any{"from": {"Bad_Node"}, "to": {"bad node"}, "created_at": {"2026-12-20T10:00:00Z"}}},
		{"response", f.signed(t), MaxResponseBytes, func(raw []byte) error { _, err := ParseAdmissionResponse(raw); return err },
			map[string][]any{
				"receiver_node": {"Bad_Node"}, "requester_node": {"bad node"}, "request_digest": {"sha256:12"},
				"issued_at": {"bad"}, "not_after": {"bad", f.resp.IssuedAt, "2026-12-20T09:59:59.999Z", "2026-12-20T10:00:30.001Z"},
				"key_id": {"sha256:12"}, "decision": {"active"}, "receipt": {true, "null", []any{}},
				"sig": {"", strings.Repeat("!", 88)},
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal(tc.raw, &doc); err != nil {
				t.Fatal(err)
			}
			refuse := func(name string, raw []byte) {
				t.Helper()
				if err := tc.parse(raw); !errors.Is(err, ErrInvalid) {
					t.Errorf("%s: got %v", name, err)
				}
			}
			for name := range doc {
				bad := clone(t, doc)
				delete(bad, name)
				refuse("missing "+name, mustJSON(t, bad))
				bad[name] = nil
				refuse("null "+name, mustJSON(t, bad))
			}
			refuse("escaped duplicate", []byte(strings.Replace(string(tc.raw), `"domain":`, `"dom\u0061in":"example.test","domain":`, 1)))
			refuse("oversize", append([]byte(strings.Repeat(" ", tc.limit)), tc.raw...))
			for name, values := range map[string][]any{
				"extra": {true}, "v": {2}, "type": {"wrong"}, "domain": {"", strings.Repeat("x", MaxIdentityBytes+1)},
				"request_id": {"bad", "01890abc-1234-7000-8000-00000000000A"}, "msg_id": {"bad", "01890abc-1234-7000-8000-00000000000A"},
				"action_digest": {"sha256:12"}, "envelope_digest": {hexDigest("AB")}, "challenge": {"short", strings.ToUpper(f.q.Challenge)},
			} {
				tc.invalid[name] = values
			}
			for name, values := range tc.invalid {
				for _, value := range values {
					bad := clone(t, doc)
					bad[name] = value
					refuse("invalid "+name, mustJSON(t, bad))
				}
			}
		})
	}
}

func TestAdmissionReceipts(t *testing.T) {
	f := newAdmissionFixture(t)
	for _, decision := range []string{DecisionRejected, DecisionUnseen, DecisionConflict, DecisionUnknown} {
		f.resp.Decision = decision
		f.resp.Receipt = json.RawMessage("null")
		if _, err := VerifyAdmissionResponse(f.signed(t), f.pub); err != nil {
			t.Fatalf("%s: %v", decision, err)
		}
	}
	for _, receipt := range []string{"", "[]", "{", `{"x":"` + strings.Repeat("a", MaxResponseBytes) + `"}`} {
		f.resp.Receipt = json.RawMessage(receipt)
		if _, err := SignAdmissionResponse(&f.resp, f.key); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid receipt: %v", err)
		}
	}
}

func TestAdmissionBindings(t *testing.T) {
	f := newAdmissionFixture(t)
	for name, mutate := range map[string]func(*AdmissionResponse){
		"domain":          func(r *AdmissionResponse) { r.Domain = "other.test" },
		"requester_node":  func(r *AdmissionResponse) { r.RequesterNode = "node-c" },
		"receiver_node":   func(r *AdmissionResponse) { r.ReceiverNode = "node-c" },
		"request_digest":  func(r *AdmissionResponse) { r.RequestDigest = hexDigest("11") },
		"challenge":       func(r *AdmissionResponse) { r.Challenge = strings.Repeat("12", 32) },
		"request_id":      func(r *AdmissionResponse) { r.RequestID = ids.UUIDv7() },
		"msg_id":          func(r *AdmissionResponse) { r.MsgID = ids.UUIDv7() },
		"action_digest":   func(r *AdmissionResponse) { r.ActionDigest = hexDigest("22") },
		"envelope_digest": func(r *AdmissionResponse) { r.EnvelopeDigest = hexDigest("33") },
	} {
		t.Run(name, func(t *testing.T) {
			r := f.resp
			mutate(&r)
			if err := r.CheckBindings(&f.q); !errors.Is(err, ErrInvalid) {
				t.Fatalf("mismatch: %v", err)
			}
		})
	}
	var q *AdmissionQuery
	var r *AdmissionResponse
	if _, err := q.Digest(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil digest: %v", err)
	}
	if _, err := SignAdmissionResponse(r, f.key); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil signing: %v", err)
	}
	if err := r.CheckBindings(&f.q); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil response: %v", err)
	}
	if err := f.resp.CheckBindings(nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil query: %v", err)
	}
	f.q.CreatedAt = "bad"
	if err := f.resp.CheckBindings(&f.q); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid query: %v", err)
	}
}
