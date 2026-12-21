package delegationexchange

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/ids"
)

func newTextAction(t *testing.T) Action {
	t.Helper()
	rid := ids.UUIDv7()
	return Action{
		V:                Version,
		Type:             ActionType,
		Domain:           "example.test",
		RequestID:        rid,
		IdempotencyKey:   rid,
		SubjectNode:      "node-a",
		SubjectAgent:     "agent-a",
		RepresentedAgent: "agent-a",
		AudienceNode:     "node-b",
		DestinationNode:  "node-b",
		DestinationAgent: "agent-b",
		Operation:        "send.text",
		MessageKind:      "msg.text",
		PayloadDigest:    hexDigest("33"),
		Parameters: Parameters{
			V:           1,
			Schema:      "text",
			ContentType: TextContentType,
		},
	}
}

func actionRaw(t *testing.T, a Action) []byte {
	t.Helper()
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestActionParseAllSchemas(t *testing.T) {
	cases := []struct {
		schema, operation, kind string
		params                  func() Parameters
	}{
		{"text", "send.text", "msg.text", func() Parameters {
			return Parameters{V: 1, Schema: "text", ContentType: TextContentType}
		}},
		{"task", "send.task", "msg.task", func() Parameters {
			return Parameters{V: 1, Schema: "task", ContentType: TextContentType}
		}},
		{"reply", "send.reply", "msg.reply", func() Parameters {
			empty := ""
			return Parameters{V: 1, Schema: "reply", ContentType: TextContentType,
				InReplyTo: ids.UUIDv7(), CorrelationID: &empty}
		}},
	}
	for _, c := range cases {
		t.Run(c.schema, func(t *testing.T) {
			a := newTextAction(t)
			a.Operation = c.operation
			a.MessageKind = c.kind
			a.Parameters = c.params()
			raw := actionRaw(t, a)
			got, err := ParseAction(raw)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if got.Operation != c.operation || got.Parameters.Schema != c.schema {
				t.Fatalf("parsed action differs: %+v", got)
			}
			d1, err := got.Digest()
			if err != nil || !digestRe.MatchString(d1) {
				t.Fatalf("digest: %v %q", err, d1)
			}
			if d2, _ := got.Digest(); d1 != d2 {
				t.Fatalf("digest not stable")
			}
			// Digest equals H(JCS of the received document).
			if want := sha256Hex(t, raw); d1 != want {
				t.Fatalf("digest = %s, want %s", d1, want)
			}
			if got2, err := ParseAction(raw); err != nil {
				t.Fatal(err)
			} else if d3, _ := got2.Digest(); d3 != d1 {
				t.Fatalf("digest changed on reparse")
			}
		})
	}
	// A nonempty correlation_id is also valid on reply.
	a := newTextAction(t)
	a.Operation = "send.reply"
	a.MessageKind = "msg.reply"
	corr := strings.Repeat("\u00e9", 64)
	a.Parameters = Parameters{V: 1, Schema: "reply", ContentType: TextContentType,
		InReplyTo: ids.UUIDv7(), CorrelationID: &corr}
	if _, err := ParseAction(actionRaw(t, a)); err != nil {
		t.Fatalf("reply with 128-byte correlation_id: %v", err)
	}
	corr += "a"
	if _, err := ParseAction(actionRaw(t, a)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("reply with 129-byte correlation_id: %v", err)
	}
}

func TestActionSizeLimit(t *testing.T) {
	raw := actionRaw(t, newTextAction(t))
	raw = append(raw, strings.Repeat(" ", MaxIssuanceBytes+1-len(raw))...)
	expectActionRefused(t, "oversized action", raw)
}

func TestActionStrictShape(t *testing.T) {
	a := newTextAction(t)
	raw := actionRaw(t, a)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	bad := clone(t, doc)
	bad["extra"] = true
	expectActionRefused(t, "unknown member", mustJSON(t, bad))

	bad = clone(t, doc)
	bad["Domain"] = "example.test"
	delete(bad, "domain")
	expectActionRefused(t, "wrong-case member", mustJSON(t, bad))

	for _, name := range actionMembers {
		bad = clone(t, doc)
		delete(bad, name)
		expectActionRefused(t, "missing "+name, mustJSON(t, bad))
		bad = clone(t, doc)
		bad[name] = nil
		expectActionRefused(t, "null "+name, mustJSON(t, bad))
	}
	bad = clone(t, doc)
	bad["v"] = "1"
	expectActionRefused(t, "string version", mustJSON(t, bad))

	dup := strings.Replace(string(raw), `"domain":"example.test"`, `"domain":"example.test","domain":"example.test"`, 1)
	expectActionRefused(t, "duplicate member", []byte(dup))
	expectActionRefused(t, "trailing data", append(append([]byte{}, raw...), []byte("{}")...))
}

func TestActionParameterShape(t *testing.T) {
	a := newTextAction(t)
	raw := actionRaw(t, a)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	params := doc["parameters"].(map[string]any)

	bad := clone(t, doc)
	bad["parameters"] = []any{}
	expectActionRefused(t, "non-object parameters", mustJSON(t, bad))
	expectActionRefused(t, "duplicate parameter", []byte(strings.Replace(string(raw), `"schema":`, `"schema":"text","schema":`, 1)))
	expectActionRefused(t, "wrong-case parameter", []byte(strings.Replace(string(raw), `"content_type":`, `"Content_Type":`, 1)))

	bp := clone(t, params)
	bp["extra"] = 1
	bad["parameters"] = bp
	expectActionRefused(t, "unknown parameter member", mustJSON(t, bad))

	bad = clone(t, doc)
	bp = clone(t, params)
	delete(bp, "content_type")
	bad["parameters"] = bp
	expectActionRefused(t, "missing content_type", mustJSON(t, bad))

	bad = clone(t, doc)
	bp = clone(t, params)
	bp["content_type"] = nil
	bad["parameters"] = bp
	expectActionRefused(t, "null content_type", mustJSON(t, bad))

	// A reply-only member on text is refused by the exact-member rule.
	bad = clone(t, doc)
	bp = clone(t, params)
	bp["in_reply_to"] = ids.UUIDv7()
	bp["correlation_id"] = ""
	bad["parameters"] = bp
	expectActionRefused(t, "reply members on text", mustJSON(t, bad))

	// Reply requires both reply members.
	reply := newTextAction(t)
	reply.Operation = "send.reply"
	reply.MessageKind = "msg.reply"
	empty := ""
	reply.Parameters = Parameters{V: 1, Schema: "reply", ContentType: TextContentType,
		InReplyTo: ids.UUIDv7(), CorrelationID: &empty}
	rraw := actionRaw(t, reply)
	var rdoc map[string]any
	if err := json.Unmarshal(rraw, &rdoc); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"in_reply_to", "correlation_id"} {
		rbad := clone(t, rdoc)
		rp := rdoc["parameters"].(map[string]any)
		rp = clone(t, rp)
		delete(rp, name)
		rbad["parameters"] = rp
		expectActionRefused(t, "reply missing "+name, mustJSON(t, rbad))
		rbad = clone(t, rdoc)
		rp = clone(t, rdoc["parameters"].(map[string]any))
		rp[name] = nil
		rbad["parameters"] = rp
		expectActionRefused(t, "reply null "+name, mustJSON(t, rbad))
	}
}

func TestActionValidation(t *testing.T) {
	cases := []struct {
		name string
		fn   func(a *Action)
	}{
		{"version", func(a *Action) { a.V = 2 }},
		{"type", func(a *Action) { a.Type = "delegation.credential" }},
		{"empty domain", func(a *Action) { a.Domain = "" }},
		{"bad request id", func(a *Action) { a.RequestID = "nope" }},
		{"uppercase request id", func(a *Action) { a.RequestID = strings.ToUpper(a.RequestID); a.IdempotencyKey = a.RequestID }},
		{"idempotency mismatch", func(a *Action) { a.IdempotencyKey = ids.UUIDv7() }},
		{"bad subject node", func(a *Action) { a.SubjectNode = "Node_A" }},
		{"bad audience node", func(a *Action) { a.AudienceNode = ""; a.DestinationNode = "" }},
		{"audience differs from destination", func(a *Action) { a.DestinationNode = "node-c" }},
		{"bad destination agent", func(a *Action) { a.DestinationAgent = "a/b" }},
		{"bad subject agent", func(a *Action) { a.SubjectAgent = "Agent A" }},
		{"bad represented agent", func(a *Action) { a.RepresentedAgent = "" }},
		{"unknown operation", func(a *Action) { a.Operation = "send.file" }},
		{"kind mismatch", func(a *Action) { a.MessageKind = "msg.task" }},
		{"bad payload digest", func(a *Action) { a.PayloadDigest = "sha256:12" }},
		{"parameters version", func(a *Action) { a.Parameters.V = 2 }},
		{"parameters schema unknown", func(a *Action) { a.Parameters.Schema = "file" }},
		{"parameters schema mismatch", func(a *Action) { a.Parameters.Schema = "task" }},
		{"content type wrong", func(a *Action) { a.Parameters.ContentType = "text/plain" }},
		{"content type empty", func(a *Action) { a.Parameters.ContentType = "" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := newTextAction(t)
			c.fn(&a)
			if _, err := ParseAction(actionRaw(t, a)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("accepted %s: %v", c.name, err)
			}
		})
	}
	// Reply-specific validation: bad in_reply_to refused.
	reply := newTextAction(t)
	reply.Operation = "send.reply"
	reply.MessageKind = "msg.reply"
	empty := ""
	reply.Parameters = Parameters{V: 1, Schema: "reply", ContentType: TextContentType,
		InReplyTo: "not-a-uuid", CorrelationID: &empty}
	if _, err := ParseAction(actionRaw(t, reply)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad in_reply_to accepted: %v", err)
	}
}

func TestActionDigestChanges(t *testing.T) {
	a := newTextAction(t)
	raw := actionRaw(t, a)
	p1, err := ParseAction(raw)
	if err != nil {
		t.Fatal(err)
	}
	d1, err := p1.Digest()
	if err != nil {
		t.Fatal(err)
	}
	// Whitespace in the received JSON must not change the digest.
	spaced := []byte(strings.Replace(string(raw), `"v":1`, `"v": 1`, 1))
	p2, err := ParseAction(spaced)
	if err != nil {
		t.Fatal(err)
	}
	if d2, _ := p2.Digest(); d2 != d1 {
		t.Fatalf("digest changed with whitespace: %s != %s", d1, d2)
	}
	// A changed payload digest changes it.
	b := a
	b.PayloadDigest = hexDigest("44")
	bb := actionRaw(t, b)
	p3, err := ParseAction(bb)
	if err != nil {
		t.Fatal(err)
	}
	if d3, _ := p3.Digest(); d3 == d1 {
		t.Fatal("digest did not change")
	}
}

func expectActionRefused(t *testing.T, name string, raw []byte) {
	t.Helper()
	if _, err := ParseAction(raw); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%s: action accepted or wrong error: %v", name, err)
	}
}
