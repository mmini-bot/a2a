package credential

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// Hand-written JCS signing input, independent of the codec and its field tags.
// The issuer key is derived from a fixed, all-zero test seed.
const unsignedV2 = `{"action_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",` +
	`"audience_node":"receiver","caller_kid":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",` +
	`"depth":0,"destination_agent":"inbox","destination_node":"receiver","domain":"lab&test",` +
	`"id":"0192f1a0-0001-7000-8000-000000000001","issued_at":"2026-12-13T12:10:09.118Z",` +
	`"issuer":"issuer","issuer_kid":"sha256:139e3940e64b5491722088d9a0d74162",` +
	`"message_kind":"msg.text","not_after":"2026-12-13T12:12:09.118Z","not_before":"2026-12-13T12:10:09.118Z",` +
	`"operation":"send.text","parent_id":null,` +
	`"policy_digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",` +
	`"policy_seq":7,"represented_agent":"sender","request_id":"0192f1a0-0001-7000-b000-000000000002",` +
	`"roster_digest":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",` +
	`"roster_seq":3,"rule_id":"one","scope":["send.text"],"single_use":true,` +
	`"subject_agent":"caller","subject_node":"origin","type":"delegation.credential","v":2}`

func fixtureV2(t *testing.T) (*CredentialV2, ed25519.PrivateKey) {
	t.Helper()
	var c CredentialV2
	if err := json.Unmarshal([]byte(unsignedV2), &c); err != nil {
		t.Fatal(err)
	}
	return &c, ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
}

func signedFixtureV2(t *testing.T) (*CredentialV2, []byte) {
	t.Helper()
	c, priv := fixtureV2(t)
	raw, err := SignV2(c, priv)
	if err != nil {
		t.Fatal(err)
	}
	return c, raw
}

func TestV2IdentityLengths(t *testing.T) {
	c, priv := fixtureV2(t)
	limit := strings.Repeat("\u00e9", 64)
	c.Domain, c.RuleID = limit, limit
	if _, err := SignV2(c, priv); err != nil {
		t.Fatal(err)
	}
	c.Domain += "x"
	if _, err := SignV2(c, priv); !errors.Is(err, ErrInvalid) {
		t.Fatalf("129-byte domain: %v", err)
	}
	c.Domain, c.RuleID = limit, limit+"x"
	if _, err := SignV2(c, priv); !errors.Is(err, ErrInvalid) {
		t.Fatalf("129-byte rule_id: %v", err)
	}
}

func TestV2SigningInput(t *testing.T) {
	c, priv := fixtureV2(t)
	pub := priv.Public().(ed25519.PublicKey)
	if _, err := VerifyV2([]byte(unsignedV2), pub); err == nil {
		t.Fatal("verified unsigned document")
	}
	c.Sig = "replace me"
	raw, err := SignV2(c, priv)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, canonical) {
		t.Fatal("signed document is not canonical JCS")
	}
	want := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(unsignedV2)))
	if c.Sig != want {
		t.Fatalf("signature = %q, want %q", c.Sig, want)
	}
	// Move sig to the front, change member order and use literal '&'.
	reordered := []byte(`{ "sig": "` + want + `", ` + unsignedV2[1:])
	for _, doc := range [][]byte{raw, reordered} {
		got, err := ParseV2(doc)
		if err != nil || !reflect.DeepEqual(got, c) {
			t.Fatalf("parsed = %+v, %v", got, err)
		}
		got, err = VerifyV2(doc, pub)
		if err != nil || !reflect.DeepEqual(got, c) {
			t.Fatalf("verified = %+v, %v", got, err)
		}
	}
	for name, doc := range map[string][]byte{
		"content":   bytes.Replace(raw, []byte(`"one"`), []byte(`"two"`), 1),
		"signature": bytes.Replace(raw, []byte(want), []byte(base64.StdEncoding.EncodeToString(make([]byte, 64))), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseV2(doc); err != nil {
				t.Fatalf("structurally valid tampering: %v", err)
			}
			if _, err := VerifyV2(doc, pub); err == nil {
				t.Fatal("verified tampered document")
			}
		})
	}
	// A verifier that drops unknown fields before checking the signature
	// would still see the correctly signed original body.
	extra := append([]byte(`{"extra":true,`), raw[1:]...)
	if _, err := VerifyV2(extra, pub); err == nil {
		t.Fatal("verified document with an extra field")
	}
	if _, err := VerifyV2(raw, make(ed25519.PublicKey, ed25519.PublicKeySize)); err == nil {
		t.Fatal("verified with another key")
	}
	if _, err := VerifyV2(raw, nil); err == nil {
		t.Fatal("verified without key")
	}
	if _, err := SignV2(c, nil); err == nil {
		t.Fatal("signed without key")
	}
}

func TestV2IssuerKeyMismatch(t *testing.T) {
	c, _ := fixtureV2(t)
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	pub := other.Public().(ed25519.PublicKey)
	if _, err := SignV2(c, other); err == nil || c.Sig != "" {
		t.Fatal("signed with a key that does not match issuer_kid")
	}

	// Sign the exact canonical body with the other key, leaving issuer_kid
	// intact. The signature itself must be valid for the supplied key.
	sig := ed25519.Sign(other, []byte(unsignedV2))
	raw := []byte(`{"sig":"` + base64.StdEncoding.EncodeToString(sig) + `",` + unsignedV2[1:])
	if _, err := ParseV2(raw); err != nil {
		t.Fatal(err)
	}
	body, err := canonical(raw)
	if err != nil || !ed25519.Verify(pub, body, sig) {
		t.Fatalf("invalid signature fixture: %v", err)
	}
	if _, err := VerifyV2(raw, pub); err == nil {
		t.Fatal("verified a valid signature with a mismatched issuer_kid")
	}
}

func TestCredentialVersionIsolation(t *testing.T) {
	c, priv := fixtureV2(t)
	pub := priv.Public().(ed25519.PublicKey)
	now, err := ids.Parse(c.NotBefore)
	if err != nil {
		t.Fatal(err)
	}
	v1, err := Sign(&Credential{
		ID: c.ID, Issuer: c.Issuer, SubjectNode: c.SubjectNode, SubjectAgent: c.SubjectAgent,
		Scope: c.Scope, RosterSeq: c.RosterSeq, NotBefore: c.NotBefore, NotAfter: c.NotAfter,
	}, priv, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(v1, pub); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyV2(v1, pub); err == nil {
		t.Fatal("VerifyV2 accepted a signed v1 credential")
	}

	v2, err := SignV2(c, priv)
	if err != nil {
		t.Fatal(err)
	}
	st := openStore(t)
	if err := st.Put(v2); err != nil {
		t.Fatal(err)
	}
	d := st.Check(c.ID, c.Issuer, c.SubjectNode, c.SubjectAgent, c.Scope, pub, now)
	if d.Allow || d.Code != CodeBadDocument {
		t.Fatalf("legacy scope check of signed v2 credential = %+v", d)
	}
}

func TestV2Operations(t *testing.T) {
	for _, tc := range []struct{ op, kind string }{
		{"send.text", "msg.text"}, {"send.task", "msg.task"}, {"send.reply", "msg.reply"},
	} {
		t.Run(tc.op, func(t *testing.T) {
			c, priv := fixtureV2(t)
			c.Scope, c.Operation, c.MessageKind = []string{tc.op}, tc.op, tc.kind
			c.Issuer = c.AudienceNode
			c.RosterSeq, c.PolicySeq = 1<<53-1, 1<<53-1
			c.NotBefore = "2026-12-13T12:12:09.117Z"
			raw, err := SignV2(c, priv)
			if err != nil {
				t.Fatal(err)
			}
			got, err := VerifyV2(raw, priv.Public().(ed25519.PublicKey))
			if err != nil || !reflect.DeepEqual(got, c) {
				t.Fatalf("verified = %+v, %v", got, err)
			}
		})
	}
}

func TestV2InvalidCredentials(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*CredentialV2)
	}{
		{"v1", func(c *CredentialV2) { c.V = 1 }},
		{"type", func(c *CredentialV2) { c.Type = "delegation.action" }},
		{"self", func(c *CredentialV2) { c.Issuer = c.SubjectNode }},
		{"audience", func(c *CredentialV2) { c.AudienceNode = "other" }},
		{"uppercase issuer", func(c *CredentialV2) { c.Issuer = "Issuer" }},
		{"invalid subject node", func(c *CredentialV2) { c.SubjectNode = "node_one" }},
		{"wildcard audience and destination", func(c *CredentialV2) { c.AudienceNode, c.DestinationNode = "*", "*" }},
		{"uppercase subject agent", func(c *CredentialV2) { c.SubjectAgent = "Caller" }},
		{"wildcard represented agent", func(c *CredentialV2) { c.RepresentedAgent = "*" }},
		{"destination agent whitespace", func(c *CredentialV2) { c.DestinationAgent = "in box" }},
		{"depth", func(c *CredentialV2) { c.Depth = 1 }},
		{"parent", func(c *CredentialV2) { c.ParentID = &c.ID }},
		{"reusable", func(c *CredentialV2) { c.SingleUse = false }},
		{"scope", func(c *CredentialV2) { c.Scope = []string{"send.reply"} }},
		{"empty scope", func(c *CredentialV2) { c.Scope = []string{} }},
		{"additional scope", func(c *CredentialV2) { c.Scope = append(c.Scope, c.Operation) }},
		{"wildcard", func(c *CredentialV2) { c.Scope[0] = "send.*" }},
		{"operation", func(c *CredentialV2) { c.Operation = "send.task" }},
		{"alias", func(c *CredentialV2) { c.Operation, c.Scope[0] = "text", "text" }},
		{"case", func(c *CredentialV2) { c.Operation, c.Scope[0] = "send.Text", "send.Text" }},
		{"unknown", func(c *CredentialV2) { c.Operation, c.Scope[0], c.MessageKind = "send.file", "send.file", "msg.file" }},
		{"kind", func(c *CredentialV2) { c.MessageKind = "msg.reply" }},
		{"roster zero", func(c *CredentialV2) { c.RosterSeq = 0 }},
		{"policy zero", func(c *CredentialV2) { c.PolicySeq = 0 }},
		{"unsafe integer", func(c *CredentialV2) { c.PolicySeq = 1 << 53 }},
		{"issuer key uppercase", func(c *CredentialV2) { c.IssuerKID = "sha256:" + strings.Repeat("A", 32) }},
		{"caller key length", func(c *CredentialV2) { c.CallerKID = c.PolicyDigest }},
		{"roster digest length", func(c *CredentialV2) { c.RosterDigest = c.CallerKID }},
		{"policy digest prefix", func(c *CredentialV2) { c.PolicyDigest = "SHA256:" + strings.Repeat("a", 64) }},
		{"action digest uppercase", func(c *CredentialV2) { c.ActionDigest = "sha256:" + strings.Repeat("A", 64) }},
		{"id uppercase", func(c *CredentialV2) { c.ID = strings.ToUpper(c.ID) }},
		{"id version", func(c *CredentialV2) { c.ID = strings.Replace(c.ID, "-7", "-4", 1) }},
		{"request variant", func(c *CredentialV2) { c.RequestID = strings.Replace(c.RequestID, "-b", "-c", 1) }},
		{"request uppercase", func(c *CredentialV2) { c.RequestID = strings.ToUpper(c.RequestID) }},
		{"bad date", func(c *CredentialV2) { c.IssuedAt = "2026-02-30T12:10:09.118Z" }},
		{"offset", func(c *CredentialV2) { c.NotAfter = "2026-12-13T12:12:09.118+00:00" }},
		{"no fraction", func(c *CredentialV2) { c.NotBefore = "2026-12-13T12:11:00Z" }},
		{"extra precision", func(c *CredentialV2) { c.IssuedAt = "2026-12-13T12:10:09.1180Z" }},
		{"comma", func(c *CredentialV2) { c.NotBefore = "2026-12-13T12:10:09,118Z" }},
		{"late issuance", func(c *CredentialV2) { c.IssuedAt = "2026-12-13T12:10:09.119Z" }},
		{"empty window", func(c *CredentialV2) { c.NotBefore = c.NotAfter }},
		{"inverted window", func(c *CredentialV2) { c.NotBefore = "2026-12-13T12:12:09.119Z" }},
		{"lifetime from issuance", func(c *CredentialV2) { c.IssuedAt = "2026-12-13T12:10:09.117Z" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, priv := fixtureV2(t)
			if _, err := SignV2(c, priv); err != nil {
				t.Fatal(err)
			}
			sig := c.Sig
			tc.change(c)
			raw, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseV2(raw); err == nil {
				t.Error("parsed invalid credential")
			}
			if _, err := SignV2(c, priv); err == nil || c.Sig != sig {
				t.Error("signed invalid credential")
			}
		})
	}
	c, priv := fixtureV2(t)
	c.Domain = "\xff"
	if _, err := SignV2(c, priv); err == nil {
		t.Fatal("signed invalid UTF-8")
	}
}

func TestV2RequiredMembers(t *testing.T) {
	_, raw := signedFixtureV2(t)
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, doc map[string]json.RawMessage) {
		t.Helper()
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseV2(raw); err == nil {
			t.Error("parsed invalid document")
		}
	}
	for name, value := range doc {
		t.Run("missing/"+name, func(t *testing.T) {
			missing := maps.Clone(doc)
			delete(missing, name)
			check(t, missing)
		})
		if name != "parent_id" {
			t.Run("null/"+name, func(t *testing.T) {
				withNull := maps.Clone(doc)
				withNull[name] = json.RawMessage("null")
				check(t, withNull)
			})
		}
		if value[0] == '"' {
			t.Run("empty/"+name, func(t *testing.T) {
				empty := maps.Clone(doc)
				empty[name] = json.RawMessage(`""`)
				check(t, empty)
			})
		}
	}
}

func TestV2StrictJSON(t *testing.T) {
	_, signed := signedFixtureV2(t)
	fixture := string(signed)
	for _, tc := range []struct{ name, from, to string }{
		{"duplicate", `"v":2`, `"v":1,"v":2`},
		{"escaped duplicate", `"id":`, `"\u0069d":"other","id":`},
		{"nested duplicate", `"parent_id":null`, `"parent_id":{"x":1,"x":2}`},
		{"unknown", `"v":2`, `"v":2,"extra":true`},
		{"member case", `"rule_id"`, `"Rule_ID"`},
		{"version string", `"v":2`, `"v":"2"`},
		{"fraction", `"policy_seq":7`, `"policy_seq":7.1`},
		{"negative", `"roster_seq":3`, `"roster_seq":-1`},
		{"integer time", `"not_after":"2026-12-13T12:12:09.118Z"`, `"not_after":1797163929118`},
		{"scope string", `["send.text"]`, `"send.text"`},
		{"null scope element", `["send.text"]`, `[null]`},
		{"boolean string", `"single_use":true`, `"single_use":"true"`},
		{"invalid UTF-8", "inbox", "\xff"},
		{"invalid Unicode", "inbox", `\ud800`},
		{"trailing value", `}`, `} {}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.Replace(fixture, tc.from, tc.to, 1)
			if raw == fixture {
				t.Fatal("fixture did not change")
			}
			if _, err := ParseV2([]byte(raw)); err == nil {
				t.Error("parsed invalid JSON document")
			}
		})
	}
}

func TestV2SignatureEncoding(t *testing.T) {
	c, raw := signedFixtureV2(t)
	zeros := strings.Repeat("A", 86) + "=="
	for name, sig := range map[string]any{
		"null":                 nil,
		"number":               42,
		"empty":                "",
		"unpadded":             strings.TrimSuffix(c.Sig, "=="),
		"URL alphabet":         "_" + zeros[1:],
		"newline":              c.Sig[:4] + "\n" + c.Sig[4:],
		"nonzero padding bits": zeros[:85] + "B==",
		"short":                base64.StdEncoding.EncodeToString(make([]byte, 63)),
		"long":                 base64.StdEncoding.EncodeToString(make([]byte, 65)),
	} {
		t.Run(name, func(t *testing.T) {
			// Keep the member present even for the empty string.
			encoded, err := json.Marshal(sig)
			if err != nil {
				t.Fatal(err)
			}
			doc := []byte(`{"sig":` + string(encoded) + "," + unsignedV2[1:])
			if _, err := ParseV2(doc); err == nil {
				t.Error("parsed noncanonical signature")
			}
		})
	}
	duplicate := append([]byte(`{"sig":"duplicate",`), raw[1:]...)
	if _, err := ParseV2(duplicate); err == nil {
		t.Fatal("parsed duplicate signature")
	}
}

func TestIdentityText(t *testing.T) {
	v, _ := fixtureV2(t)
	v.Domain, v.RuleID = "example.test", "rule-1"
	if err := v.validateBody(); err != nil {
		t.Fatal(err)
	}
	limit := strings.Repeat("\u00e9", 64) // 128 bytes
	for field, target := range map[string]*string{"domain": &v.Domain, "rule_id": &v.RuleID} {
		original := *target
		for _, value := range []string{"", "\xff", "a b", "a\tb", "a\x00b", "a\u2003b", "a\u00a0b", "a\u3000b", "a\u009fb", limit + "a"} {
			*target = value
			if err := v.validateBody(); err == nil {
				t.Errorf("accepted %s %q", field, value)
			}
		}
		*target = limit
		if err := v.validateBody(); err != nil {
			t.Errorf("128-byte %s: %v", field, err)
		}
		*target = original
	}
}
