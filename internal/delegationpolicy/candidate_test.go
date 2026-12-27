package delegationpolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/mmini-bot/a2a/internal/jcs"
)

func TestParseCandidateAcceptsAbsentAndEmptySig(t *testing.T) {
	f := newFixture(t)
	unsigned := f.policy
	unsigned.Rules = []Rule{f.policy.Rules[0]}
	canonical, err := jcs.Marshal(&unsigned)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(canonical, []byte(`"sig"`)) {
		t.Fatalf("unsigned canonical document contains sig: %s", canonical)
	}
	p, body, err := ParseCandidate(canonical)
	if err != nil {
		t.Fatalf("ParseCandidate canonical: %v", err)
	}
	if p.Sig != "" {
		t.Fatalf("candidate sig = %q, want empty", p.Sig)
	}
	if !bytes.Equal(body, canonical) {
		t.Fatalf("canonical bytes differ: got %s want %s", body, canonical)
	}
	pretty, err := json.MarshalIndent(&unsigned, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if _, pbody, err := ParseCandidate(pretty); err != nil {
		t.Fatalf("ParseCandidate pretty: %v", err)
	} else if !bytes.Equal(pbody, canonical) {
		t.Fatalf("pretty candidate canonicalized differently: got %s want %s", pbody, canonical)
	}
	var doc map[string]any
	if err := json.Unmarshal(canonical, &doc); err != nil {
		t.Fatal(err)
	}
	doc["sig"] = ""
	withEmpty, err := jcs.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, body, err := ParseCandidate(withEmpty); err != nil {
		t.Fatalf("ParseCandidate empty sig: %v", err)
	} else if !bytes.Equal(body, canonical) {
		t.Fatalf("empty sig candidate canonicalized differently: got %s want %s", body, canonical)
	}
}

func TestParseCandidateRefusesSignedAndMalformed(t *testing.T) {
	f := newFixture(t)
	signed := f.signed(t)
	if _, _, err := ParseCandidate(signed); !errors.Is(err, ErrInvalid) {
		t.Fatalf("signed document accepted as candidate: %v", err)
	}
	unsigned := f.policy
	unsigned.Rules = []Rule{f.policy.Rules[0]}
	canonical, err := jcs.Marshal(&unsigned)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(canonical, &doc); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		edit func(map[string]any)
	}{
		{"nonempty sig", func(m map[string]any) { m["sig"] = "AAAA" }},
		{"null sig", func(m map[string]any) { m["sig"] = nil }},
		{"numeric sig", func(m map[string]any) { m["sig"] = 1 }},
		{"unknown member", func(m map[string]any) { m["extra"] = true }},
		{"missing domain", func(m map[string]any) { delete(m, "domain") }},
		{"missing key_id", func(m map[string]any) { delete(m, "key_id") }},
		{"null prev", func(m map[string]any) { m["prev"] = nil }},
		{"wrong-case member", func(m map[string]any) { m["Domain"] = m["domain"]; delete(m, "domain") }},
		{"invalid rule", func(m map[string]any) {
			rules := m["rules"].([]any)
			rules[0].(map[string]any)["max_depth"] = 1
		}},
		{"unknown rule member", func(m map[string]any) {
			rules := m["rules"].([]any)
			rules[0].(map[string]any)["note"] = "x"
		}},
		{"missing rule member", func(m map[string]any) {
			rules := m["rules"].([]any)
			delete(rules[0].(map[string]any), "caller_key")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := cloneMap(t, doc)
			tc.edit(bad)
			raw := mustJSON(t, bad)
			if _, _, err := ParseCandidate(raw); !errors.Is(err, ErrInvalid) {
				t.Fatalf("ParseCandidate accepted %s: %v", tc.name, err)
			}
		})
	}
}

func TestParseUnchangedForUnsignedDocument(t *testing.T) {
	f := newFixture(t)
	unsigned := f.policy
	unsigned.Rules = []Rule{f.policy.Rules[0]}
	raw, err := jcs.Marshal(&unsigned)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(raw); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Parse accepted unsigned document: %v", err)
	}
	if _, err := Verify(raw, f.policyPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Verify accepted unsigned document: %v", err)
	}
}
