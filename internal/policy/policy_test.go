package policy

import (
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/access"
)

func mustParse(t *testing.T, s string) *File {
	t.Helper()
	f, err := Parse([]byte(s))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return f
}

const basePolicy = `{
  "v": 1,
  "datasets": {
    "ledger": {
      "default": "refuse",
      "rules": [
        {"role": "steward", "purpose": ["read","export"], "decision": "grant"},
        {"agent": "node-b/helper", "purpose": ["debug"], "decision": "grant", "max_window_s": 3600, "max_rows": 100},
        {"role": "worker", "purpose": ["read"], "decision": "escalate"},
        {"role": "anyone", "purpose": ["export"], "decision": "grant", "max_rows": 10}
      ]
    }
  }
}`

func TestFirstMatchWinsInFileOrder(t *testing.T) {
	f := mustParse(t, basePolicy)
	// A steward asking for export matches rule 0 (grant) before rule 3, which would
	// have capped it at 10 rows. Order is the point.
	a := f.Decide(Ask{Dataset: "ledger", Purpose: "export", Role: "steward"})
	if a.Decision != Grant {
		t.Fatalf("steward export = %v, want grant (rule 0)", a.Decision)
	}
	if a.Why != "rule 0" {
		t.Errorf("why = %q, want rule 0", a.Why)
	}
}

func TestDefaultAppliesWhenNothingMatches(t *testing.T) {
	f := mustParse(t, basePolicy)
	a := f.Decide(Ask{Dataset: "ledger", Purpose: "backup", Role: "worker"})
	if a.Decision != Refuse || a.Why != "default" {
		t.Fatalf("unmatched = %v (%s), want refuse via default", a.Decision, a.Why)
	}
}

func TestUnknownDatasetIsRefused(t *testing.T) {
	f := mustParse(t, basePolicy)
	a := f.Decide(Ask{Dataset: "salaries", Purpose: "read", Role: "steward"})
	if a.Decision != Refuse {
		t.Fatalf("unknown dataset = %v, want refuse", a.Decision)
	}
	// A dataset the policy does not mention is not a dataset the holder offers, even
	// when another dataset would have granted the same role and purpose.
}

func TestAgentRuleAndCaps(t *testing.T) {
	f := mustParse(t, basePolicy)
	// Within the row cap: granted by rule 1.
	small := access.Request{Scope: access.Scope{Rows: []access.RowRange{{From: 0, To: 50}}}}
	a := f.Decide(Ask{Dataset: "ledger", Purpose: "debug", Agent: "node-b/helper", Request: small})
	if a.Decision != Grant {
		t.Fatalf("in-cap debug = %v, want grant (rule 1)", a.Decision)
	}
	// Beyond the row cap: escalated, and the reason names the cap. Never truncated.
	big := access.Request{Scope: access.Scope{Rows: []access.RowRange{{From: 0, To: 500}}}}
	a = f.Decide(Ask{Dataset: "ledger", Purpose: "debug", Agent: "node-b/helper", Request: big})
	if a.Decision != Escalate {
		t.Fatalf("over-cap debug = %v, want escalate", a.Decision)
	}
	if !strings.Contains(a.Capped, "max_rows") {
		t.Errorf("capped reason = %q, want it to name max_rows", a.Capped)
	}
}

func TestRoleMatchIsCaseInsensitiveButAgentIsExact(t *testing.T) {
	f := mustParse(t, basePolicy)
	if a := f.Decide(Ask{Dataset: "ledger", Purpose: "read", Role: "STEWARD"}); a.Decision != Grant {
		t.Errorf("role match should ignore case: %v", a.Decision)
	}
	// Agents are identity strings from the roster; folding their case would let
	// 'node-b/Helper' be a different agent from 'node-b/helper'.
	a := f.Decide(Ask{Dataset: "ledger", Purpose: "debug", Agent: "node-b/HELPER"})
	if a.Decision != Refuse {
		t.Errorf("agent match must be exact: %v", a.Decision)
	}
}

func TestWildcardPurposeMustBeWritten(t *testing.T) {
	f := mustParse(t, `{"v":1,"datasets":{"d":{"default":"refuse","rules":[
		{"role":"steward","purpose":["*"],"decision":"grant"}]}}}`)
	if a := f.Decide(Ask{Dataset: "d", Purpose: "backup", Role: "steward"}); a.Decision != Grant {
		t.Fatalf("wildcard purpose = %v, want grant", a.Decision)
	}
	// A rule with an empty purpose list is refused at load rather than silently
	// matching nothing. A dead rule in a policy file is worse than a syntax error:
	// it is a line someone believed was protecting something.
	if _, err := Parse([]byte(`{"v":1,"datasets":{"d":{"default":"grant","rules":[
		{"role":"steward","purpose":[],"decision":"refuse"}]}}}`)); err == nil {
		t.Fatal("a rule with an empty purpose list was accepted")
	}
}

func TestBadPoliciesAreRefusedAtLoad(t *testing.T) {
	cases := []struct {
		name string
		doc  string
		want string
	}{
		{"no default", `{"v":1,"datasets":{"d":{"rules":[]}}}`, "no default"},
		{"bad default", `{"v":1,"datasets":{"d":{"default":"allow"}}}`, "not grant, refuse or escalate"},
		{"no match key", `{"v":1,"datasets":{"d":{"default":"refuse","rules":[{"purpose":["read"],"decision":"grant"}]}}}`, "matches nothing"},
		{"no purpose", `{"v":1,"datasets":{"d":{"default":"refuse","rules":[{"role":"r","decision":"grant"}]}}}`, "no purpose"},
		{"bad purpose", `{"v":1,"datasets":{"d":{"default":"refuse","rules":[{"role":"r","purpose":["whatever"],"decision":"grant"}]}}}`, "not in the vocabulary"},
		{"bad decision", `{"v":1,"datasets":{"d":{"default":"refuse","rules":[{"role":"r","purpose":["read"],"decision":"maybe"}]}}}`, "not grant, refuse or escalate"},
		{"unknown member", `{"v":1,"datasets":{"d":{"default":"refuse","allow_all":true}}}`, "unknown field"},
		{"bad version", `{"v":2,"datasets":{"d":{"default":"refuse"}}}`, "unsupported version"},
		{"empty", `{"v":1,"datasets":{}}`, "no datasets"},
		{"trailing", `{"v":1,"datasets":{"d":{"default":"refuse"}}} {}`, "trailing"},
	}
	for _, c := range cases {
		_, err := Parse([]byte(c.doc))
		if err == nil {
			t.Errorf("%s: accepted a bad policy", c.name)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not mention %q", c.name, err, c.want)
		}
	}
}

func TestWildcardRoleMatchesEveryRole(t *testing.T) {
	f := mustParse(t, `{"v":1,"datasets":{"d":{"default":"refuse","rules":[
		{"role":"*","purpose":["read"],"decision":"grant"}]}}}`)
	for _, role := range []string{"steward", "worker", ""} {
		if a := f.Decide(Ask{Dataset: "d", Purpose: "read", Role: role}); a.Decision != Grant {
			t.Errorf("role %q with a * rule = %v, want grant", role, a.Decision)
		}
	}
	// An agent-only rule must not match a request that names no agent.
	f2 := mustParse(t, `{"v":1,"datasets":{"d":{"default":"refuse","rules":[
		{"agent":"node-b/helper","purpose":["read"],"decision":"grant"}]}}}`)
	if a := f2.Decide(Ask{Dataset: "d", Purpose: "read"}); a.Decision != Refuse {
		t.Errorf("agent rule matched a request with no agent: %v", a.Decision)
	}
}

func TestDecideNeverGrantsADatasetTheFileDoesNotMention(t *testing.T) {
	// A policy with a permissive default for one dataset must not leak to another.
	f := mustParse(t, `{"v":1,"datasets":{"public":{"default":"grant"}}}`)
	if a := f.Decide(Ask{Dataset: "public", Purpose: "read", Role: "x"}); a.Decision != Grant {
		t.Fatalf("public default: %v, want grant", a.Decision)
	}
	if a := f.Decide(Ask{Dataset: "private", Purpose: "read", Role: "x"}); a.Decision != Refuse {
		t.Fatalf("private (unmentioned): %v, want refuse", a.Decision)
	}
}
