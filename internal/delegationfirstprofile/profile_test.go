package delegationfirstprofile

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
)

func fpNewKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func fpKeyStr(pub ed25519.PublicKey) string { return identity.SignKeyString(pub) }

func fpDigest(fill string) string { return "sha256:" + strings.Repeat(fill, 32) }

type fpFixture struct {
	policyPub  ed25519.PublicKey
	policyPriv ed25519.PrivateKey
	issuerPub  ed25519.PublicKey
	callerPub  ed25519.PublicKey
	statusPub  ed25519.PublicKey
	issuer2Pub ed25519.PublicKey
	caller2Pub ed25519.PublicKey
	status2Pub ed25519.PublicKey

	nodeAKey  string
	nodeBKey  string
	agentAKey string
	agentBKey string

	policy delegationpolicy.Policy
	roster *roster.Roster
}

func fpNewFixture(t *testing.T) *fpFixture {
	t.Helper()
	f := &fpFixture{}
	var priv ed25519.PrivateKey
	f.policyPub, f.policyPriv = fpNewKey(t)
	f.issuerPub, priv = fpNewKey(t)
	_ = priv
	f.callerPub, priv = fpNewKey(t)
	_ = priv
	f.statusPub, priv = fpNewKey(t)
	_ = priv
	f.issuer2Pub, priv = fpNewKey(t)
	_ = priv
	f.caller2Pub, priv = fpNewKey(t)
	_ = priv
	f.status2Pub, priv = fpNewKey(t)
	_ = priv
	nodeAPub, _ := fpNewKey(t)
	nodeBPub, _ := fpNewKey(t)
	hubPub, _ := fpNewKey(t)
	hub2Pub, _ := fpNewKey(t)
	agentAPub, _ := fpNewKey(t)
	agentBPub, _ := fpNewKey(t)
	f.nodeAKey = fpKeyStr(nodeAPub)
	f.nodeBKey = fpKeyStr(nodeBPub)
	f.agentAKey = fpKeyStr(agentAPub)
	f.agentBKey = fpKeyStr(agentBPub)
	f.roster = &roster.Roster{
		Seq: 7,
		Nodes: []roster.Node{
			{ID: "node-a", SignKey: f.nodeAKey, Agents: []string{"agent-a", "agent-a2"},
				AgentKeys: map[string]string{"agent-a": f.agentAKey}},
			{ID: "node-b", SignKey: f.nodeBKey, Agents: []string{"agent-b", "agent-b2"},
				AgentKeys: map[string]string{"agent-b": f.agentBKey}},
			{ID: "hub", SignKey: fpKeyStr(hubPub)},
			{ID: "hub2", SignKey: fpKeyStr(hub2Pub)},
		},
	}
	f.policy = delegationpolicy.Policy{
		V:            delegationpolicy.Version,
		Type:         delegationpolicy.DocType,
		Domain:       "example.test",
		Seq:          1,
		Prev:         "",
		RosterSeq:    7,
		RosterDigest: fpDigest("ab"),
		IssuedAt:     "2026-12-20T10:00:00.000Z",
		NotAfter:     "2026-12-21T10:00:00.000Z",
		KeyID:        identity.Fingerprint(f.policyPub),
		Rules: []delegationpolicy.Rule{{
			RuleID:             "rule-text",
			Enabled:            true,
			Issuer:             "hub",
			IssuerKey:          fpKeyStr(f.issuerPub),
			SubjectNode:        "node-a",
			SubjectAgent:       "agent-a",
			CallerKey:          fpKeyStr(f.callerPub),
			RepresentedAgent:   "agent-a",
			AudienceNode:       "node-b",
			DestinationAgent:   "agent-b",
			Operation:          "send.text",
			MessageKind:        "msg.text",
			MaxLifetimeSeconds: 60,
			Freshness:          "fresh",
			StatusNode:         "hub",
			StatusKey:          fpKeyStr(f.statusPub),
			MaxDepth:           0,
		}},
	}
	return f
}

func (f *fpFixture) policyCopy() delegationpolicy.Policy {
	p := f.policy
	p.Rules = append([]delegationpolicy.Rule(nil), f.policy.Rules...)
	return p
}

func (f *fpFixture) secondRule() delegationpolicy.Rule {
	return delegationpolicy.Rule{
		RuleID:             "rule-two",
		Enabled:            true,
		Issuer:             "hub2",
		IssuerKey:          fpKeyStr(f.issuer2Pub),
		SubjectNode:        "node-a",
		SubjectAgent:       "agent-a2",
		CallerKey:          fpKeyStr(f.caller2Pub),
		RepresentedAgent:   "agent-a2",
		AudienceNode:       "node-b",
		DestinationAgent:   "agent-b2",
		Operation:          "send.text",
		MessageKind:        "msg.text",
		MaxLifetimeSeconds: 60,
		Freshness:          "fresh",
		StatusNode:         "hub2",
		StatusKey:          fpKeyStr(f.status2Pub),
		MaxDepth:           0,
	}
}

func (f *fpFixture) rosterCopy() *roster.Roster {
	r := *f.roster
	r.Nodes = make([]roster.Node, len(f.roster.Nodes))
	for i, n := range f.roster.Nodes {
		r.Nodes[i] = n
		r.Nodes[i].Agents = append([]string(nil), n.Agents...)
		if n.AgentKeys != nil {
			r.Nodes[i].AgentKeys = make(map[string]string, len(n.AgentKeys))
			for k, v := range n.AgentKeys {
				r.Nodes[i].AgentKeys[k] = v
			}
		}
	}
	return &r
}

func (f *fpFixture) node(r *roster.Roster, id string) *roster.Node {
	for i := range r.Nodes {
		if r.Nodes[i].ID == id {
			return &r.Nodes[i]
		}
	}
	return nil
}

func fpExpectRefused(t *testing.T, name string, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: refused check accepted", name)
	}
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("%s: error does not wrap ErrInvalid: %v", name, err)
	}
	if want != "" && !strings.Contains(err.Error(), want) {
		t.Fatalf("%s: error %q does not mention %q", name, err, want)
	}
}

func TestCheckPolicyPositive(t *testing.T) {
	f := fpNewFixture(t)
	p := f.policyCopy()
	if err := CheckPolicy(&p, f.roster); err != nil {
		t.Fatalf("valid policy refused: %v", err)
	}
	raw, err := delegationpolicy.Sign(&p, f.policyPriv)
	if err != nil {
		t.Fatalf("sign fixture policy: %v", err)
	}
	verified, err := delegationpolicy.Verify(raw, f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckPolicy(verified, f.roster); err != nil {
		t.Fatalf("verified policy refused: %v", err)
	}
	withTwo := f.policyCopy()
	withTwo.Rules = append(withTwo.Rules, f.secondRule())
	if err := CheckPolicy(&withTwo, f.roster); err != nil {
		t.Fatalf("valid two-rule policy refused: %v", err)
	}
}

func TestCheckPolicyRuleRefusals(t *testing.T) {
	f := fpNewFixture(t)
	cases := []struct {
		name   string
		want   string
		mutate func(r *delegationpolicy.Rule)
	}{
		{"bounded freshness", "freshness", func(r *delegationpolicy.Rule) { r.Freshness = "bounded" }},
		{"send.task", "operation", func(r *delegationpolicy.Rule) {
			r.Operation = "send.task"
			r.MessageKind = "msg.task"
		}},
		{"send.reply", "operation", func(r *delegationpolicy.Rule) {
			r.Operation = "send.reply"
			r.MessageKind = "msg.reply"
		}},
		{"message kind", "message_kind", func(r *delegationpolicy.Rule) { r.MessageKind = "msg.task" }},
		{"depth above zero", "max_depth", func(r *delegationpolicy.Rule) { r.MaxDepth = 1 }},
		{"lifetime above 120", "max_lifetime_seconds", func(r *delegationpolicy.Rule) { r.MaxLifetimeSeconds = 121 }},
		{"lifetime zero", "max_lifetime_seconds", func(r *delegationpolicy.Rule) { r.MaxLifetimeSeconds = 0 }},
		{"bad rule id space", "rule_id", func(r *delegationpolicy.Rule) { r.RuleID = "bad rule" }},
		{"bad rule id non-ascii", "rule_id", func(r *delegationpolicy.Rule) { r.RuleID = "rule-\u00e9" }},
		{"empty rule id", "rule_id", func(r *delegationpolicy.Rule) { r.RuleID = "" }},
		{"issuer differs status node", "status_node", func(r *delegationpolicy.Rule) { r.StatusNode = "hub2" }},
		{"subject differs represented", "subject_agent", func(r *delegationpolicy.Rule) { r.SubjectAgent = "agent-a2" }},
		{"master subject agent", "subject_agent", func(r *delegationpolicy.Rule) { r.RepresentedAgent = "agent-a2" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := f.policyCopy()
			tc.mutate(&p.Rules[0])
			fpExpectRefused(t, tc.name, CheckPolicy(&p, f.roster), tc.want)
		})
	}
}

func TestCheckPolicyKeySeparation(t *testing.T) {
	f := fpNewFixture(t)
	cases := []struct {
		name   string
		want   string
		mutate func(p *delegationpolicy.Policy)
	}{
		{"caller equals issuer", "pairwise distinct", func(p *delegationpolicy.Policy) {
			p.Rules[0].CallerKey = p.Rules[0].IssuerKey
		}},
		{"status equals caller", "pairwise distinct", func(p *delegationpolicy.Policy) {
			p.Rules[0].StatusKey = p.Rules[0].CallerKey
		}},
		{"issuer equals policy key", "policy key_id", func(p *delegationpolicy.Policy) {
			p.Rules[0].IssuerKey = fpKeyStr(f.policyPub)
		}},
		{"caller equals policy key", "policy key_id", func(p *delegationpolicy.Policy) {
			p.Rules[0].CallerKey = fpKeyStr(f.policyPub)
		}},
		{"status equals policy key", "policy key_id", func(p *delegationpolicy.Policy) {
			p.Rules[0].StatusKey = fpKeyStr(f.policyPub)
		}},
		{"issuer equals roster node sign key", "sign_key", func(p *delegationpolicy.Policy) {
			p.Rules[0].IssuerKey = f.nodeAKey
		}},
		{"caller equals roster node sign key", "sign_key", func(p *delegationpolicy.Policy) {
			p.Rules[0].CallerKey = f.nodeBKey
		}},
		{"status equals roster node sign key", "sign_key", func(p *delegationpolicy.Policy) {
			p.Rules[0].StatusKey = f.nodeAKey
		}},
		{"issuer equals agent key", "agent_keys", func(p *delegationpolicy.Policy) {
			p.Rules[0].IssuerKey = f.agentAKey
		}},
		{"caller equals agent key", "agent_keys", func(p *delegationpolicy.Policy) {
			p.Rules[0].CallerKey = f.agentBKey
		}},
		{"status equals agent key", "agent_keys", func(p *delegationpolicy.Policy) {
			p.Rules[0].StatusKey = f.agentBKey
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := f.policyCopy()
			tc.mutate(&p)
			fpExpectRefused(t, tc.name, CheckPolicy(&p, f.roster), tc.want)
		})
	}
}

func TestCheckPolicyEnabledRuleCollisions(t *testing.T) {
	f := fpNewFixture(t)
	t.Run("two enabled rules share issuer node", func(t *testing.T) {
		p := f.policyCopy()
		r2 := f.secondRule()
		r2.Issuer = "hub"
		r2.StatusNode = "hub"
		p.Rules = append(p.Rules, r2)
		fpExpectRefused(t, "issuer node", CheckPolicy(&p, f.roster), "share issuer node")
	})
	t.Run("two enabled rules share selector scope", func(t *testing.T) {
		p := f.policyCopy()
		r2 := f.secondRule()
		r2.RuleID = "rule-collide"
		r2.SubjectAgent = "agent-a"
		r2.RepresentedAgent = "agent-a"
		r2.DestinationAgent = "agent-b"
		p.Rules = append(p.Rules, r2)
		fpExpectRefused(t, "selector scope", CheckPolicy(&p, f.roster), "selector scope")
	})
	t.Run("disabled duplicate is allowed", func(t *testing.T) {
		p := f.policyCopy()
		r2 := f.secondRule()
		r2.Enabled = false
		r2.Issuer = "hub"
		r2.StatusNode = "hub"
		p.Rules = append(p.Rules, r2)
		if err := CheckPolicy(&p, f.roster); err != nil {
			t.Fatalf("disabled rule refused: %v", err)
		}
	})
}

func TestCheckPolicySelectorScope(t *testing.T) {
	f := fpNewFixture(t)
	t.Run("represented hosted by wrong node", func(t *testing.T) {
		r := f.rosterCopy()
		na := f.node(r, "node-a")
		na.Agents = []string{"agent-a2"}
		nb := f.node(r, "node-b")
		nb.Agents = append(nb.Agents, "agent-a")
		p := f.policyCopy()
		fpExpectRefused(t, "represented wrong", CheckPolicy(&p, r), "represented agent")
	})
	t.Run("represented hosted by two nodes", func(t *testing.T) {
		r := f.rosterCopy()
		nb := f.node(r, "node-b")
		nb.Agents = append(nb.Agents, "agent-a")
		p := f.policyCopy()
		fpExpectRefused(t, "represented two", CheckPolicy(&p, r), "represented agent")
	})
	t.Run("destination hosted by wrong node", func(t *testing.T) {
		r := f.rosterCopy()
		na := f.node(r, "node-a")
		na.Agents = append(na.Agents, "agent-b")
		p := f.policyCopy()
		fpExpectRefused(t, "destination wrong", CheckPolicy(&p, r), "destination agent")
	})
	t.Run("destination hosted by two nodes", func(t *testing.T) {
		r := f.rosterCopy()
		hub := f.node(r, "hub")
		hub.Agents = []string{"agent-b"}
		p := f.policyCopy()
		fpExpectRefused(t, "destination two", CheckPolicy(&p, r), "destination agent")
	})
	t.Run("issuer hosts represented agent", func(t *testing.T) {
		p := f.policyCopy()
		p.Rules[0].Issuer = "node-a"
		p.Rules[0].StatusNode = "node-a"
		fpExpectRefused(t, "issuer hosts represented", CheckPolicy(&p, f.roster), "neither agent")
	})
	t.Run("missing subject node", func(t *testing.T) {
		p := f.policyCopy()
		p.Rules[0].SubjectNode = "node-x"
		fpExpectRefused(t, "missing subject", CheckPolicy(&p, f.roster), "not in the roster")
	})
	t.Run("missing audience node", func(t *testing.T) {
		p := f.policyCopy()
		p.Rules[0].AudienceNode = "node-x"
		fpExpectRefused(t, "missing audience", CheckPolicy(&p, f.roster), "not in the roster")
	})
	t.Run("missing issuer node", func(t *testing.T) {
		p := f.policyCopy()
		p.Rules[0].Issuer = "node-x"
		p.Rules[0].StatusNode = "node-x"
		fpExpectRefused(t, "missing issuer", CheckPolicy(&p, f.roster), "issuer node")
	})
	t.Run("missing status node", func(t *testing.T) {
		p := f.policyCopy()
		p.Rules[0].StatusNode = "node-x"
		fpExpectRefused(t, "missing status", CheckPolicy(&p, f.roster), "status_node")
	})
}

func fpApproval(t *testing.T, priv ed25519.PrivateKey, p *delegationpolicy.Policy, rule delegationpolicy.Rule, candidateDigest string) *Approval {
	t.Helper()
	return fpApprovalChallenge(t, priv, p, rule, candidateDigest, "challenge-1")
}

func fpApprovalChallenge(t *testing.T, priv ed25519.PrivateKey, p *delegationpolicy.Policy, rule delegationpolicy.Rule, candidateDigest, challengeID string) *Approval {
	t.Helper()
	scope, err := ScopeDigest(p, rule)
	if err != nil {
		t.Fatal(err)
	}
	a := &Approval{
		ChallengeID:     challengeID,
		RequestDigest:   fpDigest("11"),
		Agent:           rule.SubjectAgent,
		CallerKey:       rule.CallerKey,
		RuleID:          rule.RuleID,
		ScopeDigest:     scope,
		CandidateDigest: candidateDigest,
		RosterSeq:       p.RosterSeq,
		RosterDigest:    p.RosterDigest,
	}
	if _, err := SignApproval(a, priv); err != nil {
		t.Fatalf("sign approval: %v", err)
	}
	return a
}

func fpLedgerRecord(t *testing.T, a *Approval) *LedgerRecord {
	t.Helper()
	raw, err := jcs.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	return &LedgerRecord{
		ChallengeID:   a.ChallengeID,
		ScopeDigest:   a.ScopeDigest,
		ApprovalBytes: base64.StdEncoding.EncodeToString(raw),
	}
}

func fpLedgerJSON(t *testing.T, rec *LedgerRecord) []byte {
	t.Helper()
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestApprovalSignAndVerify(t *testing.T) {
	f := fpNewFixture(t)
	p := f.policyCopy()
	digest, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	a := fpApproval(t, f.policyPriv, &p, p.Rules[0], digest)
	raw, err := jcs.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, canonical) {
		t.Fatal("signed approval is not canonical JCS")
	}
	got, err := VerifyApproval(raw, f.policyPub)
	if err != nil {
		t.Fatalf("verify approval: %v", err)
	}
	if got.ChallengeID != a.ChallengeID || got.CandidateDigest != digest ||
		got.ScopeDigest != a.ScopeDigest || got.RuleID != a.RuleID ||
		got.CallerKey != a.CallerKey || got.Sig != a.Sig {
		t.Fatalf("round trip mismatch: %+v != %+v", got, a)
	}
	if _, err := VerifyApproval(raw, fpKeyStrTestPub(t)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("verify with wrong key: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	tampered := fpCloneMap(t, doc)
	tampered["agent"] = "agent-a2"
	if _, err := VerifyApproval(fpMustJSON(t, tampered), f.policyPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("tampered approval accepted: %v", err)
	}
	tampered = fpCloneMap(t, doc)
	sigText := tampered["sig"].(string)
	b := []byte(sigText)
	if b[0] == 'A' {
		b[0] = 'B'
	} else {
		b[0] = 'A'
	}
	tampered["sig"] = string(b)
	if _, err := VerifyApproval(fpMustJSON(t, tampered), f.policyPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("tampered signature accepted: %v", err)
	}
}

func fpKeyStrTestPub(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _ := fpNewKey(t)
	return pub
}

func fpCloneMap(t *testing.T, src map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(src)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func fpMustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestApprovalStrictDecode(t *testing.T) {
	f := fpNewFixture(t)
	p := f.policyCopy()
	digest, _ := p.Digest()
	a := fpApproval(t, f.policyPriv, &p, p.Rules[0], digest)
	raw, err := jcs.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, name := range approvalMembers {
		t.Run("missing "+name, func(t *testing.T) {
			bad := fpCloneMap(t, doc)
			delete(bad, name)
			if _, err := VerifyApproval(fpMustJSON(t, bad), f.policyPub); !errors.Is(err, ErrInvalid) {
				t.Fatalf("missing %s accepted: %v", name, err)
			}
		})
		t.Run("null "+name, func(t *testing.T) {
			bad := fpCloneMap(t, doc)
			bad[name] = nil
			if _, err := VerifyApproval(fpMustJSON(t, bad), f.policyPub); !errors.Is(err, ErrInvalid) {
				t.Fatalf("null %s accepted: %v", name, err)
			}
		})
	}
	bad := fpCloneMap(t, doc)
	bad["extra"] = true
	if _, err := VerifyApproval(fpMustJSON(t, bad), f.policyPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown member accepted: %v", err)
	}
	bad = fpCloneMap(t, doc)
	delete(bad, "rule_id")
	bad["Rule_ID"] = doc["rule_id"]
	if _, err := VerifyApproval(fpMustJSON(t, bad), f.policyPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong-case member accepted: %v", err)
	}
	for _, field := range []string{"request_digest", "scope_digest", "candidate_digest", "roster_digest"} {
		for _, value := range []any{"sha256:abc", "sha256:" + strings.Repeat("AB", 32), "sha256:" + strings.Repeat("a", 63), "bad"} {
			bad = fpCloneMap(t, doc)
			bad[field] = value
			if _, err := VerifyApproval(fpMustJSON(t, bad), f.policyPub); !errors.Is(err, ErrInvalid) {
				t.Fatalf("%s=%v accepted: %v", field, value, err)
			}
		}
	}
	for _, tc := range []struct {
		field string
		value any
	}{
		{"roster_seq", 0},
		{"roster_seq", -1},
		{"caller_key", "bad"},
		{"caller_key", strings.ToUpper(a.CallerKey)},
		{"agent", "Bad Agent"},
		{"challenge_id", ""},
		{"rule_id", ""},
		{"sig", "abc"},
	} {
		bad = fpCloneMap(t, doc)
		bad[tc.field] = tc.value
		if _, err := VerifyApproval(fpMustJSON(t, bad), f.policyPub); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s=%v accepted: %v", tc.field, tc.value, err)
		}
	}
	dup := strings.Replace(string(raw), `"agent":"agent-a"`, `"agent":"agent-a","agent":"agent-a"`, 1)
	if dup == string(raw) {
		t.Fatal("duplicate injection failed")
	}
	if _, err := VerifyApproval([]byte(dup), f.policyPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("duplicate member accepted: %v", err)
	}
	if _, err := VerifyApproval(append(append([]byte{}, raw...), []byte("{}")...), f.policyPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("trailing data accepted: %v", err)
	}
}

func TestSignApprovalRefusesBadInput(t *testing.T) {
	f := fpNewFixture(t)
	p := f.policyCopy()
	digest, _ := p.Digest()
	a := fpApproval(t, f.policyPriv, &p, p.Rules[0], digest)
	if _, err := SignApproval(nil, f.policyPriv); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil approval accepted: %v", err)
	}
	if _, err := SignApproval(a, ed25519.PrivateKey(nil)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil key accepted: %v", err)
	}
	bad := *a
	bad.CandidateDigest = "sha256:bad"
	if _, err := SignApproval(&bad, f.policyPriv); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad digest accepted: %v", err)
	}
	bad = *a
	bad.CallerKey = "ed25519:short"
	if _, err := SignApproval(&bad, f.policyPriv); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad caller key accepted: %v", err)
	}
}

func TestCheckCoverageGenesisAndDisabled(t *testing.T) {
	f := fpNewFixture(t)
	p := f.policyCopy()
	if err := CheckCoverage(&p, nil, nil, nil, f.policyPub); !errors.Is(err, ErrInvalid) ||
		!strings.Contains(err.Error(), "genesis") {
		t.Fatalf("genesis with enabled rule and empty approvals: %v", err)
	}
	disabled := f.policyCopy()
	disabled.Rules[0].Enabled = false
	if err := CheckCoverage(&disabled, nil, nil, nil, f.policyPub); err != nil {
		t.Fatalf("disabled rule needs no approval: %v", err)
	}
	digest, _ := p.Digest()
	a := fpApproval(t, f.policyPriv, &p, p.Rules[0], digest)
	if err := CheckCoverage(&p, nil, []*Approval{a}, nil, f.policyPub); !errors.Is(err, ErrInvalid) ||
		!strings.Contains(err.Error(), "ledger") {
		t.Fatalf("genesis approval without ledger record: %v", err)
	}
	if err := CheckCoverage(&p, nil, []*Approval{a}, []*LedgerRecord{fpLedgerRecord(t, a)}, f.policyPub); err != nil {
		t.Fatalf("genesis approval with ledger record refused: %v", err)
	}
	disabledDigest, _ := disabled.Digest()
	disabledApproval := fpApproval(t, f.policyPriv, &disabled, disabled.Rules[0], disabledDigest)
	if err := CheckCoverage(&disabled, nil, []*Approval{disabledApproval}, []*LedgerRecord{fpLedgerRecord(t, disabledApproval)}, f.policyPub); !errors.Is(err, ErrInvalid) ||
		!strings.Contains(err.Error(), "unused") {
		t.Fatalf("approval for disabled rule: %v", err)
	}
}

func TestCheckCoverageOmittedAndUnused(t *testing.T) {
	f := fpNewFixture(t)
	two := f.policyCopy()
	two.Rules = append(two.Rules, f.secondRule())
	digest, _ := two.Digest()
	firstApproval := fpApproval(t, f.policyPriv, &two, two.Rules[0], digest)
	if err := CheckCoverage(&two, nil, []*Approval{firstApproval}, []*LedgerRecord{fpLedgerRecord(t, firstApproval)}, f.policyPub); !errors.Is(err, ErrInvalid) ||
		!strings.Contains(err.Error(), "rule-two") {
		t.Fatalf("omitted approval for second rule: %v", err)
	}
	secondApproval := fpApprovalChallenge(t, f.policyPriv, &two, two.Rules[1], digest, "challenge-2")
	both := []*Approval{firstApproval, secondApproval}
	if err := CheckCoverage(&two, nil, both, []*LedgerRecord{fpLedgerRecord(t, firstApproval), fpLedgerRecord(t, secondApproval)}, f.policyPub); err != nil {
		t.Fatalf("both approvals with ledger records refused: %v", err)
	}

	one := f.policyCopy()
	oneDigest, _ := one.Digest()
	good := fpApproval(t, f.policyPriv, &one, one.Rules[0], oneDigest)
	otherRule := one.Rules[0]
	otherRule.RuleID = "rule-other"
	unused := fpApprovalChallenge(t, f.policyPriv, &one, otherRule, oneDigest, "challenge-2")
	if err := CheckCoverage(&one, nil, []*Approval{good, unused}, []*LedgerRecord{fpLedgerRecord(t, good)}, f.policyPub); !errors.Is(err, ErrInvalid) ||
		!strings.Contains(err.Error(), "unused") {
		t.Fatalf("unused approval: %v", err)
	}
	// An approval for a rule that exists but is disabled is unused too.
	r2 := f.secondRule()
	r2.Enabled = false
	withDisabled := f.policyCopy()
	withDisabled.Rules = append(withDisabled.Rules, r2)
	withDisabledDigest, _ := withDisabled.Digest()
	goodOne := fpApproval(t, f.policyPriv, &withDisabled, withDisabled.Rules[0], withDisabledDigest)
	forDisabled := fpApprovalChallenge(t, f.policyPriv, &withDisabled, withDisabled.Rules[1], withDisabledDigest, "challenge-2")
	if err := CheckCoverage(&withDisabled, nil, []*Approval{goodOne, forDisabled}, []*LedgerRecord{fpLedgerRecord(t, goodOne)}, f.policyPub); !errors.Is(err, ErrInvalid) ||
		!strings.Contains(err.Error(), "unused") {
		t.Fatalf("approval for disabled candidate rule: %v", err)
	}
}

func TestCheckCoverageLedgerRequirement(t *testing.T) {
	f := fpNewFixture(t)
	p := f.policyCopy()
	digest, _ := p.Digest()
	a := fpApproval(t, f.policyPriv, &p, p.Rules[0], digest)

	t.Run("missing record", func(t *testing.T) {
		if err := CheckCoverage(&p, nil, []*Approval{a}, nil, f.policyPub); !errors.Is(err, ErrInvalid) ||
			!strings.Contains(err.Error(), "ledger") {
			t.Fatalf("missing ledger record accepted: %v", err)
		}
	})

	t.Run("mismatched record fields", func(t *testing.T) {
		rec := fpLedgerRecord(t, a)
		rec.ScopeDigest = fpDigest("cd")
		if err := CheckCoverage(&p, nil, []*Approval{a}, []*LedgerRecord{rec}, f.policyPub); !errors.Is(err, ErrInvalid) ||
			!strings.Contains(err.Error(), "scope_digest") {
			t.Fatalf("mismatched ledger scope accepted: %v", err)
		}
		if _, _, err := ParseLedgerRecord(fpLedgerJSON(t, rec), f.policyPub); !errors.Is(err, ErrInvalid) ||
			!strings.Contains(err.Error(), "scope_digest") {
			t.Fatalf("ParseLedgerRecord accepted mismatched scope: %v", err)
		}
	})

	t.Run("mismatched record approval", func(t *testing.T) {
		other := *a
		other.ChallengeID = "challenge-2"
		if _, err := SignApproval(&other, f.policyPriv); err != nil {
			t.Fatal(err)
		}
		if err := CheckCoverage(&p, nil, []*Approval{a}, []*LedgerRecord{fpLedgerRecord(t, &other)}, f.policyPub); !errors.Is(err, ErrInvalid) ||
			!strings.Contains(err.Error(), "ledger") {
			t.Fatalf("approval without its own ledger record accepted: %v", err)
		}
	})

	t.Run("conflicting records", func(t *testing.T) {
		other := *a
		other.RequestDigest = fpDigest("22")
		if _, err := SignApproval(&other, f.policyPriv); err != nil {
			t.Fatal(err)
		}
		rec1 := fpLedgerRecord(t, a)
		rec2 := fpLedgerRecord(t, &other)
		if err := CheckCoverage(&p, nil, []*Approval{a}, []*LedgerRecord{rec1, rec2}, f.policyPub); !errors.Is(err, ErrInvalid) ||
			!strings.Contains(err.Error(), "conflict") {
			t.Fatalf("conflicting ledger records accepted: %v", err)
		}
	})
}

func TestParseLedgerRecordStrict(t *testing.T) {
	f := fpNewFixture(t)
	p := f.policyCopy()
	digest, _ := p.Digest()
	a := fpApproval(t, f.policyPriv, &p, p.Rules[0], digest)
	rec := fpLedgerRecord(t, a)
	raw := fpLedgerJSON(t, rec)
	if got, gotApproval, err := ParseLedgerRecord(raw, f.policyPub); err != nil {
		t.Fatalf("valid ledger record refused: %v", err)
	} else if got.ChallengeID != rec.ChallengeID || got.ScopeDigest != rec.ScopeDigest ||
		gotApproval.ChallengeID != a.ChallengeID || gotApproval.Sig != a.Sig {
		t.Fatalf("ledger record round trip mismatch: %+v %+v", got, gotApproval)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, name := range ledgerRecordMembers {
		t.Run("missing "+name, func(t *testing.T) {
			bad := fpCloneMap(t, doc)
			delete(bad, name)
			if _, _, err := ParseLedgerRecord(fpMustJSON(t, bad), f.policyPub); !errors.Is(err, ErrInvalid) {
				t.Fatalf("missing %s accepted: %v", name, err)
			}
		})
		t.Run("null "+name, func(t *testing.T) {
			bad := fpCloneMap(t, doc)
			bad[name] = nil
			if _, _, err := ParseLedgerRecord(fpMustJSON(t, bad), f.policyPub); !errors.Is(err, ErrInvalid) {
				t.Fatalf("null %s accepted: %v", name, err)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{"unknown member", func(m map[string]any) { m["extra"] = true }, "unknown member"},
		{"wrong case member", func(m map[string]any) {
			m["Challenge_ID"] = m["challenge_id"]
			delete(m, "challenge_id")
		}, "unknown member"},
		{"bad base64", func(m map[string]any) { m["approval_bytes"] = "***" }, "base64"},
		{"noncanonical base64", func(m map[string]any) {
			m["approval_bytes"] = m["approval_bytes"].(string) + "\n"
		}, "base64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := fpCloneMap(t, doc)
			tc.mutate(bad)
			if _, _, err := ParseLedgerRecord(fpMustJSON(t, bad), f.policyPub); !errors.Is(err, ErrInvalid) ||
				!strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%s accepted or unclear: %v", tc.name, err)
			}
		})
	}
	// Duplicate member names are refused by jcs.
	dup := strings.Replace(string(raw), `"challenge_id":`, `"challenge_id":"x","challenge_id":`, 1)
	if _, _, err := ParseLedgerRecord([]byte(dup), f.policyPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("duplicate member accepted: %v", err)
	}
	// Wrong policy key.
	_, otherPriv := fpNewKey(t)
	otherPub := otherPriv.Public().(ed25519.PublicKey)
	if _, _, err := ParseLedgerRecord(raw, otherPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ledger record verified under wrong key: %v", err)
	}
	// Noncanonical approval JSON bytes are refused.
	approvalRaw, err := base64.StdEncoding.DecodeString(rec.ApprovalBytes)
	if err != nil {
		t.Fatal(err)
	}
	noncanonical := append([]byte(" "), approvalRaw...)
	bad := fpCloneMap(t, doc)
	bad["approval_bytes"] = base64.StdEncoding.EncodeToString(noncanonical)
	if _, _, err := ParseLedgerRecord(fpMustJSON(t, bad), f.policyPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("noncanonical approval JSON accepted: %v", err)
	}
	// Mismatched challenge id.
	other := *a
	other.ChallengeID = "challenge-2"
	if _, err := SignApproval(&other, f.policyPriv); err != nil {
		t.Fatal(err)
	}
	bad = fpCloneMap(t, doc)
	bad["approval_bytes"] = fpLedgerRecord(t, &other).ApprovalBytes
	if _, _, err := ParseLedgerRecord(fpMustJSON(t, bad), f.policyPub); !errors.Is(err, ErrInvalid) ||
		!strings.Contains(err.Error(), "challenge_id") {
		t.Fatalf("mismatched record challenge accepted: %v", err)
	}
}

func TestCheckCoverageSuccessorAndIssuerRotation(t *testing.T) {
	f := fpNewFixture(t)
	prev := f.policyCopy()
	prevDigest, err := prev.Digest()
	if err != nil {
		t.Fatal(err)
	}
	prevScope, err := ScopeDigest(&prev, prev.Rules[0])
	if err != nil {
		t.Fatal(err)
	}
	prevApproval := fpApproval(t, f.policyPriv, &prev, prev.Rules[0], prevDigest)
	ledgerApproval := fpLedgerRecord(t, prevApproval)

	next := f.policyCopy()
	next.Seq = 2
	next.Prev = prevDigest
	newIssuerPub, _ := fpNewKey(t)
	next.Rules[0].IssuerKey = fpKeyStr(newIssuerPub)
	if nextScope, _ := ScopeDigest(&next, next.Rules[0]); nextScope != prevScope {
		t.Fatal("issuer key rotation changed the approved caller scope digest")
	}
	if err := CheckCoverage(&next, &prev, nil, []*LedgerRecord{ledgerApproval}, f.policyPub); err != nil {
		t.Fatalf("issuer rotation successor with empty approvals and ledger: %v", err)
	}
	if err := CheckCoverage(&next, &prev, nil, nil, f.policyPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("issuer rotation successor without ledger approval accepted: %v", err)
	}
	nextDigest, _ := next.Digest()
	// Predecessor provenance does not constrain candidate_digest.
	otherDigestApproval := fpApproval(t, f.policyPriv, &prev, prev.Rules[0], nextDigest)
	if err := CheckCoverage(&next, &prev, nil, []*LedgerRecord{fpLedgerRecord(t, otherDigestApproval)}, f.policyPub); err != nil {
		t.Fatalf("predecessor ledger approval with another candidate digest refused: %v", err)
	}
	_, otherPriv := fpNewKey(t)
	badLedger := fpLedgerRecord(t, fpApproval(t, otherPriv, &prev, prev.Rules[0], prevDigest))
	if err := CheckCoverage(&next, &prev, nil, []*LedgerRecord{badLedger}, f.policyPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ledger approval signed by wrong key accepted: %v", err)
	}

	changed := f.policyCopy()
	changed.Seq = 2
	changed.Prev = prevDigest
	changed.Rules[0].MaxLifetimeSeconds = 90
	if err := CheckCoverage(&changed, &prev, nil, []*LedgerRecord{ledgerApproval}, f.policyPub); !errors.Is(err, ErrInvalid) ||
		!strings.Contains(err.Error(), "not covered") {
		t.Fatalf("scope change without candidate approval: %v", err)
	}
	oldInDir := fpApproval(t, f.policyPriv, &prev, prev.Rules[0], prevDigest)
	if err := CheckCoverage(&changed, &prev, []*Approval{oldInDir}, []*LedgerRecord{ledgerApproval}, f.policyPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("stale approval in approvals directory accepted: %v", err)
	}
	changedDigest, _ := changed.Digest()
	newApproval := fpApprovalChallenge(t, f.policyPriv, &changed, changed.Rules[0], changedDigest, "challenge-2")
	if err := CheckCoverage(&changed, &prev, []*Approval{newApproval}, []*LedgerRecord{ledgerApproval, fpLedgerRecord(t, newApproval)}, f.policyPub); err != nil {
		t.Fatalf("scope change with new approval and ledger record refused: %v", err)
	}
	// A fresh approval must have its own ledger record.
	if err := CheckCoverage(&changed, &prev, []*Approval{newApproval}, []*LedgerRecord{ledgerApproval}, f.policyPub); !errors.Is(err, ErrInvalid) ||
		!strings.Contains(err.Error(), "ledger") {
		t.Fatalf("new approval without ledger record accepted: %v", err)
	}
	_, otherPriv2 := fpNewKey(t)
	badDir := fpApproval(t, otherPriv2, &changed, changed.Rules[0], changedDigest)
	if err := CheckCoverage(&changed, &prev, []*Approval{badDir}, nil, f.policyPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("approval signed by wrong key accepted: %v", err)
	}
}

func TestCheckCoverageThreePolicyRotation(t *testing.T) {
	f := fpNewFixture(t)
	p1 := f.policyCopy()
	p1Digest, err := p1.Digest()
	if err != nil {
		t.Fatal(err)
	}
	approval := fpApproval(t, f.policyPriv, &p1, p1.Rules[0], p1Digest)
	ledger := []*LedgerRecord{fpLedgerRecord(t, approval)}

	p2 := f.policyCopy()
	p2.Seq = 2
	p2.Prev = p1Digest
	pub2, _ := fpNewKey(t)
	p2.Rules[0].IssuerKey = fpKeyStr(pub2)
	if err := CheckCoverage(&p2, &p1, nil, ledger, f.policyPub); err != nil {
		t.Fatalf("P2 rotation refused: %v", err)
	}
	p2Digest, err := p2.Digest()
	if err != nil {
		t.Fatal(err)
	}
	p3 := f.policyCopy()
	p3.Seq = 3
	p3.Prev = p2Digest
	pub3, _ := fpNewKey(t)
	p3.Rules[0].IssuerKey = fpKeyStr(pub3)
	if err := CheckCoverage(&p3, &p2, nil, ledger, f.policyPub); err != nil {
		t.Fatalf("P3 rotation refused without a P2 approval: %v", err)
	}
}

func TestCheckCoverageMixedRules(t *testing.T) {
	f := fpNewFixture(t)
	prev := f.policyCopy()
	prevDigest, _ := prev.Digest()
	next := f.policyCopy()
	next.Seq = 2
	next.Prev = prevDigest
	next.Rules = append(next.Rules, f.secondRule())
	nextDigest, _ := next.Digest()
	ledgerApproval := fpLedgerRecord(t, fpApproval(t, f.policyPriv, &prev, prev.Rules[0], prevDigest))
	newApproval := fpApprovalChallenge(t, f.policyPriv, &next, next.Rules[1], nextDigest, "challenge-2")
	ledger := []*LedgerRecord{ledgerApproval, fpLedgerRecord(t, newApproval)}
	if err := CheckCoverage(&next, &prev, []*Approval{newApproval}, ledger, f.policyPub); err != nil {
		t.Fatalf("mixed predecessor/new coverage refused: %v", err)
	}
	// Historical ledger approvals not referenced by any candidate rule are not unused.
	extraRule := prev.Rules[0]
	extraRule.RuleID = "old-rule"
	extraLedger := fpLedgerRecord(t, fpApprovalChallenge(t, f.policyPriv, &prev, extraRule, prevDigest, "challenge-extra"))
	if err := CheckCoverage(&next, &prev, []*Approval{newApproval}, append(ledger, extraLedger), f.policyPub); err != nil {
		t.Fatalf("unused historical ledger approval refused: %v", err)
	}
}

func TestCheckRosterPins(t *testing.T) {
	f := fpNewFixture(t)
	raw, err := json.Marshal(f.roster)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := roster.Hash(raw)
	if err != nil {
		t.Fatal(err)
	}
	p := f.policyCopy()
	p.RosterSeq = int64(f.roster.Seq)
	p.RosterDigest = digest
	if err := CheckRosterPins(&p, raw, f.roster); err != nil {
		t.Fatalf("matching roster pins refused: %v", err)
	}
	badSeq := p
	badSeq.RosterSeq++
	fpExpectRefused(t, "roster seq", CheckRosterPins(&badSeq, raw, f.roster), "roster_seq")
	badDigest := p
	badDigest.RosterDigest = fpDigest("ef")
	fpExpectRefused(t, "roster digest", CheckRosterPins(&badDigest, raw, f.roster), "roster_digest")
	fpExpectRefused(t, "nil policy", CheckRosterPins(nil, raw, f.roster), "required")
	fpExpectRefused(t, "nil roster", CheckRosterPins(&p, raw, nil), "required")
	fpExpectRefused(t, "empty roster", CheckRosterPins(&p, nil, f.roster), "required")
}

func TestScopeDigestExactMembersAndStability(t *testing.T) {
	f := fpNewFixture(t)
	p := f.policyCopy()
	rule := p.Rules[0]
	doc := map[string]any{
		"domain":               p.Domain,
		"rule_id":              rule.RuleID,
		"subject_node":         rule.SubjectNode,
		"subject_agent":        rule.SubjectAgent,
		"represented_agent":    rule.RepresentedAgent,
		"caller_key":           rule.CallerKey,
		"operation":            rule.Operation,
		"message_kind":         rule.MessageKind,
		"freshness":            rule.Freshness,
		"max_depth":            rule.MaxDepth,
		"max_lifetime_seconds": rule.MaxLifetimeSeconds,
		"issuer":               rule.Issuer,
		"audience_node":        rule.AudienceNode,
		"destination_agent":    rule.DestinationAgent,
	}
	raw, err := jcs.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	want := "sha256:" + hex.EncodeToString(sum[:])
	got, err := ScopeDigest(&p, rule)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("scope digest = %s, want %s", got, want)
	}
	p2 := p
	p2.Seq = 9
	p2.Prev = fpDigest("cd")
	p2.RosterSeq = 99
	p2.RosterDigest = fpDigest("ef")
	rule2 := rule
	rule2.Enabled = false
	rule2.IssuerKey = fpKeyStr(fpKeyStrTestPub(t))
	rule2.StatusKey = fpKeyStr(fpKeyStrTestPub(t))
	if got2, _ := ScopeDigest(&p2, rule2); got2 != got {
		t.Fatalf("scope digest changed on excluded fields: %s != %s", got2, got)
	}
	if _, err := ScopeDigest(nil, rule); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil policy scope digest accepted: %v", err)
	}
	changes := []struct {
		name string
		fn   func(*delegationpolicy.Policy, *delegationpolicy.Rule)
	}{
		{"domain", func(p *delegationpolicy.Policy, r *delegationpolicy.Rule) { p.Domain = "other.test" }},
		{"rule_id", func(p *delegationpolicy.Policy, r *delegationpolicy.Rule) { r.RuleID = "rule-other" }},
		{"subject_node", func(p *delegationpolicy.Policy, r *delegationpolicy.Rule) { r.SubjectNode = "node-c" }},
		{"subject_agent", func(p *delegationpolicy.Policy, r *delegationpolicy.Rule) { r.SubjectAgent = "agent-c" }},
		{"represented_agent", func(p *delegationpolicy.Policy, r *delegationpolicy.Rule) { r.RepresentedAgent = "agent-c" }},
		{"caller_key", func(p *delegationpolicy.Policy, r *delegationpolicy.Rule) { r.CallerKey = fpKeyStr(fpKeyStrTestPub(t)) }},
		{"operation", func(p *delegationpolicy.Policy, r *delegationpolicy.Rule) { r.Operation = "send.task" }},
		{"message_kind", func(p *delegationpolicy.Policy, r *delegationpolicy.Rule) { r.MessageKind = "msg.task" }},
		{"freshness", func(p *delegationpolicy.Policy, r *delegationpolicy.Rule) { r.Freshness = "bounded" }},
		{"max_depth", func(p *delegationpolicy.Policy, r *delegationpolicy.Rule) { r.MaxDepth = 1 }},
		{"max_lifetime_seconds", func(p *delegationpolicy.Policy, r *delegationpolicy.Rule) { r.MaxLifetimeSeconds = 61 }},
		{"issuer", func(p *delegationpolicy.Policy, r *delegationpolicy.Rule) { r.Issuer = "hub2" }},
		{"audience_node", func(p *delegationpolicy.Policy, r *delegationpolicy.Rule) { r.AudienceNode = "node-c" }},
		{"destination_agent", func(p *delegationpolicy.Policy, r *delegationpolicy.Rule) { r.DestinationAgent = "agent-c" }},
	}
	for _, c := range changes {
		t.Run(c.name, func(t *testing.T) {
			cp := p
			cr := rule
			c.fn(&cp, &cr)
			if d, err := ScopeDigest(&cp, cr); err != nil || d == got {
				t.Fatalf("changing %s did not change scope digest (err %v)", c.name, err)
			}
		})
	}
}
