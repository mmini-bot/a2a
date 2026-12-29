package roster

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

func renewalTestKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return identity.SignKeyString(pub)
}

func renewalBaseRoster(t *testing.T) *Roster {
	t.Helper()
	hostA := renewalTestKey(t)
	hostB := renewalTestKey(t)
	agentKey := renewalTestKey(t)
	encA, tlsA := renewalTestKey(t), renewalTestKey(t)
	encB, tlsB := renewalTestKey(t), renewalTestKey(t)
	return &Roster{
		Humans: []Human{{ID: "alice", Display: "Alice", Home: "a"}},
		Nodes: []Node{
			{ID: "a", SignKey: hostA, EncKey: encA, TLSSPKI: tlsA,
				Listen: []string{"https://a.example"}, Agents: []string{"agent-a"},
				AgentKeys: map[string]string{"agent-a": agentKey}},
			{ID: "b", SignKey: hostB, EncKey: encB, TLSSPKI: tlsB,
				Listen: []string{"https://b.example"}, Agents: []string{"agent-b"}},
		},
		Limits: &Limits{SenderRPS: 25, SenderBurst: 50},
	}
}

func renewalCloneRoster(r *Roster) *Roster {
	out := *r
	out.Humans = append([]Human(nil), r.Humans...)
	out.Nodes = make([]Node, len(r.Nodes))
	for i, n := range r.Nodes {
		out.Nodes[i] = n
		out.Nodes[i].Listen = append([]string(nil), n.Listen...)
		out.Nodes[i].Agents = append([]string(nil), n.Agents...)
		if n.AgentKeys != nil {
			out.Nodes[i].AgentKeys = make(map[string]string, len(n.AgentKeys))
			for k, v := range n.AgentKeys {
				out.Nodes[i].AgentKeys[k] = v
			}
		}
	}
	if r.Limits != nil {
		l := *r.Limits
		out.Limits = &l
	}
	return &out
}

func TestSameContentPureRenewalAndFieldChanges(t *testing.T) {
	k := newV2Keys(t)
	signers := k.signers(KeyCaptain, KeyMate)
	base := renewalBaseRoster(t)
	first := mustSign(t, renewalCloneRoster(base), signers, nil)
	// Renew the exact same content: seq, prev and issued_at change, and the
	// signatures differ, but the content is identical.
	next := mustSign(t, renewalCloneRoster(base), signers, first)
	if string(first) == string(next) {
		t.Fatal("renewal produced identical raw bytes; the envelope did not change")
	}
	same, err := SameContent(first, next)
	if err != nil || !same {
		t.Fatalf("pure renewal SameContent = (%v, %v), want (true, nil)", same, err)
	}

	// Every other field is content: changing it is not a pure renewal.
	cases := []struct {
		name   string
		mutate func(*Roster)
	}{
		{"node listen", func(r *Roster) { r.Nodes[0].Listen = []string{"https://a2.example"} }},
		{"node agents", func(r *Roster) { r.Nodes[0].Agents = append(r.Nodes[0].Agents, "agent-extra") }},
		{"agent key", func(r *Roster) { r.Nodes[0].AgentKeys["agent-a"] = renewalTestKey(t) }},
		{"node sign key", func(r *Roster) { r.Nodes[0].SignKey = renewalTestKey(t) }},
		{"human", func(r *Roster) { r.Humans = append(r.Humans, Human{ID: "bob"}) }},
		{"limits", func(r *Roster) { r.Limits.SenderRPS = 26 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := renewalCloneRoster(base)
			tc.mutate(r)
			changed := mustSign(t, r, signers, first)
			same, err := SameContent(first, changed)
			if err != nil {
				t.Fatalf("SameContent error: %v", err)
			}
			if same {
				t.Fatalf("changing %s compared equal", tc.name)
			}
		})
	}

	// Epoch/recovery/schema/roster_v/supersedes/failover are content too.
	// Changing them after signing keeps a well-formed document whose content
	// differs.
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"schema", func(m map[string]any) { m["schema"] = 2 }},
		{"epoch", func(m map[string]any) { m["epoch"] = 3 }},
		{"recovery", func(m map[string]any) { m["recovery"] = true }},
		{"roster_v", func(m map[string]any) { m["roster_v"] = 3 }},
		{"supersedes", func(m map[string]any) { m["supersedes"] = []any{"sha256:aa", "sha256:bb"} }},
		{"failover", func(m map[string]any) {
			m["failover"] = map[string]any{"signed_on": "a", "captain_last_seen": "b", "reason": "c"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := jcsDecodeForTest(first)
			if err != nil {
				t.Fatal(err)
			}
			tc.mutate(doc)
			changed, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			same, err := SameContent(first, changed)
			if err != nil {
				t.Fatalf("SameContent error: %v", err)
			}
			if same {
				t.Fatalf("changing %s compared equal", tc.name)
			}
		})
	}
}

func TestSameContentMalformedInputErrors(t *testing.T) {
	valid := mustSign(t, renewalBaseRoster(t), newV2Keys(t).signers(KeyCaptain, KeyMate), nil)
	bad := [][]byte{
		nil,
		[]byte(""),
		[]byte("not json"),
		[]byte("[]"),
		[]byte(`{"seq":1}` + `{"seq":2}`),
		[]byte(`{"seq":1,"seq":2}`),
		[]byte(`{"seq":1} trailing`),
		[]byte{0xff, 0xfe},
	}
	for i, raw := range bad {
		if _, err := SameContent(valid, raw); err == nil {
			t.Errorf("malformed right input %d accepted", i)
		}
		if _, err := SameContent(raw, valid); err == nil {
			t.Errorf("malformed left input %d accepted", i)
		}
	}
}

// jcsDecodeForTest decodes a roster through the canonical parser into a map
// so a test can change one top-level member without relying on typed fields.
func jcsDecodeForTest(raw []byte) (map[string]any, error) {
	x, err := jcs.Decode(raw)
	if err != nil {
		return nil, err
	}
	return x.(map[string]any), nil
}
