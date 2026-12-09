package daemon

// Human inbound signatures: an enrolled human key is the only key that may
// speak for that human; the host key is the migration path for an unenrolled
// human. A host key must not be accepted when the roster pins a human key.

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/roster"
)

func humanRosterPair(t *testing.T) (*wireNode, *wireNode, ed25519.PrivateKey) {
	t.Helper()
	a, b, keys, keysRaw := newWirePair(t)
	humanPub, humanKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cur, _ := a.rs.Current()
	if cur == nil {
		t.Fatal("no current roster")
	}
	nodes := append([]roster.Node(nil), cur.Nodes...)
	raw, err := roster.Sign(&roster.Roster{Nodes: nodes, Humans: []roster.Human{{
		ID: "mark", SignKey: identity.SignKeyString(humanPub),
	}}}, []roster.Signer{{KeyID: roster.KeyCaptain, Key: keys.cap},
		{KeyID: roster.KeyMate, Key: keys.mate}}, keysRaw, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []*wireNode{a, b} {
		if ok, err := n.rs.Install(raw, nil); err != nil || !ok {
			t.Fatalf("%s: install human roster: ok=%v err=%v", n.cfg.NodeID, ok, err)
		}
		if cur, _ := n.rs.Current(); cur == nil || len(cur.Humans) != 1 || cur.Humans[0].ID != "mark" {
			t.Fatalf("%s: human roster not current: %+v", n.cfg.NodeID, cur)
		}
	}
	return a, b, humanKey
}

func TestEnrolledHumanMustUseOwnKey(t *testing.T) {
	a, b, humanKey := humanRosterPair(t)
	if _, ok := b.rosterHuman("mark"); !ok {
		t.Fatal("test setup: b does not see human mark")
	}

	// The host key may not speak for a human whose own key is enrolled.
	e, raw := fakeSigned(t, a, b, "mark", a.keys.Sign)
	if e.KeyID != a.keys.KeyID() {
		t.Fatalf("test envelope was signed by %s, want host key", e.KeyID)
	}
	if v := b.validateInbound(a.cfg.NodeID, &e, raw); v.reason != "host_key_not_sufficient_for_human" {
		t.Fatalf("host key as enrolled human: reason %q, want host_key_not_sufficient_for_human", v.reason)
	}

	// The enrolled key is accepted.
	e, raw = fakeSigned(t, a, b, "mark", humanKey)
	if v := b.validateInbound(a.cfg.NodeID, &e, raw); v.reason != "" {
		t.Fatalf("enrolled human key: reason %q, want accepted", v.reason)
	}
}
