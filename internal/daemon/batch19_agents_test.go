package daemon

// Batch nineteen, part B, at the two places it has to hold: the signing side on
// a shared host, and the receiving side on a peer.
//
// The attack this closes: a compromised tenant process on a shared host asks the
// host key to sign as another agent on the same host. The signature verifies,
// because the host key is the host's. After this batch the host key is not
// sufficient for an agent whose own key the roster pins, and an agent key that
// is not pinned authenticates nothing.
//
// Two agents on one simulated host: "claude" has a key of its own and the roster
// pins it; "codex" has no key and is still on the host key, which is the
// migration path.

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// withToken returns the same door with another agent's bearer.
func (d localDoor) withToken(tok string) localDoor {
	d.token = tok
	return d
}

// localDoorFor reads the door a started node wrote: where it listens and the
// operator bearer.
func localDoorFor(t *testing.T, w *wireNode) localDoor {
	t.Helper()
	addr, err := os.ReadFile(filepath.Join(w.dir, "run", "api.addr"))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := os.ReadFile(filepath.Join(w.dir, "run", "api.token"))
	if err != nil {
		t.Fatal(err)
	}
	return localDoor{addr: strings.TrimSpace(string(addr)), token: strings.TrimSpace(string(tok))}
}

// agentHostPair builds two daemons whose roster gives node a the agents
// "claude" and "codex", and pins claude's key. a holds a key for claude only.
//
// The agent scope is installed as roster seq 2, over the pair's seq 1: the
// route an operator actually takes (enrol a key, then sign a roster that pins
// it), and it exercises the signed document, not a test fixture inside the
// daemon.
func agentHostPair(t *testing.T) (a, b *wireNode, claude *identity.AgentKey) {
	t.Helper()
	a, b, k, _ := newWirePair(t)
	ck, err := identity.CreateAgentKey(a.dir, a.cfg.NodeID, "claude")
	if err != nil {
		t.Fatal(err)
	}
	claude = ck
	pub := ck.Sign.Public().(ed25519.PublicKey)

	cur, curRaw := a.rs.Current()
	if cur == nil {
		t.Fatal("no current roster")
	}
	var entries []roster.Node
	for _, nd := range cur.Nodes {
		if nd.ID == a.cfg.NodeID {
			nd.Agents = []string{"claude", "codex"}
			nd.AgentKeys = map[string]string{"claude": identity.SignKeyString(pub)}
		}
		entries = append(entries, nd)
	}
	raw, err := roster.Sign(&roster.Roster{Nodes: entries}, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: k.cap}, {KeyID: roster.KeyMate, Key: k.mate}}, curRaw, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []*wireNode{a, b} {
		if ok, err := w.rs.Install(raw, nil); err != nil || !ok {
			t.Fatalf("%s: install roster seq 2: ok=%v err=%v", w.cfg.NodeID, ok, err)
		}
	}
	startDoor(t, a)
	startDoor(t, b)
	return a, b, claude
}

// fakeSigned builds the envelope a daemon would build, signed by key, so a test
// can present exactly the envelope a compromised process would present.
func fakeSigned(t *testing.T, from *wireNode, to *wireNode, fromAgent string, key ed25519.PrivateKey) (envelope.Envelope, []byte) {
	t.Helper()
	target, ok := from.rosterNode(to.cfg.NodeID)
	if !ok {
		t.Fatalf("%s is not in %s's roster", to.cfg.NodeID, from.cfg.NodeID)
	}
	encPub, err := identity.ParseEncKey(target.EncKey)
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("the compromised process's message")
	p, err := envelope.Seal(plain, "text/plain; charset=utf-8", encPub, identity.Fingerprint(encPub.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	e := envelope.Envelope{V: envelope.Version, MsgID: ids.UUIDv7(), From: from.cfg.NodeID, FromAgent: fromAgent,
		To: to.cfg.NodeID, Kind: envelope.KindText, CreatedAt: ids.Now(),
		Deadline: ids.Format(time.Now().Add(time.Hour)), RosterSeq: from.rs.Seq(),
		Payload: p, PayloadHash: envelope.PayloadHash(plain)}
	e.KeyID = identity.Fingerprint(key.Public().(ed25519.PublicKey))
	raw, err := envelope.Sign(&e, key)
	if err != nil {
		t.Fatal(err)
	}
	return e, raw
}

func TestPerAgentKeysOnOneHostAndTheirRefusals(t *testing.T) {
	a, b, claude := agentHostPair(t)

	// ---- the agent with a key signs with it, and the peer accepts it ----
	e, raw := fakeSigned(t, a, b, "claude", claude.Sign)
	if e.KeyID != claude.KeyID() {
		t.Fatalf("an envelope for claude was signed with key id %s, want the agent key %s", e.KeyID, claude.KeyID())
	}
	if v := b.validateInbound(a.cfg.NodeID, &e, raw); v.reason != "" {
		t.Fatalf("the peer refused the agent's own signature: %v", v.reason)
	}

	// ---- the host key may no longer sign for that agent ----
	e, raw = fakeSigned(t, a, b, "claude", a.keys.Sign)
	if v := b.validateInbound(a.cfg.NodeID, &e, raw); v.reason != "host_key_not_sufficient_for_agent" {
		t.Fatalf("a host-key signature claiming to be claude was answered %q, want host_key_not_sufficient_for_agent", v.reason)
	}

	// ---- one agent's key may not speak as the other ----
	e, raw = fakeSigned(t, a, b, "codex", claude.Sign)
	if v := b.validateInbound(a.cfg.NodeID, &e, raw); v.reason != "agent_key_not_in_roster" {
		t.Fatalf("claude's key claiming to be codex was answered %q, want agent_key_not_in_roster", v.reason)
	}

	// ---- the agent with no key is still on the host key, and is accepted ----
	e, raw = fakeSigned(t, a, b, "codex", a.keys.Sign)
	if e.KeyID != a.keys.KeyID() {
		t.Fatalf("codex was signed with %s, want the host key %s", e.KeyID, a.keys.KeyID())
	}
	if v := b.validateInbound(a.cfg.NodeID, &e, raw); v.reason != "" {
		t.Fatalf("the migration fallback was refused: %v", v.reason)
	}

	// ---- an agent the roster does not give the host is refused, whatever signs it
	e, raw = fakeSigned(t, a, b, "gemini", a.keys.Sign)
	if v := b.validateInbound(a.cfg.NodeID, &e, raw); v.reason != "unknown_agent" {
		t.Fatalf("an agent outside the roster's scope was answered %q, want unknown_agent", v.reason)
	}

	// ---- the host's own envelope (no agent) is unchanged ----
	e, raw = fakeSigned(t, a, b, "", a.keys.Sign)
	if v := b.validateInbound(a.cfg.NodeID, &e, raw); v.reason != "" {
		t.Fatalf("a host envelope with no agent was refused: %v", v.reason)
	}

	// ---- the operator is the host, not an agent: unaffected by the scope ----
	e, raw = fakeSigned(t, a, b, agenttok.OperatorAgent, a.keys.Sign)
	if v := b.validateInbound(a.cfg.NodeID, &e, raw); v.reason != "" {
		t.Fatalf("the operator's own envelope was refused: %v", v.reason)
	}

	// ---- the daemon's own send path uses the agent key ----
	_, ownRaw, err := a.makeEnvelope(b.cfg.NodeID, envelope.KindText, []byte("from claude"),
		"text/plain; charset=utf-8", envOpts{FromAgent: "claude", Deadline: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	own, err := envelope.Parse(ownRaw)
	if err != nil {
		t.Fatal(err)
	}
	if own.KeyID != claude.KeyID() {
		t.Fatalf("the daemon signed claude's envelope with %s, want %s", own.KeyID, claude.KeyID())
	}

	// ---- `a2a agent list` says the truth about both agents ----
	door := localDoorFor(t, a)
	status, body := door.do(t, "GET", "/local/v1/agents", nil)
	if status != 200 {
		t.Fatalf("agent list: HTTP %d (%s)", status, body)
	}
	var view struct {
		Agents []struct {
			Agent     string `json:"agent"`
			HasKey    bool   `json:"has_key"`
			Pinned    bool   `json:"pinned"`
			OnHostKey bool   `json:"on_host_key"`
			Since     string `json:"since"`
			KeyID     string `json:"key_id"`
		} `json:"agents"`
		OnHostKey int `json:"on_host_key"`
	}
	if err := json.Unmarshal(body, &view); err != nil {
		t.Fatalf("agent list body: %s (%v)", body, err)
	}
	seen := map[string]bool{}
	for _, row := range view.Agents {
		seen[row.Agent] = true
		switch row.Agent {
		case "claude":
			if !row.HasKey || !row.Pinned || row.OnHostKey || row.Since == "" || row.KeyID != claude.KeyID() {
				t.Fatalf("claude's row is %+v: want an agent key, pinned, with a date", row)
			}
		case "codex":
			if row.HasKey || !row.OnHostKey || row.Pinned {
				t.Fatalf("codex's row is %+v: want the host key, unpinned", row)
			}
		}
	}
	if !seen["claude"] || !seen["codex"] {
		t.Fatalf("agent list does not name both agents: %s", body)
	}
	if view.OnHostKey != 1 {
		t.Fatalf("agent list counts %d agents on the host key, want 1: %s", view.OnHostKey, body)
	}
}

func TestRequireAgentKeysRefusesTheKeylessAgentAndSaysHowToEnrol(t *testing.T) {
	a, b, _ := agentHostPair(t)
	// The switch is on: the fallback is off.
	a.cfg.RequireAgentKeys = true

	// Building the envelope for the keyless agent fails, and the sentence names
	// the command that fixes it.
	if _, _, err := a.makeEnvelope(b.cfg.NodeID, envelope.KindText, []byte("hi"), "text/plain; charset=utf-8",
		envOpts{FromAgent: "codex", Deadline: time.Now().Add(time.Hour)}); err == nil {
		t.Fatalf("a keyless agent was signed by the host key with require_agent_keys set")
	} else if !strings.Contains(err.Error(), "a2a agent keygen --agent codex") {
		t.Fatalf("the refusal does not say how to enrol: %v", err)
	}

	// Over the local API the send is a refusal, not a 500, and the answer
	// carries the same sentence.
	tokensFor(t, a.dir, "codex", "claude")
	st, err := agenttok.Open(a.dir)
	if err != nil {
		t.Fatal(err)
	}
	a.agents = st
	door := startDoor(t, a)
	codexTok := readTokenFile(t, filepath.Join(a.dir, "run", "agents", "codex.token"))
	status, body := door.withToken(codexTok).do(t, "POST", "/local/v1/send", map[string]any{
		"to": b.cfg.NodeID, "text": "signed as codex"})
	if status != 409 {
		t.Fatalf("sending as the keyless agent: HTTP %d (%s), want 409", status, body)
	}
	if !strings.Contains(string(body), "a2a agent keygen --agent codex") {
		t.Fatalf("the refusal does not say how to enrol: %s", body)
	}

	// And claude, which has a key, still sends.
	claudeTok := readTokenFile(t, filepath.Join(a.dir, "run", "agents", "claude.token"))
	status, body = door.withToken(claudeTok).do(t, "POST", "/local/v1/send", map[string]any{
		"to": b.cfg.NodeID, "text": "signed as claude"})
	if status != 200 {
		t.Fatalf("sending as the enrolled agent: HTTP %d (%s)", status, body)
	}
	// The queued envelope carries the agent's key id, not the host's.
	out := a.st.ListOut(func(r *store.OutRecord) bool { return true })
	if len(out) == 0 {
		t.Fatalf("nothing was queued")
	}
	var queued envelope.Envelope
	if err := json.Unmarshal(out[0].Envelope, &queued); err != nil {
		t.Fatalf("the queued envelope is not an envelope: %v", err)
	}
	if queued.KeyID == a.keys.KeyID() {
		t.Fatalf("the queued envelope for claude carries the host key id")
	}
}
