package doctor

// Batch nineteen, part B: the `agent_keys` check says which state a host is in,
// and never hides a gap. The states and their answers:
//
//   - no agent has a key: warn, and name how many are on the host key;
//   - a key exists but the roster does not pin it: warn (peers still take the
//     host key, so the protection is not in force);
//   - every agent has a key and the roster pins each: pass;
//   - the roster pins a key this host does not hold, or require_agent_keys is
//     set with agents still on the host key: fail.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/roster"
)

// doctorFixture writes a one-node data directory: config, keys, and a signed
// roster that gives node a the agents, with the pins it is told to pin.
type doctorFixture struct {
	dir   string
	keys  map[string]*identity.AgentKey
	pins  map[string]string
	agent []string
}

func buildDoctorFixture(t *testing.T, agents, keyed, pinned, pinnedElsewhere []string) *doctorFixture {
	t.Helper()
	dir := t.TempDir()
	_, capt, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, mate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{NodeID: "a", APIAddr: "127.0.0.1:7442",
		CoordinatorKey: identity.SignKeyString(capt.Public().(ed25519.PublicKey)),
		MateKey:        identity.SignKeyString(mate.Public().(ed25519.PublicKey))}
	if err := config.Init(dir, cfg); err != nil {
		t.Fatal(err)
	}
	hostKeys, err := identity.Init(dir, "a")
	if err != nil {
		t.Fatal(err)
	}
	// The agent keys first: the pins have to name them.
	f := &doctorFixture{dir: dir, keys: map[string]*identity.AgentKey{}, pins: map[string]string{}, agent: agents}
	for _, a := range keyed {
		k, err := identity.CreateAgentKey(dir, "a", a)
		if err != nil {
			t.Fatal(err)
		}
		f.keys[a] = k
	}
	for _, a := range pinned {
		k, ok := f.keys[a]
		if !ok {
			t.Fatalf("cannot pin %q: no key was created for it", a)
		}
		f.pins[a] = identity.SignKeyString(k.Sign.Public().(ed25519.PublicKey))
	}
	// A pin for a key this host does not hold: made somewhere else.
	for _, a := range pinnedElsewhere {
		other, err := identity.CreateAgentKey(t.TempDir(), "elsewhere", a)
		if err != nil {
			t.Fatal(err)
		}
		f.pins[a] = identity.SignKeyString(other.Sign.Public().(ed25519.PublicKey))
	}
	p := hostKeys.Public()
	self := roster.Node{ID: p.ID, SignKey: p.SignKey, EncKey: p.EncKey, TLSSPKI: p.TLSSPKI,
		Agents: agents, AgentKeys: f.pins}
	raw, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{self}}, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: capt}, {KeyID: roster.KeyMate, Key: mate}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "roster"), 0o700); err != nil {
		t.Fatal(err)
	}
	// A node that accepted this roster has it in history too: a current.json
	// with no history copy is an orphan the store refuses (batch twenty-one,
	// item 4).
	seq, err := roster.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "roster", "history"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "roster", "history", fmt.Sprintf("%06d.json", seq.Seq)), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "roster", "current.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *doctorFixture) requireAgentKeys(t *testing.T) {
	t.Helper()
	cfg, err := config.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RequireAgentKeys = true
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "config.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func agentKeysCheck(t *testing.T, rep *Report) Check {
	t.Helper()
	for _, c := range rep.Checks {
		if c.Name == "agent_keys" {
			return c
		}
	}
	t.Fatalf("doctor ran no agent_keys check: %+v", rep.Checks)
	return Check{}
}

func TestAgentKeysCheckSaysWhichStateTheHostIsIn(t *testing.T) {
	// No keys at all: both agents are on the host key, and doctor says so.
	f := buildDoctorFixture(t, []string{"claude", "codex"}, nil, nil, nil)
	c := agentKeysCheck(t, Run(f.dir, "test"))
	if c.Status != Warn || !strings.Contains(c.Detail, "2 agent(s) still on the host key") ||
		!strings.Contains(c.Detail, "claude") || !strings.Contains(c.Detail, "codex") {
		t.Fatalf("with no agent keys doctor says %q: %q", c.Status, c.Detail)
	}

	// One key, not pinned: a warning that says the roster does not pin it.
	f = buildDoctorFixture(t, []string{"claude", "codex"}, []string{"claude"}, nil, nil)
	c = agentKeysCheck(t, Run(f.dir, "test"))
	if c.Status != Warn || !strings.Contains(c.Detail, "does not pin") {
		t.Fatalf("an unpinned agent key is %q: %q", c.Status, c.Detail)
	}

	// One pinned, one keyless: the keyless one is still named.
	f = buildDoctorFixture(t, []string{"claude", "codex"}, []string{"claude"}, []string{"claude"}, nil)
	c = agentKeysCheck(t, Run(f.dir, "test"))
	if c.Status != Warn || !strings.Contains(c.Detail, "1 agent(s) still on the host key") || !strings.Contains(c.Detail, "codex") {
		t.Fatalf("with one enrolled agent doctor says %q: %q", c.Status, c.Detail)
	}

	// Both enrolled and pinned: pass.
	f = buildDoctorFixture(t, []string{"claude", "codex"}, []string{"claude", "codex"}, []string{"claude", "codex"}, nil)
	c = agentKeysCheck(t, Run(f.dir, "test"))
	if c.Status != Pass {
		t.Fatalf("with both agents enrolled doctor says %q: %q", c.Status, c.Detail)
	}

	// A pin this host cannot honour: fail, naming the agent.
	f = buildDoctorFixture(t, []string{"claude"}, nil, nil, []string{"claude"})
	c = agentKeysCheck(t, Run(f.dir, "test"))
	if c.Status != Fail || !strings.Contains(c.Detail, "holds no key") {
		t.Fatalf("a pin with no key is %q: %q", c.Status, c.Detail)
	}

	// require_agent_keys with an agent still on the host key: fail.
	f = buildDoctorFixture(t, []string{"codex"}, nil, nil, nil)
	f.requireAgentKeys(t)
	c = agentKeysCheck(t, Run(f.dir, "test"))
	if c.Status != Fail || !strings.Contains(c.Detail, "require_agent_keys") {
		t.Fatalf("require_agent_keys with a keyless agent is %q: %q", c.Status, c.Detail)
	}
}
