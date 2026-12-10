package cli

// Slice 2 of the principals design through the command line: `a2a agent token
// --scope` mints one bearer for one principal, refuses a principal the
// installed roster does not name (naming what it does name), and never prints
// the secret.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/roster"
)

// principalFixture installs a verified roster that names human alice and agent
// responder on node a (and on node b, so a wrong-node scope has something to
// name).
func principalFixture(t *testing.T) *chainFixture {
	t.Helper()
	f := buildChainFixture(t)
	self, other := f.nodes[0], f.nodes[1]
	self.Agents = []string{"responder"}
	raw, err := roster.SignV1(&roster.Roster{
		Nodes:  []roster.Node{self, other},
		Humans: []roster.Human{{ID: "alice", Display: "Alice", Home: "a"}},
	}, f.cap, nil, nil)
	if err != nil {
		t.Fatalf("sign roster with principals: %v", err)
	}
	writeChain(t, f.dd, raw)
	return f
}

func TestAgentTokenMintRefusesUnknownPrincipalAndNamesTheRoster(t *testing.T) {
	f := principalFixture(t)

	code, out, errs := runCLI(t, "agent", "token", "--scope", "human:jane", "--data-dir", f.dd)
	if code != ExitRejected {
		t.Fatalf("unknown human: exit %d, stdout %q stderr %q", code, out, errs)
	}
	all := out + errs
	for _, want := range []string{"jane", "roster agents --json", "human:alice", "agent:a/responder"} {
		if !strings.Contains(all, want) {
			t.Errorf("refusal does not name %q: %s", want, all)
		}
	}
	if _, err := os.Stat(filepath.Join(f.dd, "run", "humans", "jane.token")); !os.IsNotExist(err) {
		t.Fatal("a refused mint still wrote a token file")
	}

	code, out, errs = runCLI(t, "agent", "token", "--scope", "agent:a/nobody", "--data-dir", f.dd)
	if code != ExitRejected {
		t.Fatalf("unknown agent: exit %d, stdout %q stderr %q", code, out, errs)
	}
	all = out + errs
	for _, want := range []string{"nobody", "roster agents --json", "agent:a/responder"} {
		if !strings.Contains(all, want) {
			t.Errorf("agent refusal does not name %q: %s", want, all)
		}
	}

	// An agent scope for another node is refused on this node.
	code, out, errs = runCLI(t, "agent", "token", "--scope", "agent:b/responder", "--data-dir", f.dd)
	if code != ExitRejected {
		t.Fatalf("other node's agent: exit %d, stdout %q stderr %q", code, out, errs)
	}
	if all := out + errs; !strings.Contains(all, `node "a"`) {
		t.Errorf("wrong-node refusal does not name this node: %s", all)
	}

	// A malformed scope is a usage error, before any roster is read.
	if code, _, _ := runCLI(t, "agent", "token", "--scope", "human:Alice", "--data-dir", f.dd); code != ExitUsage {
		t.Fatalf("malformed scope exit = %d, want usage", code)
	}
}

func TestAgentTokenMintNeverPrintsTheSecret(t *testing.T) {
	f := principalFixture(t)
	code, out, errs := runCLI(t, "agent", "token", "--scope", "human:alice", "--data-dir", f.dd)
	if code != ExitOK {
		t.Fatalf("mint human: exit %d, stdout %q stderr %q", code, out, errs)
	}
	if !strings.Contains(out, "principal: human:alice") {
		t.Fatalf("mint did not say which principal it named: %q", out)
	}
	path := filepath.Join(f.dd, "run", "humans", "alice.token")
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("minted token file: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("token mode = %o, want 600", st.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(b))
	if !strings.HasPrefix(line, "human:alice:") {
		t.Fatalf("minted token does not name its principal: %q", line)
	}
	secret := strings.TrimPrefix(line, "human:alice:")
	if len(secret) < 32 {
		t.Fatalf("secret part is too short: %q", secret)
	}
	if strings.Contains(out+errs, secret) {
		t.Fatal("the secret appeared on stdout or stderr")
	}

	// An agent scope goes to the agents directory and is equally quiet.
	code, out, errs = runCLI(t, "agent", "token", "--scope", "agent:a/responder", "--data-dir", f.dd)
	if code != ExitOK {
		t.Fatalf("mint agent: exit %d, stdout %q stderr %q", code, out, errs)
	}
	agentPath := filepath.Join(f.dd, "run", "agents", "responder.token")
	bb, err := os.ReadFile(agentPath)
	if err != nil {
		t.Fatal(err)
	}
	aline := strings.TrimSpace(string(bb))
	if !strings.HasPrefix(aline, "agent:a/responder:") {
		t.Fatalf("minted agent token does not name node and agent: %q", aline)
	}
	if strings.Contains(out+errs, strings.TrimPrefix(aline, "agent:a/responder:")) {
		t.Fatal("the agent secret appeared on stdout or stderr")
	}

	// The legacy operator is not minted here: it is the daemon's own bearer,
	// and changing it would break every adapter that reads run/api.token.
	if code, _, _ := runCLI(t, "agent", "token", "--scope", "operator", "--data-dir", f.dd); code != ExitRejected {
		t.Fatalf("minting operator exit = %d, want rejected", code)
	}
}
