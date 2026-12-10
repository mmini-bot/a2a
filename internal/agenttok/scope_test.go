package agenttok

// Slice 2 of the principals design: a bearer names exactly one principal, and
// the three scope forms are the only things it may name. These tests exercise
// the parse table and the token-file layout, including that a mint returns a
// path and never the secret.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseScopeTable(t *testing.T) {
	valid := []struct {
		in   string
		kind Kind
	}{
		{"operator", KindLegacy},
		{"human:alice", KindHuman},
		{"human:ma-x_2", KindHuman},
		{"agent:node-b/responder", KindAgent},
		{"agent:a-b/x_y-z", KindAgent},
		{"  human:alice  ", KindHuman},
	}
	for _, c := range valid {
		sc, err := ParseScope(c.in)
		if err != nil {
			t.Errorf("ParseScope(%q): %v", c.in, err)
			continue
		}
		if sc.Kind != c.kind {
			t.Errorf("ParseScope(%q).Kind = %q, want %q", c.in, sc.Kind, c.kind)
		}
	}
	invalid := []string{
		"",
		"Human:alice",
		"human:",
		"human:Alice",
		"human:operator",
		"agent:node-b",
		"agent:/responder",
		"agent:node-b/",
		"agent:Mmini2/responder",
		"agent:node-b/operator",
		"agent:node-b/x/y",
		"operator:x",
		"bogus",
	}
	for _, in := range invalid {
		if sc, err := ParseScope(in); err == nil {
			t.Errorf("ParseScope(%q) accepted as %+v; want an error", in, sc)
		}
	}
}

func TestScopeActorAndDescription(t *testing.T) {
	cases := []struct {
		scope   Scope
		actor   string
		node    string
		prinstr string
	}{
		{Scope{KindLegacy, OperatorAgent}, "operator", "", "operator"},
		{Scope{KindHuman, "alice"}, "alice", "", "human:alice"},
		{Scope{KindAgent, "node-b/responder"}, "responder", "node-b", "agent:node-b/responder"},
		// A token file from before scopes existed records no node; the caller
		// treats it as an agent of this node.
		{Scope{KindAgent, "claude"}, "claude", "", "agent:claude"},
	}
	for _, c := range cases {
		if got := c.scope.Actor(); got != c.actor {
			t.Errorf("%s.Actor() = %q, want %q", c.prinstr, got, c.actor)
		}
		if got := c.scope.Node(); got != c.node {
			t.Errorf("%s.Node() = %q, want %q", c.prinstr, got, c.node)
		}
		if got := c.scope.Principal(); got != c.prinstr {
			t.Errorf("Principal() = %q, want %q", got, c.prinstr)
		}
	}
}

func TestMintWritesOnePrincipalAndNoSecretOnThePath(t *testing.T) {
	dir := t.TempDir()
	path, err := Mint(dir, Scope{Kind: KindHuman, ID: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "run", "humans", "alice.token"); path != want {
		t.Fatalf("Mint path = %q, want %q", path, want)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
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
		t.Fatalf("a minted token does not name its principal: %q", line)
	}
	secret := strings.TrimPrefix(line, "human:alice:")
	if len(secret) < MinuteLen {
		t.Fatalf("secret part is shorter than %d: %q", MinuteLen, secret)
	}
	if strings.Contains(path, secret) {
		t.Fatal("the secret appears in the returned path")
	}

	// The file loads back as the same one principal, and the secret resolves.
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	sc, ok := s.Scope(line)
	if !ok || sc.Kind != KindHuman || sc.ID != "alice" {
		t.Fatalf("the minted token resolved to %+v, %v", sc, ok)
	}
	// It does not also resolve as an agent file from the old layout.
	if s.Has("responder") {
		t.Fatal("a human bearer was listed as an agent")
	}
}

func TestOpenRefusesTheSameTokenInTwoFiles(t *testing.T) {
	dir := t.TempDir()
	dirPath := filepath.Join(dir, "run", "agents")
	if err := os.MkdirAll(dirPath, 0o700); err != nil {
		t.Fatal(err)
	}
	tok := strings.Repeat("x", 40)
	for _, name := range []string{"claude", "responder"} {
		if err := os.WriteFile(filepath.Join(dirPath, name+".token"), []byte(tok+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("the same token in two files was accepted: one bearer, one principal")
	}
}

func TestOpenRefusesATokenWhoseNameDisagreesWithItsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run", "agents", "claude.token")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("agent:node/claude:"+strings.Repeat("a", 40)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err != nil {
		// The node name "node" is legal, and the file name matches the agent.
		t.Fatalf("a correctly scoped agent token was refused: %v", err)
	}
	// A token whose prefix names a different agent than its file is refused:
	// one file, one principal.
	if err := os.WriteFile(path, []byte("agent:node/responder:"+strings.Repeat("a", 40)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("a token was loaded under a file name that names another principal")
	}
}

func TestOpenRefusesTwoPrincipalsThatShareAnActor(t *testing.T) {
	dir := t.TempDir()
	agents := filepath.Join(dir, "run", "agents")
	humans := filepath.Join(dir, "run", "humans")
	if err := os.MkdirAll(agents, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(humans, 0o700); err != nil {
		t.Fatal(err)
	}
	// A human "alice" and an agent "alice" are different principals, but
	// from_agent carries only "alice", so two bearers would make the sender
	// ambiguous on the wire. One actor, one bearer.
	if err := os.WriteFile(filepath.Join(agents, "alice.token"), []byte(strings.Repeat("c", 40)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Mint(dir, Scope{Kind: KindHuman, ID: "alice"}); err != nil {
		t.Fatal(err)
	}
	_, err := Open(dir)
	if err == nil {
		t.Fatal("two bearer files for one actor were accepted")
	}
	if !strings.Contains(err.Error(), `"alice"`) {
		t.Fatalf("the refusal does not name the shared actor: %v", err)
	}
}

func TestLegacyTokenFilesStillLoadAsAgents(t *testing.T) {
	dir := t.TempDir()
	op := filepath.Join(dir, "run", "api.token")
	if err := os.MkdirAll(filepath.Dir(op), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(op, []byte(strings.Repeat("o", 40)+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	agentFile := filepath.Join(dir, "run", "agents", "claude.token")
	if err := os.MkdirAll(filepath.Dir(agentFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agentFile, []byte(strings.Repeat("c", 40)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if sc, ok := s.Scope(strings.Repeat("o", 40)); !ok || sc.Kind != KindLegacy {
		t.Fatalf("the operator token resolved to %+v, %v", sc, ok)
	}
	if sc, ok := s.Scope(strings.Repeat("c", 40)); !ok || sc.Kind != KindAgent || sc.Name() != "claude" {
		t.Fatalf("a legacy agent token resolved to %+v, %v", sc, ok)
	}
}

func TestOpenRefusesAMalformedScope(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run", "humans", "alice.token")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	secret := strings.Repeat("s", 40)
	for _, tok := range []string{
		"human:Bad:" + secret,     // malformed id
		"agent:a/alice:" + secret, // an agent scope in the human directory
		"human:alice:short",       // no usable secret
	} {
		if err := os.WriteFile(path, []byte(tok+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Open(dir)
		if err == nil {
			t.Fatalf("a malformed scope %q was accepted", tok)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("the refusal repeated the secret: %v", err)
		}
	}
}

func TestMintRefusesTheLegacyOperator(t *testing.T) {
	if _, err := Mint(t.TempDir(), Scope{Kind: KindLegacy, ID: OperatorAgent}); err == nil {
		t.Fatal("Mint accepted the legacy operator scope")
	}
}
