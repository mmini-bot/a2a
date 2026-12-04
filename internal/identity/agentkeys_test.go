package identity

// Batch nineteen, part B, items 1 and 2: the key store. A key per agent, beside
// the host key, named for the agent; never overwritten; and the record beside it
// says which node created it, so a copied data directory is caught.

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAgentKeyIsPerAgentAndNeverOverwritten(t *testing.T) {
	dir := t.TempDir()
	k, err := CreateAgentKey(dir, "node-a", "claude")
	if err != nil {
		t.Fatal(err)
	}
	if k.KeyID() == "" || k.Agent != "claude" {
		t.Fatalf("created key is %+v", k)
	}
	path := AgentKeyPath(dir, "claude")
	if filepath.Base(path) != "agent-claude.ed25519" {
		t.Fatalf("the key is not named for the agent: %s", path)
	}
	if filepath.Dir(path) != filepath.Join(dir, "keys") {
		t.Fatalf("the key does not live beside the host key: %s", path)
	}
	mode, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode.Mode().Perm() != 0o600 {
		t.Fatalf("the private key is %v, want 0600", mode.Mode().Perm())
	}
	// A second keygen for the same agent is refused, and the key on disk is
	// still the first one: silent re-keying is a downgrade nobody can see.
	if _, err := CreateAgentKey(dir, "node-a", "claude"); err == nil {
		t.Fatalf("a second key for the same agent was created")
	}
	again, err := LoadAgentKey(dir, "claude")
	if err != nil {
		t.Fatal(err)
	}
	if again.KeyID() != k.KeyID() {
		t.Fatalf("the key on disk changed: %s then %s", k.KeyID(), again.KeyID())
	}
	// A second agent gets its own key, and the two are different.
	k2, err := CreateAgentKey(dir, "node-a", "codex")
	if err != nil {
		t.Fatal(err)
	}
	if k2.KeyID() == k.KeyID() {
		t.Fatalf("two agents got the same key")
	}
	// A name the roster could not carry is refused, so no key can exist for it.
	for _, bad := range []string{"", "Claude", "a/b", "-x", "with space"} {
		if _, err := CreateAgentKey(dir, "node-a", bad); err == nil {
			t.Fatalf("a key was created for the invalid agent name %q", bad)
		}
	}
}

func TestAgentKeysListsAndNamesTheNodeThatCreatedThem(t *testing.T) {
	dir := t.TempDir()
	a, err := CreateAgentKey(dir, "node-a", "claude")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateAgentKey(dir, "node-a", "codex"); err != nil {
		t.Fatal(err)
	}
	list, err := AgentKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Agent != "claude" || list[1].Agent != "codex" {
		t.Fatalf("the list is %+v", list)
	}
	if list[0].KeyID != a.KeyID() || list[0].Node != "node-a" || list[0].CreatedAt != a.CreatedAt {
		t.Fatalf("claude's row is %+v", list[0])
	}
	if err := CheckAgentKeyOwnership(list[0], "node-a"); err != nil {
		t.Fatalf("a key created here is refused here: %v", err)
	}
	// The same data directory on another node: the key must not sign for it.
	if err := CheckAgentKeyOwnership(list[0], "node-b"); err == nil {
		t.Fatalf("a key created on node-a was accepted on node-b")
	}
	// A host with no keys lists nothing rather than failing.
	empty, err := AgentKeys(t.TempDir())
	if err != nil || len(empty) != 0 {
		t.Fatalf("an empty key directory listed %+v (%v)", empty, err)
	}
}
