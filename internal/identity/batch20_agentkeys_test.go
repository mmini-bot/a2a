package identity

// Batch twenty, items 6 and 10: loading an agent key establishes binding, and
// creating one is atomic.
//
// Item 6: the loader used to return a private key even when the record beside it
// was missing or unreadable, and never checked that the key was the one the
// record names. A key file is not an identity: the record names the agent and
// pins the public key, and without both the key may not sign for anybody.
//
// Item 10: creation used to be three steps (a stat, a key write, a record
// write), so two creators could both pass the stat and one could clobber the
// other's key.

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

func TestAKeyWithoutItsRecordMayNotSign(t *testing.T) {
	dir := t.TempDir()
	if _, err := CreateAgentKey(dir, "node-a", "claude"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(AgentRecordPath(dir, "claude")); err != nil {
		t.Fatal(err)
	}
	k, err := LoadAgentKey(dir, "claude")
	if err == nil {
		t.Fatalf("a key whose record is gone loaded and would sign as claude (%+v)", k)
	}
	if !errors.Is(err, ErrAgentKeyUnbound) {
		t.Fatalf("the refusal is %v, want ErrAgentKeyUnbound", err)
	}
	if !strings.Contains(err.Error(), "claude") {
		t.Fatalf("the refusal does not name the agent: %v", err)
	}

	// An unreadable record is the same answer: not a key, a refusal.
	dir2 := t.TempDir()
	if _, err := CreateAgentKey(dir2, "node-a", "claude"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(AgentRecordPath(dir2, "claude"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAgentKey(dir2, "claude"); !errors.Is(err, ErrAgentKeyUnbound) {
		t.Fatalf("a key whose record does not parse loaded (%v)", err)
	}
}

func TestAKeyMustBeTheOneItsRecordNames(t *testing.T) {
	// A record that names another agent.
	dir := t.TempDir()
	if _, err := CreateAgentKey(dir, "node-a", "claude"); err != nil {
		t.Fatal(err)
	}
	rec, err := ReadAgentRecord(dir, "claude")
	if err != nil {
		t.Fatal(err)
	}
	rec.Agent = "codex"
	if _, err := fsutil.WriteJSONAtomic(AgentRecordPath(dir, "claude"), rec, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = LoadAgentKey(dir, "claude")
	if !errors.Is(err, ErrAgentKeyUnbound) {
		t.Fatalf("a record naming another agent was accepted (%v)", err)
	}
	for _, want := range []string{`"claude"`, `"codex"`} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the refusal does not name both sides (%s missing): %v", want, err)
		}
	}

	// A key copied under another agent's name, with that agent's record: the
	// record pins one public key, the file holds another.
	dir2 := t.TempDir()
	claude, err := CreateAgentKey(dir2, "node-a", "claude")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateAgentKey(dir2, "node-a", "codex"); err != nil {
		t.Fatal(err)
	}
	claudeBytes, err := os.ReadFile(AgentKeyPath(dir2, "claude"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(AgentKeyPath(dir2, "codex"), claudeBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	k, loadErr := LoadAgentKey(dir2, "codex")
	if loadErr == nil {
		t.Fatalf("codex's key file was replaced by claude's and still loaded (%+v)", k)
	}
	if !errors.Is(loadErr, ErrAgentKeyUnbound) {
		t.Fatalf("the refusal is %v, want ErrAgentKeyUnbound", loadErr)
	}
	// Both fingerprints are in the sentence: the one the key signs with and
	// the one the record pins.
	if !strings.Contains(loadErr.Error(), FingerprintHex(claude.KeyID())) {
		t.Fatalf("the refusal does not name the key it read: %v", loadErr)
	}
	codexRec, err := ReadAgentRecord(dir2, "codex")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParseSignKey(codexRec.SignKey)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(loadErr.Error(), FingerprintHex(Fingerprint(pub))) {
		t.Fatalf("the refusal does not name the key the record pins: %v", loadErr)
	}

	// The honest pair still loads.
	if _, err := LoadAgentKey(dir2, "claude"); err != nil {
		t.Fatalf("an honest key was refused: %v", err)
	}
}

func TestTwoCreatorsCannotBothCreateAKey(t *testing.T) {
	dir := t.TempDir()
	type result struct {
		k   *AgentKey
		err error
	}
	// Both creators are released at once: the stat-then-write version let both
	// pass the stat and one overwrote the other's key.
	start := make(chan struct{})
	results := make([]result, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			k, err := CreateAgentKey(dir, "node-a", "claude")
			results[i] = result{k, err}
		}(i)
	}
	close(start)
	wg.Wait()

	var ok, refused int
	var winner *AgentKey
	for _, r := range results {
		switch {
		case r.err == nil:
			ok++
			winner = r.k
		case strings.Contains(r.err.Error(), "already has a signing key"):
			refused++
		default:
			t.Fatalf("one creator failed with something other than the no-overwrite refusal: %v", r.err)
		}
	}
	if ok != 1 || refused != 1 {
		t.Fatalf("%d creators succeeded and %d were refused, want exactly one of each", ok, refused)
	}
	// The survivor is the winner's key, complete with its record: the loser did
	// not leave a key without metadata behind.
	loaded, err := LoadAgentKey(dir, "claude")
	if err != nil {
		t.Fatalf("the surviving key does not load: %v", err)
	}
	if loaded.KeyID() != winner.KeyID() {
		t.Fatalf("the key on disk is %s, the winner created %s: one creator overwrote the other", loaded.KeyID(), winner.KeyID())
	}
	rec, err := ReadAgentRecord(dir, "claude")
	if err != nil {
		t.Fatal(err)
	}
	if rec.SignKey != SignKeyString(loaded.Sign.Public().(ed25519.PublicKey)) {
		t.Fatalf("the record pins %s and the key signs as %s", rec.SignKey, loaded.KeyID())
	}
	ents, err := os.ReadDir(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 2 { // the key and its record, nothing else
		t.Fatalf("the key directory holds %d entries, want the key and its record", len(ents))
	}
}
