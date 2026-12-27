package delegationstatus

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestFollowupStatusInspectGenesisReadOnly(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "state")
	cp := filepath.Join(root, "protected", "head")
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	cfg := Config{Domain: "example", Issuer: "i", RuleID: "r", StatusNode: "s", StatusKID: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	s, err := CreateStore(dir, cp, key, cfg)
	if err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(dir, "journal.jsonl")
	raw, err := os.ReadFile(journal)
	if err != nil {
		t.Fatal(err)
	}
	cpRaw, err := os.ReadFile(cp)
	if err != nil {
		t.Fatal(err)
	}
	gotCfg, first, count, err := InspectGenesis(dir, cp, key)
	if err != nil || gotCfg != cfg || count != 1 || first == "" {
		t.Fatalf("genesis inspect = %+v %q %d %v", gotCfg, first, count, err)
	}
	after, _ := os.ReadFile(journal)
	if string(after) != string(raw) {
		t.Fatal("inspect mutated journal")
	}
	// Advance with a real mutation and verify the read-only inspector reports it
	// without rewriting either file.
	if err := s.SetHeads(Heads{RosterSeq: 1, RosterDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", PolicySeq: 1, PolicyDigest: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}); err != nil {
		t.Fatal(err)
	}
	cpBefore, _ := os.ReadFile(cp)
	rawBefore, _ := os.ReadFile(journal)
	_, _, count, err = InspectGenesis(dir, cp, key)
	if err != nil || count != 2 {
		t.Fatalf("progressed inspect = %d %v", count, err)
	}
	cpAfter, _ := os.ReadFile(cp)
	rawAfter, _ := os.ReadFile(journal)
	if string(cpAfter) != string(cpBefore) || string(rawAfter) != string(rawBefore) {
		t.Fatal("InspectGenesis mutated progressed store")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// A torn tail is rejected without truncation.
	partial := append(append([]byte(nil), rawBefore...), []byte("{\"partial\":1")...)
	if err := os.WriteFile(journal, partial, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := InspectGenesis(dir, cp, key); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("torn tail inspect = %v, want corrupt", err)
	}
	if b, _ := os.ReadFile(journal); string(b) != string(partial) {
		t.Fatal("InspectGenesis truncated torn tail")
	}
	_ = cpRaw
}
