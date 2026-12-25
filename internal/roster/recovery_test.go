package roster

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func rosterRecoveryKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func newRecoveryChain(t *testing.T, k v2keys, n int) [][]byte {
	t.Helper()
	raws := make([][]byte, n)
	var prev []byte
	for seq := 1; seq <= n; seq++ {
		raw := signV2(t, k, &Roster{Nodes: []Node{{ID: "a"}, {ID: fmt.Sprintf("n%d", seq)}}},
			[]string{KeyCaptain, KeyMate}, prev)
		raws[seq-1] = raw
		prev = raw
	}
	return raws
}

func TestRosterRecoveryLifecycleAndMigration(t *testing.T) {
	k := newV2Keys(t)
	raws := newRecoveryChain(t, k, 3)
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	parent := filepath.Join(root, "protected")
	cp := filepath.Join(parent, "roster.head")
	key := rosterRecoveryKey(t)

	// A legacy store with accepted state migrates explicitly.
	legacy, err := OpenStore(dataDir, k.kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := legacy.Install(raws[0], nil); !ok || err != nil {
		t.Fatalf("install 1: %v %v", ok, err)
	}
	if ok, err := legacy.Install(raws[1], nil); !ok || err != nil {
		t.Fatalf("install 2: %v %v", ok, err)
	}
	s, err := InitStoreRecovery(dataDir, k.kr, cp, key)
	if err != nil {
		t.Fatal(err)
	}
	if s.Seq() != 2 {
		t.Fatalf("migrated seq %d, want 2", s.Seq())
	}
	if fi, err := os.Stat(cp); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("checkpoint mode: %v %v", fi, err)
	}
	if _, err := InitStoreRecovery(dataDir, k.kr, cp, key); !errors.Is(err, os.ErrExist) {
		t.Fatalf("re-init with checkpoint: %v", err)
	}
	if ok, err := s.Install(raws[2], nil); !ok || err != nil {
		t.Fatalf("install 3: %v %v", ok, err)
	}
	reopened, err := OpenStoreRecovery(dataDir, k.kr, cp, key)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Seq() != 3 {
		t.Fatalf("reopened seq %d, want 3", reopened.Seq())
	}
}

func TestRosterRecoverySegmentAdvancesCheckpoint(t *testing.T) {
	k := newV2Keys(t)
	raws := newRecoveryChain(t, k, 3)
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	cp := filepath.Join(root, "protected", "roster.head")
	key := rosterRecoveryKey(t)
	s, err := InitStoreRecovery(dataDir, k.kr, cp, key)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Install(raws[0], nil); !ok || err != nil {
		t.Fatalf("install 1: %v %v", ok, err)
	}
	if n, err := s.InstallSegment(raws[1:]); err != nil || n != 2 {
		t.Fatalf("segment: %d %v", n, err)
	}
	reopened, err := OpenStoreRecovery(dataDir, k.kr, cp, key)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Seq() != 3 {
		t.Fatalf("reopened seq %d, want 3", reopened.Seq())
	}
}

func TestRosterRecoveryMissingAndIdentityFailures(t *testing.T) {
	k := newV2Keys(t)
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	cp := filepath.Join(root, "protected", "roster.head")
	key := rosterRecoveryKey(t)
	if _, err := OpenStoreRecovery(dataDir, k.kr, cp, key); !errors.Is(err, ErrMissing) {
		t.Fatalf("open missing store: %v", err)
	}
	if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
		t.Fatalf("OpenStoreRecovery created %s", dataDir)
	}
	if _, err := InitStoreRecovery(dataDir, k.kr, cp, key); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStoreRecovery(dataDir, k.kr, cp, rosterRecoveryKey(t)); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("wrong key: %v", err)
	}
	identity := filepath.Join(dataDir, "roster", ".storage-identity")
	for _, tc := range []struct {
		name string
		path string
	}{
		{"identity", identity}, {"checkpoint", cp},
	} {
		t.Run(tc.name, func(t *testing.T) {
			saved, err := os.ReadFile(tc.path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(tc.path); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenStoreRecovery(dataDir, k.kr, cp, key); !errors.Is(err, ErrMissing) {
				t.Fatalf("missing %s: %v", tc.name, err)
			}
			if err := os.WriteFile(tc.path, saved, 0o600); err != nil {
				t.Fatal(err)
			}
		})
	}
	saved, err := os.ReadFile(identity)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(identity, []byte(`{"v":1,"kind":"roster","store_id":"0192f1a0-0001-7000-8000-000000000001"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStoreRecovery(dataDir, k.kr, cp, key); !errors.Is(err, ErrStorageIdentity) {
		t.Fatalf("identity mismatch: %v", err)
	}
	if err := os.WriteFile(identity, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	// A removed history directory is an unexpected missing store, not an empty one.
	if err := os.RemoveAll(filepath.Join(dataDir, "roster", "history")); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStoreRecovery(dataDir, k.kr, cp, key); !errors.Is(err, ErrMissing) {
		t.Fatalf("missing history: %v", err)
	}
	// Re-init over an orphan identity with no checkpoint is refused.
	if err := os.Remove(cp); err != nil {
		t.Fatal(err)
	}
	if _, err := InitStoreRecovery(dataDir, k.kr, cp, key); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("init over orphan identity: %v", err)
	}
}

func TestRosterRecoveryDetectsRollbackTamperAndAhead(t *testing.T) {
	k := newV2Keys(t)
	raws := newRecoveryChain(t, k, 3)
	setup := func(t *testing.T) (dataDir, cp string, key ed25519.PrivateKey) {
		t.Helper()
		root := t.TempDir()
		dataDir = filepath.Join(root, "data")
		cp = filepath.Join(root, "protected", "roster.head")
		key = rosterRecoveryKey(t)
		s, err := InitStoreRecovery(dataDir, k.kr, cp, key)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := s.Install(raws[0], nil); !ok || err != nil {
			t.Fatalf("install 1: %v %v", ok, err)
		}
		if ok, err := s.Install(raws[1], nil); !ok || err != nil {
			t.Fatalf("install 2: %v %v", ok, err)
		}
		return dataDir, cp, key
	}
	t.Run("older current restored", func(t *testing.T) {
		dataDir, cp, key := setup(t)
		cur := filepath.Join(dataDir, "roster", "current.json")
		// Restore an internally consistent obsolete image: seq 1 current and history.
		if err := os.WriteFile(cur, raws[0], 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dataDir, "roster", "history", "000002.json")); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenStoreRecovery(dataDir, k.kr, cp, key); !errors.Is(err, ErrStorageRollback) {
			t.Fatalf("rollback: %v", err)
		}
	})
	t.Run("current removed", func(t *testing.T) {
		dataDir, cp, key := setup(t)
		if err := os.Remove(filepath.Join(dataDir, "roster", "current.json")); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenStoreRecovery(dataDir, k.kr, cp, key); !errors.Is(err, ErrStorageRollback) {
			t.Fatalf("current removed: %v", err)
		}
	})
	t.Run("same sequence different content", func(t *testing.T) {
		dataDir, cp, key := setup(t)
		alt := signV2(t, k, &Roster{Nodes: []Node{{ID: "a"}, {ID: "other"}}}, []string{KeyCaptain, KeyMate}, raws[0])
		// The alternate is a valid signed seq 2 with matching installed history.
		if err := os.WriteFile(filepath.Join(dataDir, "roster", "history", "000002.json"), alt, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dataDir, "roster", "current.json"), alt, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenStoreRecovery(dataDir, k.kr, cp, key); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("same seq different content: %v", err)
		}
	})
	t.Run("tampered checkpoint", func(t *testing.T) {
		dataDir, cp, key := setup(t)
		raw, err := os.ReadFile(cp)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cp, bytes.Replace(raw, []byte(`"v":1`), []byte(`"v":2`), 1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenStoreRecovery(dataDir, k.kr, cp, key); !errors.Is(err, ErrCheckpoint) {
			t.Fatalf("tampered checkpoint: %v", err)
		}
	})
	t.Run("ahead checkpoint heals after authentication", func(t *testing.T) {
		dataDir, cp, key := setup(t)
		oldCP, err := os.ReadFile(cp)
		if err != nil {
			t.Fatal(err)
		}
		s, err := OpenStoreRecovery(dataDir, k.kr, cp, key)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := s.Install(raws[2], nil); !ok || err != nil {
			t.Fatalf("install 3: %v %v", ok, err)
		}
		if err := os.WriteFile(cp, oldCP, 0o600); err != nil {
			t.Fatal(err)
		}
		healed, err := OpenStoreRecovery(dataDir, k.kr, cp, key)
		if err != nil {
			t.Fatalf("heal ahead: %v", err)
		}
		if healed.Seq() != 3 {
			t.Fatalf("healed seq %d, want 3", healed.Seq())
		}
		if _, err := OpenStoreRecovery(dataDir, k.kr, cp, key); err != nil {
			t.Fatalf("reopen after heal: %v", err)
		}
	})
	t.Run("stale handle", func(t *testing.T) {
		dataDir, cp, key := setup(t)
		first, err := OpenStoreRecovery(dataDir, k.kr, cp, key)
		if err != nil {
			t.Fatal(err)
		}
		second, err := OpenStoreRecovery(dataDir, k.kr, cp, key)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := first.Install(raws[2], nil); !ok || err != nil {
			t.Fatalf("first install: %v %v", ok, err)
		}
		if _, err := second.Install(raws[2], nil); !errors.Is(err, ErrCheckpoint) {
			t.Fatalf("stale handle install: %v", err)
		}
		if second.Seq() != 2 {
			t.Fatalf("stale handle moved to %d", second.Seq())
		}
	})
}
