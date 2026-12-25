package recoverystate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

const digestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const digestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func testKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func testConfig(t *testing.T) Config {
	t.Helper()
	root := t.TempDir()
	return Config{
		Kind: "test-kind", Dir: filepath.Join(root, "store"),
		CheckpointPath: filepath.Join(root, "protected", "head"), PrivateKey: testKey(t),
	}
}

func TestLifecycleAndStrictCheckpoint(t *testing.T) {
	cfg := testConfig(t)
	if _, err := Open(cfg); !errors.Is(err, ErrMissing) {
		t.Fatalf("open missing: %v", err)
	}
	if _, err := os.Stat(cfg.Dir); !os.IsNotExist(err) {
		t.Fatalf("Open created %s", cfg.Dir)
	}
	if _, err := Init(cfg, Head{Digest: digestA}); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(cfg, Head{Digest: digestA}); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second init: %v", err)
	}
	s, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if s.Head().Digest != digestA || s.Head().Revision != 0 || s.StoreID() == "" {
		t.Fatalf("head %+v id %q", s.Head(), s.StoreID())
	}
	if _, err := Open(Config{Kind: cfg.Kind, Dir: cfg.Dir, CheckpointPath: cfg.CheckpointPath, PrivateKey: testKey(t)}); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("wrong key: %v", err)
	}
	raw, err := os.ReadFile(cfg.CheckpointPath)
	if err != nil {
		t.Fatal(err)
	}
	bad := [][]byte{
		bytes.Replace(raw, []byte(`"v":1`), []byte(`"v":2`), 1),
		bytes.Replace(raw, []byte(`"kind":"test-kind"`), []byte(`"kind":"other"`), 1),
		bytes.Replace(raw, []byte(`"v":1`), []byte(`"v":1,"v":1`), 1),
		bytes.Replace(raw, []byte(`"kind"`), []byte(`"Kind"`), 1),
		bytes.Replace(raw, []byte(digestA), []byte("sha256:short"), 1),
		bytes.Replace(raw, []byte(`"kind":"test-kind"`), []byte(`"kind":"test-kind","extra":1`), 1),
		append(bytes.Repeat([]byte(" "), maxCheckpointBytes), raw...),
	}
	for i, body := range bad {
		if err := os.WriteFile(cfg.CheckpointPath, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(cfg); !errors.Is(err, ErrCheckpoint) {
			t.Fatalf("bad checkpoint %d: %v", i, err)
		}
	}
	if err := os.WriteFile(cfg.CheckpointPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// Identity marker tampering is reported as an identity mismatch.
	idPath := filepath.Join(cfg.Dir, identityFileName)
	idRaw, err := os.ReadFile(idPath)
	if err != nil {
		t.Fatal(err)
	}
	for i, body := range [][]byte{
		bytes.Replace(idRaw, []byte(`"kind":"test-kind"`), []byte(`"kind":"other"`), 1),
		bytes.Replace(idRaw, []byte(`"v":1`), []byte(`"v":2`), 1),
		[]byte(`{"v":1,"kind":"test-kind","store_id":"0192f1a0-0001-7000-8000-000000000001"}`),
	} {
		if err := os.WriteFile(idPath, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(cfg); !errors.Is(err, ErrStorageIdentity) {
			t.Fatalf("bad identity %d: %v", i, err)
		}
	}
	if err := os.WriteFile(idPath, idRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	// Missing identity or checkpoint is a missing store, never re-created.
	if err := os.Remove(idPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(cfg); !errors.Is(err, ErrMissing) {
		t.Fatalf("missing identity: %v", err)
	}
	if _, err := os.Stat(idPath); !os.IsNotExist(err) {
		t.Fatal("Open re-created identity")
	}
	if err := os.WriteFile(idPath, idRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cfg.CheckpointPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(cfg); !errors.Is(err, ErrMissing) {
		t.Fatalf("missing checkpoint: %v", err)
	}
	if _, err := Init(cfg, Head{Digest: digestA}); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("init over orphan identity: %v", err)
	}
}

func TestContainmentAndPermissions(t *testing.T) {
	cfg := testConfig(t)
	nested := cfg
	nested.CheckpointPath = filepath.Join(cfg.Dir, "head")
	if _, err := Init(nested, Head{Digest: digestA}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nested checkpoint: %v", err)
	}
	inside := cfg
	inside.Dir = filepath.Join(filepath.Dir(cfg.CheckpointPath), "store-under-protected")
	if _, err := Init(inside, Head{Digest: digestA}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("store under checkpoint directory: %v", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	path := cfg.CheckpointPath
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(cfg, Head{Digest: digestA}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("loose checkpoint dir: %v", err)
	}
	if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(cfg, Head{Digest: digestA}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(cfg); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("loose checkpoint file: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestCheckHeadAdvanceStaleAndRollback(t *testing.T) {
	cfg := testConfig(t)
	s, err := Init(cfg, Head{Digest: digestA})
	if err != nil {
		t.Fatal(err)
	}
	genesisRaw, err := os.ReadFile(cfg.CheckpointPath)
	if err != nil {
		t.Fatal(err)
	}
	if ahead, err := s.CheckHead(Head{Digest: digestA}); err != nil || ahead {
		t.Fatalf("equal head: ahead=%v err=%v", ahead, err)
	}
	if _, err := s.CheckHead(Head{Digest: digestB}); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("equal revision different digest: %v", err)
	}
	if ahead, err := s.CheckHead(Head{Revision: 1, Digest: digestB}); err != nil || !ahead {
		t.Fatalf("ahead head: ahead=%v err=%v", ahead, err)
	}
	if err := s.Advance(Head{Revision: 1, Digest: digestB}); err != nil {
		t.Fatal(err)
	}
	rev1Raw, err := os.ReadFile(cfg.CheckpointPath)
	if err != nil {
		t.Fatal(err)
	}
	old, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.VerifyHandle(); err != nil {
		t.Fatalf("current handle: %v", err)
	}
	if err := s.Advance(Head{Revision: 2, Digest: digestA}); err != nil {
		t.Fatal(err)
	}
	if err := old.VerifyHandle(); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("stale handle accepted: %v", err)
	}
	if err := old.Advance(Head{Revision: 3, Digest: digestB}); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("stale advance accepted: %v", err)
	}
	if err := s.Advance(Head{Revision: 0, Digest: digestA}); !errors.Is(err, ErrStorageRollback) {
		t.Fatalf("backward advance: %v", err)
	}
	if err := s.Advance(Head{Revision: 2, Digest: digestB}); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("same revision different digest: %v", err)
	}
	if err := os.WriteFile(cfg.CheckpointPath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyHandle(); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("corrupt on-disk checkpoint: %v", err)
	}
	// Restore the preceding signed checkpoint: a lower revision than this
	// handle accepted is a rollback, while a fresh Open of that valid older
	// checkpoint succeeds on its own.
	if err := os.WriteFile(cfg.CheckpointPath, rev1Raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyHandle(); !errors.Is(err, ErrStorageRollback) {
		t.Fatalf("checkpoint rollback: %v", err)
	}
	if _, err := Open(cfg); err != nil {
		t.Fatalf("open older signed checkpoint: %v", err)
	}
	if err := os.WriteFile(cfg.CheckpointPath, genesisRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyHandle(); !errors.Is(err, ErrStorageRollback) {
		t.Fatalf("genesis rollback: %v", err)
	}
}
