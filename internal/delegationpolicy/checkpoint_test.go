package delegationpolicy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

func testStoreKey() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(make([]byte, 32)) }
func createTestStore(t *testing.T, dir string, pub ed25519.PublicKey) *Store {
	t.Helper()
	s, err := CreateStore(dir, filepath.Join(privateTestDir(t), "checkpoint"), testStoreKey(), pub)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func requireError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}
func readBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func putBytes(t *testing.T, path string, b []byte) {
	t.Helper()
	requireError(t, os.WriteFile(path, b, 0600), nil)
}
func checkPoint(t *testing.T, s *Store, seq int64, digest string) {
	t.Helper()
	cp, err := s.readCheckpoint()
	if err != nil || cp.Seq != seq || cp.Digest != digest {
		t.Fatalf("checkpoint %+v, error %v, want %d %s", cp, err, seq, digest)
	}
}

func TestStoreLifecycle(t *testing.T) {
	root := privateTestDir(t)
	dir, path := filepath.Join(root, "store"), filepath.Join(root, "protected", "cp")
	pub, _ := newKey(t)
	key := testStoreKey()
	_, err := OpenStore(dir, path, key, pub)
	requireError(t, err, ErrMissing)
	_, err = os.Stat(dir)
	requireError(t, err, os.ErrNotExist)
	_, err = CreateStore(dir, filepath.Join(dir, "cp"), key, pub)
	requireError(t, err, ErrInvalid)
	for _, bad := range []ed25519.PrivateKey{nil, make([]byte, 64)} {
		_, err = CreateStore(dir, path, bad, pub)
		requireError(t, err, ErrInvalid)
		_, err = OpenStore(dir, path, bad, pub)
		requireError(t, err, ErrInvalid)
	}
	s, err := CreateStore(dir, path, key, pub)
	requireError(t, err, nil)
	clear(key)
	checkPoint(t, s, 0, fmt.Sprintf("sha256:%x", sha256.Sum256(nil)))
	key = testStoreKey()
	_, err = OpenStore(dir, path, key, pub)
	requireError(t, err, nil)
	_, err = CreateStore(dir, path, key, pub)
	requireError(t, err, os.ErrExist)
	_, err = OpenStore(filepath.Join(root, "absent"), path, key, pub)
	requireError(t, err, ErrMissing)
	requireError(t, os.Remove(path), nil)
	requireError(t, os.Remove(s.lockPath()), nil)
	_, err = OpenStore(dir, path, key, pub)
	requireError(t, err, ErrMissing)
	_, err = os.Stat(s.lockPath())
	requireError(t, err, os.ErrNotExist)
	for _, name := range []string{s.policyPath(1), s.forkPath(), filepath.Join(dir, "other")} {
		putBytes(t, name, []byte("evidence"))
		_, err = CreateStore(dir, path, key, pub)
		requireError(t, err, ErrInvalid)
		requireError(t, os.Remove(name), nil)
	}
}

func TestStrictCheckpoint(t *testing.T) {
	f := newFixture(t)
	s := createTestStore(t, privateTestDir(t), f.policyPub)
	raw := readBytes(t, s.checkpointPath)
	var doc map[string]any
	requireError(t, json.Unmarshal(raw, &doc), nil)
	pub := testStoreKey().Public().(ed25519.PublicKey)
	sig, err := base64.StdEncoding.DecodeString(doc["sig"].(string))
	requireError(t, err, nil)
	delete(doc, "sig")
	msg, err := jcs.Marshal(doc)
	requireError(t, err, nil)
	if len(doc) != 4 || doc["key_id"] != identity.Fingerprint(pub) || !ed25519.Verify(pub, msg, sig) {
		t.Fatal("bad genesis")
	}
	_, wrong := newKey(t)
	_, err = OpenStore(s.dir, s.checkpointPath, wrong, f.policyPub)
	requireError(t, err, ErrCheckpoint)
	bad := [][]byte{
		bytes.Replace(raw, []byte(`"v":1`), []byte(`"v":1,"v":1`), 1),
		bytes.Replace(raw, []byte(`"seq"`), []byte(`"Seq"`), 1),
		mustJSON(t, doc), append(bytes.Repeat([]byte(" "), 4096), raw...),
	}
	requireError(t, json.Unmarshal(raw, &doc), nil)
	for k, v := range map[string]any{"v": 2, "seq": 1, "digest": "sha256:bad", "key_id": "other", "extra": true, "sig": "!"} {
		m := cloneMap(t, doc)
		m[k] = v
		bad = append(bad, mustJSON(t, m))
	}
	doc["seq"] = nil
	bad = append(bad, mustJSON(t, doc))
	doc["seq"] = 0
	sig[0] ^= 1
	doc["sig"] = base64.StdEncoding.EncodeToString(sig)
	bad = append(bad, mustJSON(t, doc))

	policy := f.signed(t)
	for _, b := range bad {
		putBytes(t, s.checkpointPath, b)
		_, err = OpenStore(s.dir, s.checkpointPath, testStoreKey(), f.policyPub)
		requireError(t, err, ErrCheckpoint)
		_, err = s.Install(policy, f.policyPub)
		requireError(t, err, ErrCheckpoint)
	}
}

func TestStoreRecovery(t *testing.T) {
	f := newFixture(t)
	raws := chain(t, f, 3)
	s := createTestStore(t, privateTestDir(t), f.policyPub)
	reopen := func() (*Store, error) { return OpenStore(s.dir, s.checkpointPath, testStoreKey(), f.policyPub) }
	stale, err := reopen()
	requireError(t, err, nil)
	_, err = s.Install(raws[0], f.policyPub)
	requireError(t, err, nil)
	_, err = stale.Install(raws[1], f.policyPub)
	requireError(t, err, ErrCheckpoint)
	old := readBytes(t, s.checkpointPath)
	_, err = s.Install(raws[1], f.policyPub)
	requireError(t, err, nil)
	checkPoint(t, s, 2, digestOf(t, raws[1], f.policyPub))
	putBytes(t, s.checkpointPath, old)
	_, err = s.Install(raws[2], f.policyPub)
	requireError(t, err, ErrStorageRollback)
	failure := errors.New("cannot publish")
	restore := fsutil.InjectFileSyncFailure(filepath.Dir(s.checkpointPath), failure)
	_, err = reopen()
	restore()
	requireError(t, err, failure)
	s, err = reopen()
	requireError(t, err, nil)
	checkPoint(t, s, 2, digestOf(t, raws[1], f.policyPub))
	saved := readBytes(t, s.checkpointPath)
	putBytes(t, s.policyPath(2), bytes.Replace(raws[1], []byte("agent-b"), []byte("agent-c"), 1))
	_, err = reopen()
	requireError(t, err, ErrCorrupt)
	_, err = s.Install(raws[2], f.policyPub)
	requireError(t, err, ErrCorrupt)
	putBytes(t, s.policyPath(2), raws[0])
	putBytes(t, s.checkpointPath, old)
	_, err = reopen()
	requireError(t, err, ErrCorrupt)
	putBytes(t, s.checkpointPath, saved)
	requireError(t, os.Remove(s.policyPath(2)), nil)
	_, err = reopen()
	requireError(t, err, ErrStorageRollback)
	_, err = s.Install(raws[1], f.policyPub)
	requireError(t, err, ErrStorageRollback)
	if !bytes.Equal(saved, readBytes(t, s.checkpointPath)) {
		t.Fatal("rollback evidence lost")
	}
}

func TestCheckpointSync(t *testing.T) {
	f := newFixture(t)
	raw := f.signed(t)
	failure := errors.New("sync failed")
	for _, kind := range []string{"file", "directory", "policy directory"} {
		t.Run(kind, func(t *testing.T) {
			if kind != "file" && runtime.GOOS == "windows" {
				t.Skip("no directory sync")
			}
			s := createTestStore(t, privateTestDir(t), f.policyPub)
			parent := filepath.Dir(s.checkpointPath)
			var restore func()
			switch kind {
			case "file":
				restore = fsutil.InjectFileSyncFailure(parent, failure)
			case "directory":
				restore = fsutil.InjectDirSyncFailure(parent, failure)
			default:
				restore = fsutil.InjectDirSyncFailure(s.dir, failure)
			}
			_, err := s.Install(raw, f.policyPub)
			_, retryErr := s.Install(raw, f.policyPub)
			_, openErr := OpenStore(s.dir, s.checkpointPath, testStoreKey(), f.policyPub)
			restore()
			requireError(t, err, failure)
			requireError(t, retryErr, failure)
			requireError(t, openErr, failure)
			p, err := s.Install(raw, f.policyPub)
			requireError(t, err, nil)
			if p.Seq != 1 {
				t.Fatal("retry lost policy")
			}
			checkPoint(t, s, 1, digestOf(t, raw, f.policyPub))
		})
	}
}

func TestGenesisCleanupAndModes(t *testing.T) {
	f := newFixture(t)
	if runtime.GOOS == "windows" {
		t.Skip("Unix modes and directory sync")
	}
	dir, parent := privateTestDir(t), privateTestDir(t)
	path := filepath.Join(parent, "checkpoint")
	realParent, symErr := filepath.EvalSymlinks(parent)
	if symErr != nil {
		t.Fatal(symErr)
	}
	failure := errors.New("sync failed")
	restore := fsutil.InjectDirSyncFailure(realParent, failure)
	_, err := CreateStore(dir, path, testStoreKey(), f.policyPub)
	restore()
	requireError(t, err, failure)
	_, err = os.Stat(path)
	requireError(t, err, os.ErrNotExist)
	s, err := CreateStore(dir, path, testStoreKey(), f.policyPub)
	requireError(t, err, nil)

	// Reproduce a crash after linking genesis but before cleanup.
	genesis := readBytes(t, path)
	requireError(t, os.Remove(path), nil)
	t.Run("visible genesis requires parent sync", func(t *testing.T) {
		restore := fsutil.InjectDirSyncFailure(realParent, failure)
		defer restore()
		_, err := fsutil.CreateFileExclusive(s.checkpointPath, genesis, 0600)
		requireError(t, err, failure)
		_, err = OpenStore(dir, path, testStoreKey(), f.policyPub)
		requireError(t, err, failure)
	})
	s, err = OpenStore(dir, path, testStoreKey(), f.policyPub)
	requireError(t, err, nil)
	checkPoint(t, s, 0, genesisDigest)

	_, err = s.Install(f.signed(t), f.policyPub)
	requireError(t, err, nil)
	for name, mode := range map[string]os.FileMode{dir: 0700, parent: 0700, path: 0600, s.policyPath(1): 0600} {
		fi, err := os.Stat(name)
		requireError(t, err, nil)
		if fi.Mode().Perm() != mode {
			t.Fatalf("mode of %s: %v", name, fi.Mode())
		}
		requireError(t, os.Chmod(name, mode|0044), nil)
		_, err = OpenStore(dir, path, testStoreKey(), f.policyPub)
		requireError(t, err, ErrInvalid)
		requireError(t, os.Chmod(name, mode), nil)
	}
}

func TestConcurrentCheckpoint(t *testing.T) {
	f := newFixture(t)
	s := createTestStore(t, privateTestDir(t), f.policyPub)
	for i, raw := range chain(t, f, 4) {
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := s.Install(raw, f.policyPub); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		checkPoint(t, s, int64(i+1), digestOf(t, raw, f.policyPub))
	}
	seqs, err := s.History()
	if err != nil || len(seqs) != 4 {
		t.Fatalf("history %v: %v", seqs, err)
	}
}

func privateTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	requireError(t, os.Chmod(dir, 0700), nil)
	return dir
}

func TestStaleAfterFailedPublication(t *testing.T) {
	f := newFixture(t)
	s := createTestStore(t, privateTestDir(t), f.policyPub)
	raws := chain(t, f, 2)
	failure := errors.New("checkpoint file sync failed")
	restore := fsutil.InjectFileSyncFailure(filepath.Dir(s.checkpointPath), failure)
	_, err := s.Install(raws[0], f.policyPub)
	restore()
	requireError(t, err, failure)
	// Another handle recovered the suffix before the first handle retried.
	other, err := OpenStore(s.dir, s.checkpointPath, testStoreKey(), f.policyPub)
	requireError(t, err, nil)
	_, err = s.Install(raws[1], f.policyPub)
	requireError(t, err, ErrCheckpoint)
	checkPoint(t, other, 1, digestOf(t, raws[0], f.policyPub))
}

func TestStoreAuthenticatesHistoryBeforeRecovery(t *testing.T) {
	f := newFixture(t)
	docs := chain(t, f, 4)
	for _, n := range []int{0, 2} {
		t.Run(fmt.Sprintf("checkpoint-%d", n), func(t *testing.T) {
			s := createTestStore(t, privateTestDir(t), f.policyPub)
			for _, raw := range docs[:n] {
				_, err := s.Install(raw, f.policyPub)
				requireError(t, err, nil)
			}
			before := readBytes(t, s.checkpointPath)
			p, err := Parse(docs[0])
			requireError(t, err, nil)
			sig, err := base64.StdEncoding.DecodeString(p.Sig)
			requireError(t, err, nil)
			sig[0] ^= 1
			bad := bytes.Replace(docs[0], []byte(p.Sig), []byte(base64.StdEncoding.EncodeToString(sig)), 1)
			_, err = Parse(bad)
			requireError(t, err, nil)
			putBytes(t, s.policyPath(1), bad)
			_, err = s.Install(docs[n], f.policyPub)
			requireError(t, err, ErrCorrupt)
			if n > 0 {
				_, err = os.Stat(s.policyPath(3))
				requireError(t, err, os.ErrNotExist)
				// Simulate a valid suffix left by an interrupted install.
				putBytes(t, s.policyPath(3), docs[2])
			}
			_, err = OpenStore(s.dir, s.checkpointPath, testStoreKey(), f.policyPub)
			requireError(t, err, ErrCorrupt)
			if !bytes.Equal(before, readBytes(t, s.checkpointPath)) {
				t.Fatal("checkpoint changed after signature corruption")
			}
			if n > 0 && !bytes.Equal(docs[2], readBytes(t, s.policyPath(3))) {
				t.Fatal("recovery modified suffix")
			}
		})
	}
}

func TestStorePinsPolicyKey(t *testing.T) {
	f, other := newFixture(t), newFixture(t)
	dir, path := privateTestDir(t), filepath.Join(privateTestDir(t), "cp")
	for _, bad := range []ed25519.PublicKey{nil, make([]byte, 33)} {
		_, err := CreateStore(dir, path, testStoreKey(), bad)
		requireError(t, err, ErrInvalid)
		_, err = OpenStore(dir, path, testStoreKey(), bad)
		requireError(t, err, ErrInvalid)
	}
	pub := bytes.Clone(f.policyPub)
	s, err := CreateStore(dir, path, testStoreKey(), pub)
	requireError(t, err, nil)
	clear(pub)
	_, err = s.Install(other.signed(t), other.policyPub)
	requireError(t, err, ErrInvalid)
	_, err = s.Install(f.signed(t), f.policyPub)
	requireError(t, err, nil)
	_, err = OpenStore(dir, path, testStoreKey(), other.policyPub)
	requireError(t, err, ErrCorrupt)
}

func TestCheckpointLocation(t *testing.T) {
	root := privateTestDir(t)
	dir := filepath.Join(root, "store")
	pub, _ := newKey(t)
	reject := func(d, path string) {
		t.Helper()
		_, err := CreateStore(d, path, testStoreKey(), pub)
		requireError(t, err, ErrInvalid)
		_, err = OpenStore(d, path, testStoreKey(), pub)
		requireError(t, err, ErrInvalid)
	}
	reject(dir, filepath.Join(dir, ".protected", "cp"))
	reject(dir, dir)
	_, err := CreateStore(dir, filepath.Join(root, "store-backup", "cp"), testStoreKey(), pub)
	requireError(t, err, nil)
	t.Run("aliases", func(t *testing.T) {
		alias := filepath.Join(root, "alias")
		if err := os.Symlink(dir, alias); err != nil {
			t.Skip(err)
		}
		reject(dir, filepath.Join(alias, "cp"))
		reject(alias, filepath.Join(dir, "missing", "cp"))
		nested := filepath.Join(dir, ".protected")
		requireError(t, os.Mkdir(nested, 0700), nil)
		link := filepath.Join(root, "link")
		requireError(t, os.Symlink(nested, link), nil)
		reject(dir, filepath.Join(link, "cp"))
		reject(dir, filepath.Join(link, "missing", "cp"))
		leaf := filepath.Join(root, "leaf")
		requireError(t, os.Symlink(filepath.Join(dir, "absent"), leaf), nil)
		reject(dir, leaf)
	})
}

func TestCreateStoreRetriesDirectorySync(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory sync unsupported")
	}
	for _, name := range []string{"policy", "checkpoint"} {
		t.Run(name, func(t *testing.T) {
			root := privateTestDir(t)
			dir := filepath.Join(root, "policies")
			if name == "checkpoint" {
				dir = privateTestDir(t)
			}
			path := filepath.Join(root, "protected", "cp")
			pub, _ := newKey(t)
			realRoot, symErr := filepath.EvalSymlinks(root)
			if symErr != nil {
				t.Fatal(symErr)
			}
			failure := errors.New("parent sync failed")
			func() {
				restore := fsutil.InjectDirSyncFailure(realRoot, failure)
				defer restore()
				// Even after mkdir succeeds, retry must still sync the parent.
				for range 2 {
					_, err := CreateStore(dir, path, testStoreKey(), pub)
					requireError(t, err, failure)
					_, err = OpenStore(dir, path, testStoreKey(), pub)
					requireError(t, err, ErrMissing)
				}
			}()
			_, err := CreateStore(dir, path, testStoreKey(), pub)
			requireError(t, err, nil)
			s, err := OpenStore(dir, path, testStoreKey(), pub)
			requireError(t, err, nil)
			checkPoint(t, s, 0, genesisDigest)
		})
	}
}

func TestCheckpointCaseAlias(t *testing.T) {
	root := privateTestDir(t)
	probe := filepath.Join(root, "Probe")
	requireError(t, os.Mkdir(probe, 0700), nil)
	mixed, err := os.Stat(probe)
	requireError(t, err, nil)
	lower, err := os.Stat(filepath.Join(root, "probe"))
	dir := filepath.Join(root, "Store")
	path := filepath.Join(root, "store", ".protected", "cp")
	pub, _ := newKey(t)
	if os.IsNotExist(err) || (err == nil && !os.SameFile(mixed, lower)) {
		t.Run("distinct siblings", func(t *testing.T) {
			_, err := CreateStore(dir, path, testStoreKey(), pub)
			requireError(t, err, nil)
			_, err = OpenStore(dir, path, testStoreKey(), pub)
			requireError(t, err, nil)
		})
		t.Skip("case-sensitive filesystem accepts distinct siblings")
	}
	requireError(t, err, nil)
	_, err = CreateStore(dir, path, testStoreKey(), pub)
	requireError(t, err, ErrInvalid)
	_, err = os.Stat(path)
	requireError(t, err, os.ErrNotExist)
	// Supply a valid genesis so opening would otherwise succeed.
	s := createTestStore(t, dir, pub)
	requireError(t, os.MkdirAll(filepath.Dir(path), 0700), nil)
	putBytes(t, path, readBytes(t, s.checkpointPath))
	_, err = OpenStore(dir, path, testStoreKey(), pub)
	requireError(t, err, ErrInvalid)
}

func TestGenesisPreLinkFailurePreservesExistingCheckpoint(t *testing.T) {
	pub, _ := newKey(t)
	s := createTestStore(t, privateTestDir(t), pub)
	failure := errors.New("stage sync failed")
	restore := fsutil.InjectFileSyncFailure(filepath.Dir(s.checkpointPath), failure)
	defer restore()
	requireError(t, s.publish(s.accepted, true), failure)
	checkPoint(t, s, 0, genesisDigest)
}

func TestCheckpointParentRelocated(t *testing.T) {
	root := privateTestDir(t)
	dir := filepath.Join(root, "Store")
	parent := filepath.Join(root, "protected")
	path := filepath.Join(parent, "cp")
	f := newFixture(t)
	raws := chain(t, f, 2)
	s, err := CreateStore(dir, path, testStoreKey(), f.policyPub)
	requireError(t, err, nil)
	_, err = s.Install(raws[0], f.policyPub)
	requireError(t, err, nil)
	before := readBytes(t, path)
	moved := filepath.Join(dir, ".protected")
	requireError(t, os.Rename(parent, moved), nil)
	if err := os.Symlink(moved, parent); err != nil {
		t.Skip(err)
	}
	_, err = s.Install(raws[1], f.policyPub)
	requireError(t, err, ErrInvalid)
	_, err = os.Lstat(s.policyPath(2))
	requireError(t, err, os.ErrNotExist)
	requireError(t, s.publish(s.accepted, false), ErrInvalid)
	requireError(t, s.syncCheckpointDir(), ErrInvalid)
	_, err = OpenStore(dir, path, testStoreKey(), f.policyPub)
	requireError(t, err, ErrInvalid)
	// The rename carried the original checkpoint along with the directory.
	cp := filepath.Join(moved, "cp")
	if !bytes.Equal(before, readBytes(t, cp)) {
		t.Fatal("relocated checkpoint changed")
	}
	requireError(t, os.Remove(cp), nil)
	requireError(t, s.publish(s.accepted, false), ErrInvalid)
	_, err = os.Lstat(cp)
	requireError(t, err, os.ErrNotExist)
}
