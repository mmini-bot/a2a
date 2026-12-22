package delegationissuance

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/ids"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	must(t, err)
	return string(raw)
}

func put(t *testing.T, path, raw string) {
	t.Helper()
	must(t, os.WriteFile(path, []byte(raw), 0600))
}

func reopen(t *testing.T, s *Store, want error) *Store {
	t.Helper()
	next, err := OpenStore(s.dir, s.checkpointPath, s.priv)
	if next != nil {
		t.Cleanup(func() { must(t, next.Close()) })
	}
	if !errors.Is(err, want) {
		t.Fatalf("open: got %v, want %v", err, want)
	}
	return next
}

func TestInitialization(t *testing.T) {
	s := createTestIssuance(t)
	journal := s.file.Name()
	must(t, s.Close())
	root := t.TempDir()
	absent := filepath.Join(root, "missing")
	if _, err := OpenStore(absent, s.checkpointPath, s.priv); !errors.Is(err, ErrMissing) {
		t.Fatal(err)
	}
	if _, err := os.Stat(absent); !os.IsNotExist(err) {
		t.Fatal("created missing directory")
	}
	for _, path := range []string{journal, s.checkpointPath} {
		must(t, os.Rename(path, path+".save"))
		must(t, os.Remove(s.lockPath))
		reopen(t, s, ErrMissing)
		for _, p := range []string{path, s.lockPath} {
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Fatalf("created %s", p)
			}
		}
		if _, err := CreateStore(s.dir, s.checkpointPath, s.priv); !errors.Is(err, os.ErrExist) {
			t.Fatalf("existing storage: %v", err)
		}
		must(t, os.Rename(path+".save", path))
		reopen(t, s, nil)
	}
	broken := bytes.Clone(s.priv)
	broken[63] ^= 1
	for _, key := range []ed25519.PrivateKey{nil, s.priv[:32], broken} {
		if _, err := CreateStore(s.dir, s.checkpointPath, key); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
	}
	_, other, err := ed25519.GenerateKey(nil)
	must(t, err)
	if _, err := OpenStore(s.dir, s.checkpointPath, other); !errors.Is(err, ErrCheckpoint) {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{s.dir, filepath.Dir(s.checkpointPath), journal, s.checkpointPath, s.lockPath} {
			info, err := os.Stat(path)
			must(t, err)
			want := os.FileMode(0600)
			if info.IsDir() {
				want = 0700
			}
			if info.Mode().Perm() != want {
				t.Fatal(info)
			}
			must(t, os.Chmod(path, want|0044))
			reopen(t, s, ErrInvalid)
			must(t, os.Chmod(path, want))
		}
	}
}

func TestContainment(t *testing.T) {
	s := createTestIssuance(t)
	root := filepath.Dir(s.dir)
	reject := func(dir string) {
		if _, err := CreateStore(s.dir, filepath.Join(dir, "cp"), s.priv); !errors.Is(err, ErrInvalid) {
			t.Fatalf("location %s: %v", dir, err)
		}
	}
	reject(s.dir)
	reject(filepath.Join(s.dir, "nested"))
	alias := filepath.Join(root, "STORE")
	if _, err := os.Stat(alias); err == nil {
		reject(filepath.Join(alias, "nested"))
	}
	link := filepath.Join(root, "alias")
	if err := os.Symlink(s.dir, link); err != nil {
		t.Skip(err)
	}
	reject(filepath.Join(link, "nested"))
	parent := filepath.Dir(s.checkpointPath)
	moved := filepath.Join(s.dir, "moved")
	must(t, os.Rename(parent, moved))
	must(t, os.Symlink(moved, parent))
	if err := s.RecordChallenge(newChallenge(t, ids.UUIDv7())); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if read(t, s.file.Name()) != "" {
		t.Fatal("appended after relocation")
	}
	reopen(t, s, ErrInvalid)
}

func TestRecovery(t *testing.T) {
	s, ch, req := issueFixture(t)
	journal := s.file.Name()
	prefix := read(t, journal)
	old := read(t, s.checkpointPath)
	rec, _, err := Issue(s, req, at(t, ch.IssuedAt))
	must(t, err)
	full := read(t, journal)
	must(t, s.Close())
	if _, err := s.LookupIssuance(ch.RequestID); err == nil {
		t.Fatal("closed lookup")
	}
	put(t, journal, prefix)
	reopen(t, s, ErrStorageRollback)
	if read(t, journal) != prefix {
		t.Fatal("rollback evidence changed")
	}
	put(t, s.checkpointPath, old)
	put(t, journal, strings.Replace(full, "example.test", "example.best", 1))
	reopen(t, s, ErrCorrupt)
	put(t, journal, full)
	failure := errors.New("sync")
	restore := fsutil.InjectFileSyncFailure(s.dir, failure)
	func() { defer restore(); reopen(t, s, failure) }()
	if read(t, s.checkpointPath) != old {
		t.Fatal("premature checkpoint")
	}
	healed := reopen(t, s, nil)
	got, err := healed.LookupIssuance(ch.RequestID)
	must(t, err)
	if got == nil || *got != *rec || healed.accepted.Seq != 3 || healed.accepted.Digest != fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(full))) {
		t.Fatal("incorrect recovery")
	}
	if runtime.GOOS != "windows" {
		defer fsutil.InjectDirSyncFailure(filepath.Dir(s.checkpointPath), failure)()
		reopen(t, s, failure)
	}
}

func TestStrictReplay(t *testing.T) {
	s, ch, req := issueFixture(t)
	_, _, err := Issue(s, req, at(t, ch.IssuedAt))
	must(t, err)
	lines := strings.Split(strings.TrimSuffix(read(t, s.file.Name()), "\n"), "\n")
	base := createTestIssuance(t)
	journal := base.file.Name()
	must(t, base.Close())
	reject := func(raw string) { t.Helper(); put(t, journal, raw); reopen(t, base, ErrCorrupt) }
	prefix := ""
	for i, line := range lines {
		seq := fmt.Sprintf(`"seq":%d`, i+1)
		if i > 0 {
			reject(prefix + strings.Replace(line, ch.RequestID, ids.UUIDv7(), 1) + "\n")
		}
		for _, bad := range []string{
			strings.Replace(line, seq+",", "", 1),
			strings.Replace(line, seq, `"extra":1,`+seq, 1),
			strings.Replace(line, seq, `"seq":null`, 1),
			strings.Replace(line, seq, seq+","+seq, 1),
			strings.Replace(line, "seq", "Seq", 1),
			line + "{}",
			line + strings.Repeat(" ", maxLine),
			strings.Replace(line, seq, `"seq":18446744073709551616`, 1),
			strings.Replace(line, seq, `"seq":0`, 1),
			strings.Replace(line, ch.IssuedAt, "2026-12-20T10:00:00,000Z", 1),
		} {
			reject(prefix + bad + "\n")
		}
		reject(prefix + line + "\n" + strings.Replace(line, seq, fmt.Sprintf(`"seq":%d`, i+2), 1) + "\n")
		prefix += line + "\n"
	}
	for _, bad := range []string{
		strings.Replace(lines[1], `"seq":2`, `"seq":1`, 1),
		lines[0] + "\n" + strings.Replace(lines[2], `"seq":3`, `"seq":2`, 1),
		strings.Replace(lines[0], "domain", "Domain", 1),
		strings.Replace(lines[0], `"domain":"example.test",`, "", 1),
		strings.Replace(lines[0], `"example.test"`, "null", 1),
		strings.Replace(lines[0], `"domain"`, `"domain":"x","domain"`, 1),
		lines[0] + "\n" + strings.Replace(lines[1], ch.IssuedAt, ch.NotAfter, 1),
		lines[0] + "\n" + lines[1] + "\n" + strings.Replace(lines[2], ch.ActionDigest, ch.RequestDigest, 1),
	} {
		reject(bad + "\n")
	}
	reject(lines[0])
}

func TestCheckpointTamper(t *testing.T) {
	s := createTestIssuance(t)
	must(t, s.Close())
	raw := read(t, s.checkpointPath)
	for _, bad := range []string{raw + "{}", raw + strings.Repeat(" ", 4096), strings.Replace(raw, "key_id", "Key_id", 1), strings.Replace(raw, `"v":1`, `"v":1,"v":1`, 1), strings.Replace(raw, `"v":1`, `"v":1,"extra":1`, 1)} {
		put(t, s.checkpointPath, bad)
		reopen(t, s, ErrCheckpoint)
	}
	for key, value := range map[string]any{"v": 2, "seq": 1, "digest": "sha256:" + strings.Repeat("1", 64), "key_id": "other", "sig": strings.Repeat("A", 86) + "=="} {
		var obj map[string]any
		must(t, json.Unmarshal([]byte(raw), &obj))
		for _, v := range []any{value, nil} {
			obj[key] = v
			b, err := json.Marshal(obj)
			must(t, err)
			put(t, s.checkpointPath, string(b))
			reopen(t, s, ErrCheckpoint)
		}
		delete(obj, key)
		b, err := json.Marshal(obj)
		must(t, err)
		put(t, s.checkpointPath, string(b))
		reopen(t, s, ErrCheckpoint)
	}
}

func TestCommitFailures(t *testing.T) {
	for _, afterRename := range []bool{false, true} {
		if afterRename && runtime.GOOS == "windows" {
			continue
		}
		s := createTestIssuance(t)
		ch := newChallenge(t, ids.UUIDv7())
		now := at(t, ch.IssuedAt)
		failure := errors.New("sync")
		inject := fsutil.InjectFileSyncFailure
		if afterRename {
			inject = fsutil.InjectDirSyncFailure
		}
		for i, op := range []func() error{
			func() error { return s.RecordChallenge(ch) },
			func() error { return s.ConsumeChallenge(ch.Challenge, ch.RequestID, now) },
			func() error {
				rec, created, err := s.RecordIssuance(ch.RequestID, ch.RequestDigest, ch.Challenge, ch.ActionDigest, now)
				if err == nil && (created || rec == nil || rec.RequestID != ch.RequestID) {
					t.Fatal("wrong retry result")
				}
				return err
			},
		} {
			before := read(t, s.file.Name())
			func() {
				defer fsutil.InjectFileSyncFailure(s.dir, failure)()
				if err := op(); !errors.Is(err, failure) {
					t.Fatal(err)
				}
			}()
			if read(t, s.file.Name()) != before || s.seq != uint64(i) || len(s.challenges)+len(s.consumed)+len(s.issuances) != i {
				t.Fatal("failed append committed")
			}
			// The injected failure also prevents syncing the truncation.
			if err := op(); !errors.Is(err, failure) {
				t.Fatalf("used store after failed cleanup: %v", err)
			}
			must(t, s.Close())
			s = reopen(t, s, nil)
			func() {
				defer inject(filepath.Dir(s.checkpointPath), failure)()
				if err := op(); !errors.Is(err, failure) {
					t.Fatal(err)
				}
			}()
			committed := read(t, s.file.Name())
			if committed == before {
				t.Fatal("missing commit")
			}
			if i == 1 {
				if err := s.ConsumeChallenge(ch.Challenge, ids.UUIDv7(), now); !errors.Is(err, ErrMismatch) {
					t.Fatal(err)
				}
			}
			must(t, op())
			cp, err := s.readCheckpoint()
			must(t, err)
			if cp.Seq != uint64(i+1) || read(t, s.file.Name()) != committed {
				t.Fatal("retry did not repair")
			}
		}
		reopen(t, s, nil)
	}
}

func TestConcurrentAndStale(t *testing.T) {
	s := createTestIssuance(t)
	stale := reopen(t, s, nil)
	ch := newChallenge(t, ids.UUIDv7())
	now := at(t, ch.IssuedAt)
	race := func(op func() error, duplicate error) {
		var wg sync.WaitGroup
		results := make(chan error, 12)
		for range cap(results) {
			wg.Add(1)
			go func() { defer wg.Done(); results <- op() }()
		}
		wg.Wait()
		close(results)
		successes := 0
		for err := range results {
			if err == nil {
				successes++
			} else if !errors.Is(err, duplicate) {
				t.Fatal(err)
			}
		}
		if successes != 1 {
			t.Fatalf("%d successes", successes)
		}
	}
	genesis := read(t, s.checkpointPath)
	race(func() error { return s.RecordChallenge(ch) }, ErrDuplicate)
	if err := stale.RecordChallenge(ch); err == nil || !strings.Contains(err.Error(), "reopen") {
		t.Fatal(err)
	}
	race(func() error { return s.ConsumeChallenge(ch.Challenge, ch.RequestID, now) }, ErrConsumed)
	retry := errors.New("retry")
	race(func() error {
		_, created, err := s.RecordIssuance(ch.RequestID, ch.RequestDigest, ch.Challenge, ch.ActionDigest, now)
		if err == nil && !created {
			return retry
		}
		return err
	}, retry)
	if reopen(t, s, nil).seq != 3 {
		t.Fatal("wrong sequence")
	}
	put(t, s.checkpointPath, genesis)
	if _, err := s.LookupIssuance(ch.RequestID); !errors.Is(err, ErrCheckpoint) {
		t.Fatal(err)
	}
}

func TestCreateRetry(t *testing.T) {
	s := createTestIssuance(t)
	failure := errors.New("sync")
	for _, visible := range []bool{false, true} {
		if visible && runtime.GOOS == "windows" {
			continue
		}
		root := t.TempDir()
		realRoot, err := filepath.EvalSymlinks(root)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(root, "dir")
		parent := filepath.Join(realRoot, "parent")
		path := filepath.Join(root, "parent", "cp")
		inject := fsutil.InjectFileSyncFailure
		if visible {
			inject = fsutil.InjectDirSyncFailure
		}
		func() {
			defer inject(parent, failure)()
			if _, err := CreateStore(dir, path, s.priv); !errors.Is(err, failure) {
				t.Fatal(err)
			}
		}()
		retry := CreateStore
		if visible {
			retry = OpenStore
		}
		next, err := retry(dir, path, s.priv)
		must(t, err)
		must(t, next.Close())
	}
}

func TestChallengeSequenceBounds(t *testing.T) {
	for _, field := range []string{"roster", "policy"} {
		t.Run(field, func(t *testing.T) {
			s := createTestIssuance(t)
			ch := newChallenge(t, ids.UUIDv7())
			seq := &ch.RosterSeq
			if field == "policy" {
				seq = &ch.PolicySeq
			}
			journal, cp := read(t, s.file.Name()), read(t, s.checkpointPath)
			*seq = 1 << 53
			if err := s.RecordChallenge(ch); !errors.Is(err, ErrInvalid) {
				t.Fatal(err)
			}
			if journal != read(t, s.file.Name()) || cp != read(t, s.checkpointPath) {
				t.Fatal("invalid sequence changed storage")
			}
			*seq = (1 << 53) - 1
			must(t, s.RecordChallenge(ch))
			must(t, s.Close())
			if reopen(t, s, nil).challenges[ch.Challenge] != challengeRecord(ch) {
				t.Fatal("sequence did not round trip")
			}
		})
	}
}

func TestRetryAfterUnrelatedCommit(t *testing.T) {
	for _, kind := range []string{"challenge", "consumed", "issuance"} {
		t.Run(kind, func(t *testing.T) {
			s := createTestIssuance(t)
			ch := newChallenge(t, ids.UUIDv7())
			now := at(t, ch.IssuedAt)
			op := func() error { return s.RecordChallenge(ch) }
			want := ErrDuplicate
			if kind != "challenge" {
				must(t, op())
				op = func() error { return s.ConsumeChallenge(ch.Challenge, ch.RequestID, now) }
				want = ErrConsumed
			}
			if kind == "issuance" {
				must(t, op())
				want = nil
				op = func() error {
					rec, created, err := s.RecordIssuance(ch.RequestID, ch.RequestDigest, ch.Challenge, ch.ActionDigest, now)
					if err == nil && (created || rec == nil || *rec != s.issuances[ch.RequestID]) {
						t.Fatal("incorrect issuance retry")
					}
					return err
				}
			}
			failure := errors.New("checkpoint sync")
			func() {
				defer fsutil.InjectFileSyncFailure(filepath.Dir(s.checkpointPath), failure)()
				for range 2 {
					if err := op(); !errors.Is(err, failure) {
						t.Fatalf("checkpoint failure: %v", err)
					}
				}
			}()
			other := newChallenge(t, ids.UUIDv7())
			other.Challenge = strings.Repeat("34", 32)
			must(t, s.RecordChallenge(other))
			journal, cp := read(t, s.file.Name()), read(t, s.checkpointPath)
			must(t, op())
			if len(s.retries) != 0 {
				t.Fatal("retry still outstanding")
			}
			if err := op(); !errors.Is(err, want) {
				t.Fatalf("second retry: got %v, want %v", err, want)
			}
			if journal != read(t, s.file.Name()) || cp != read(t, s.checkpointPath) {
				t.Fatal("retry changed storage")
			}
			must(t, s.Close())
			if reopen(t, s, nil).seq != s.seq {
				t.Fatal("unexpected replay length")
			}
		})
	}
}

func TestRollbackPartialAppend(t *testing.T) {
	s := createTestIssuance(t)
	ch := newChallenge(t, ids.UUIDv7())
	must(t, s.RecordChallenge(ch))
	journal := s.file.Name()
	before := read(t, journal)
	// WriteAt has no injection hook. Reproduce the partial tail it can leave.
	_, err := s.file.WriteAt([]byte(`{"seq":`), s.size)
	must(t, err)
	must(t, s.rollbackAppend())
	if read(t, journal) != before {
		t.Fatal("partial append survived cleanup")
	}
	must(t, s.ConsumeChallenge(ch.Challenge, ch.RequestID, at(t, ch.IssuedAt)))
	must(t, s.Close())
	reopen(t, s, nil)
}

func TestFailedTruncationRequiresReopen(t *testing.T) {
	s := createTestIssuance(t)
	journal := s.file.Name()
	must(t, s.file.Close())
	file, err := os.Open(journal)
	must(t, err)
	s.file = file
	if err := s.RecordChallenge(newChallenge(t, ids.UUIDv7())); err == nil || s.cleanupErr == nil || !errors.Is(err, s.cleanupErr) {
		t.Fatalf("missing truncation error: %v", err)
	}
	if _, err := s.LookupIssuance(ids.UUIDv7()); !errors.Is(err, s.cleanupErr) {
		t.Fatalf("lookup after failed truncation: %v", err)
	}
	must(t, s.Close())
	reopen(t, s, nil)
}
