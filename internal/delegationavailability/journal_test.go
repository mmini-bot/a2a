package delegationavailability

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

var instant = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	return string(b)
}

func put(t *testing.T, path, data string) {
	t.Helper()
	must(t, os.WriteFile(path, []byte(data), 0600))
}

func freshStore(t *testing.T) *Store {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	s, err := CreateStore(filepath.Join(root, "state"), filepath.Join(root, "protected", "head"), ed25519.NewKeyFromSeed(make([]byte, 32)))
	must(t, err)
	t.Cleanup(func() { must(t, s.Close()) })
	return s
}

func reopen(t *testing.T, s *Store, want error) *Store {
	t.Helper()
	other, err := OpenStore(s.dir, s.checkpointPath, ed25519.NewKeyFromSeed(make([]byte, 32)))
	if other != nil {
		t.Cleanup(func() { must(t, other.Close()) })
	}
	wantErr(t, err, want)
	return other
}

func mark(t *testing.T, s *Store, want uint64) {
	t.Helper()
	n, err := s.HighWater("domain", "issuer")
	must(t, err)
	if n != want {
		t.Fatalf("high water %d, want %d", n, want)
	}
}

func TestJournal(t *testing.T) {
	s := freshStore(t)
	mark(t, s, 0)
	stale := reopen(t, s, nil)
	for _, d := range []string{"", "a b", "x\u00a0", "\xff", "\x01", strings.Repeat("d", 129)} {
		_, err := s.HighWater(d, "issuer")
		wantErr(t, err, ErrInvalid)
		wantErr(t, s.Advance(d, "issuer", 1, instant), ErrInvalid)
	}
	wantErr(t, s.Advance("domain", "", 1, instant), ErrInvalid)
	wantErr(t, s.Advance("domain", "issuer", 1<<53, instant), ErrInvalid)
	wantErr(t, s.Advance("domain", "issuer", 1, time.Time{}), ErrInvalid)
	for _, n := range []uint64{0, 1, 1, 1<<53 - 1} {
		must(t, s.Advance("domain", "issuer", n, instant))
	}
	wantErr(t, s.Advance("domain", "issuer", 1, instant), ErrStaleSequence)
	must(t, s.Advance("other", "issuer", 2, instant))
	must(t, s.Advance("domain", "other", 3, instant))
	if s.seq != 4 {
		t.Fatal(s.seq)
	}
	wantErr(t, stale.Advance("domain", "issuer", 5, instant), ErrCorrupt)
	must(t, s.Close())
	mark(t, reopen(t, s, nil), 1<<53-1)
}

func TestConcurrent(t *testing.T) {
	s := freshStore(t)
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.Advance("domain", "issuer", uint64(i+1), instant); err != nil && !errors.Is(err, ErrStaleSequence) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	mark(t, s, 20)
	mark(t, reopen(t, s, nil), 20)
}

func TestStrictReplay(t *testing.T) {
	s := freshStore(t)
	path := s.file.Name()
	must(t, s.Close())
	const line = `{"seq":1,"domain":"domain","issuer":"issuer","revocation_sequence":2,"recorded_at":"2026-12-20T10:00:00.000Z"}` + "\n"
	for _, pair := range [][2]string{
		{`"seq":1`, `"seq":2`}, {`"seq":1`, `"seq":1,"seq":1`}, {`"seq":1`, `"seq":1,"x":0`}, {"domain", "Domain"}, {`"domain":"domain"`, `"domain":null`}, {`"issuer":"issuer"`, `"issuer":""`}, {".000Z", "Z"}, {":2", ":9007199254740992"}, {":2", ":-1"}, {":2", ":null"}, {"\n", ""}, {"{", strings.Repeat(" ", 8192) + "{"}, {"{", "!"},
	} {
		put(t, path, strings.Replace(line, pair[0], pair[1], 1))
		reopen(t, s, ErrCorrupt)
	}
	for _, n := range []string{"1", "2"} {
		second := strings.Replace(line, "sequence\":2", "sequence\":"+n, 1)
		put(t, path, line+strings.Replace(second, ":1,", ":2,", 1))
		reopen(t, s, ErrCorrupt)
	}
	put(t, path, strings.Replace(line, ":2", ":0", 1))
	reopen(t, s, ErrCorrupt)
}

func TestCheckpointRecovery(t *testing.T) {
	s := freshStore(t)
	path := s.file.Name()
	cp := s.checkpointPath
	genesis := read(t, cp)
	must(t, s.Advance("domain", "issuer", 5, instant))
	head, line := read(t, cp), read(t, path)
	put(t, path, strings.Replace(line, ":5", ":6", 1))
	_, err := s.HighWater("domain", "issuer")
	wantErr(t, err, ErrCorrupt)
	must(t, s.Close())
	reopen(t, s, ErrCorrupt)
	put(t, path, "")
	reopen(t, s, ErrStorageRollback)
	put(t, path, line)
	for _, bad := range []string{"{}", strings.Replace(head, "seq", "Seq", 1), strings.Replace(head, "{", `{"v":1,`, 1), strings.Replace(head, "{", `{"extra":1,`, 1), strings.Replace(head, `"v":1`, `"v":null`, 1), strings.Replace(head, `"seq":1`, `"seq":2`, 1), strings.Repeat(" ", 4096) + head} {
		put(t, cp, bad)
		reopen(t, s, ErrCheckpoint)
	}
	put(t, cp, genesis)
	failure := errors.New("sync")
	func() { defer fsutil.InjectFileSyncFailure(s.dir, failure)(); reopen(t, s, failure) }()
	if read(t, cp) != genesis {
		t.Fatal("published before journal sync")
	}
	recovered := reopen(t, s, nil)
	mark(t, recovered, 5)
	must(t, recovered.Close())
	if read(t, cp) != head {
		t.Fatal("checkpoint not repaired")
	}
	if runtime.GOOS != "windows" {
		func() { defer fsutil.InjectDirSyncFailure(filepath.Dir(cp), failure)(); reopen(t, s, failure) }()
	}
	for _, p := range []string{cp, path} {
		data := read(t, p)
		must(t, os.Remove(p))
		reopen(t, s, ErrMissing)
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatal(err)
		}
		put(t, p, data)
	}
}

func TestLocations(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "state")
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	for _, parent := range []string{root, dir, filepath.Join(dir, "nested"), filepath.Join(root, "STATE", "nested")} {
		_, err := CreateStore(dir, filepath.Join(parent, "head"), key)
		wantErr(t, err, ErrInvalid)
	}
	must(t, os.Mkdir(dir, 0700))
	alias := filepath.Join(root, "alias")
	if os.Symlink(dir, alias) == nil {
		_, err := CreateStore(dir, filepath.Join(alias, "nested", "head"), key)
		wantErr(t, err, ErrInvalid)
	}
	if runtime.GOOS == "windows" {
		return
	}
	s := freshStore(t)
	for _, p := range []string{s.dir, s.lockPath, s.file.Name(), s.checkpointPath, filepath.Dir(s.checkpointPath)} {
		fi, err := os.Stat(p)
		must(t, err)
		must(t, os.Chmod(p, fi.Mode().Perm()|0040))
		reopen(t, s, ErrInvalid)
		must(t, os.Chmod(p, fi.Mode().Perm()))
	}
}

func TestSyncFailures(t *testing.T) {
	s := freshStore(t)
	failure := errors.New("sync failed")
	func() {
		defer fsutil.InjectFileSyncFailure(s.dir, failure)()
		wantErr(t, s.Advance("domain", "issuer", 1, instant), failure)
	}()
	if s.seq != 0 || read(t, s.file.Name()) != "" {
		t.Fatal("failed append published")
	}
	must(t, s.Close())
	s = reopen(t, s, nil)
	mark(t, s, 0)
	if runtime.GOOS == "windows" {
		return
	}
	func() {
		defer fsutil.InjectDirSyncFailure(filepath.Dir(s.checkpointPath), failure)()
		wantErr(t, s.Advance("domain", "issuer", 1, instant), failure)
	}()
	must(t, s.Advance("domain", "issuer", 1, instant))
	if s.seq != 1 || s.pending {
		t.Fatal("retry failed")
	}
}

func TestStaleCheckpointAndReplacedJournal(t *testing.T) {
	s := freshStore(t)
	cp := s.checkpointPath
	genesis := read(t, cp)
	must(t, s.Advance("domain", "issuer", 9, instant))
	head := read(t, cp)
	put(t, cp, genesis)
	_, err := s.HighWater("domain", "issuer")
	wantErr(t, err, ErrCheckpoint)
	put(t, cp, head)
	if runtime.GOOS == "windows" {
		return
	}
	path := s.file.Name()
	data := read(t, path)
	must(t, os.Rename(path, path+".old"))
	put(t, path, data)
	wantErr(t, s.Advance("domain", "issuer", 10, instant), ErrCorrupt)
}

func TestCreateAndOpen(t *testing.T) {
	s := freshStore(t)
	_, err := CreateStore(s.dir, s.checkpointPath, s.priv)
	wantErr(t, err, os.ErrExist)
	_, err = OpenStore(s.dir, s.checkpointPath, nil)
	wantErr(t, err, ErrInvalid)
	_, err = OpenStore(s.dir, s.checkpointPath, statusKey)
	wantErr(t, err, ErrCheckpoint)
	root := t.TempDir()
	dir := filepath.Join(root, "absent")
	_, err = OpenStore(dir, s.checkpointPath, s.priv)
	wantErr(t, err, ErrMissing)
	if _, err = os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestZeroTimestampReplayRejected(t *testing.T) {
	s := freshStore(t)
	dir, cp := s.dir, s.checkpointPath
	must(t, s.Close())
	before := read(t, cp)
	line := `{"seq":1,"domain":"domain","issuer":"issuer","revocation_sequence":1,"recorded_at":"0001-01-01T00:00:00.000Z"}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "revocation.journal"), []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := OpenStore(dir, cp, ed25519.NewKeyFromSeed(make([]byte, 32)))
	wantErr(t, err, ErrCorrupt)
	if read(t, cp) != before {
		t.Fatal("rejected replay changed checkpoint")
	}
}

func TestAdvanceSubMillisecondZeroRejected(t *testing.T) {
	s := freshStore(t)
	journal, cp := s.file.Name(), s.checkpointPath
	beforeJournal, beforeCP := read(t, journal), read(t, cp)
	if err := s.Advance("domain", "issuer", 1, time.Time{}.Add(time.Nanosecond)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Advance = %v", err)
	}
	if read(t, journal) != beforeJournal || read(t, cp) != beforeCP {
		t.Fatal("rejected Advance changed storage")
	}
	mark(t, s, 0)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	other, err := OpenStore(s.dir, s.checkpointPath, ed25519.NewKeyFromSeed(make([]byte, 32)))
	must(t, err)
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
}
