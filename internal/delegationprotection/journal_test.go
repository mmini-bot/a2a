package delegationprotection

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

func paths(t *testing.T) (string, string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	return filepath.Join(root, "state"), filepath.Join(root, "protected", "head")
}

func fresh(t *testing.T) *Store {
	t.Helper()
	dir, cp := paths(t)
	s, err := CreateStore(dir, cp, key, signed(t, genesis()))
	must(t, err)
	t.Cleanup(func() { must(t, s.Close()) })
	return s
}

func reopen(t *testing.T, s *Store, target error) *Store {
	t.Helper()
	r, err := OpenStore(s.dir, s.checkpointPath, key)
	if r != nil {
		t.Cleanup(func() { must(t, r.Close()) })
	}
	want(t, err, target)
	return r
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	must(t, err)
	return data
}

func put(t *testing.T, path string, data []byte) { t.Helper(); must(t, os.WriteFile(path, data, 0600)) }

func checkState(t *testing.T, s *Store, state State) {
	t.Helper()
	v, err := s.Require("send.text", "msg.text", "alice", "bob")
	must(t, err)
	if v != state {
		t.Fatalf("state %s want %s", v, state)
	}
}

func TestLifecycle(t *testing.T) {
	dir, cp := paths(t)
	_, err := OpenStore(dir, cp, key)
	want(t, err, ErrMissing)
	c := genesis()
	n := next(t, c)
	_, err = CreateStore(dir, cp, key, signed(t, n))
	want(t, err, ErrInvalid)
	bad := bytes.Clone(key)
	bad[32] ^= 1
	_, err = CreateStore(dir, cp, bad, signed(t, c))
	want(t, err, ErrInvalid)
	s := fresh(t)
	_, err = CreateStore(s.dir, s.checkpointPath, key, signed(t, c))
	want(t, err, os.ErrExist)
	stale := reopen(t, s, nil)
	n.Rules = []Rule{rule(Disabled)}
	raw := signed(t, n)
	notice, err := s.Apply(raw)
	must(t, err)
	d, err := n.Digest()
	must(t, err)
	if !notice.Applied || !notice.Current || notice.Digest != d || notice.Downgrade == nil || len(notice.Downgrade.Changes) != 2 {
		t.Fatal(notice)
	}
	_, _, err = stale.Current()
	want(t, err, ErrCorrupt)
	_, err = stale.Apply(raw)
	want(t, err, ErrCorrupt)
	head, selector, err := s.Current()
	must(t, err)
	head.Rules[0].State = Observe
	v, err := selector.Resolve("send.text", "msg.text", "alice", "bob")
	must(t, err)
	if v != Disabled {
		t.Fatal(v)
	}
	checkState(t, s, Disabled)
	_, err = s.Apply(signed(t, c))
	want(t, err, ErrStaleRevision)
	n.DefaultState = Disabled
	_, err = s.Apply(signed(t, n))
	want(t, err, ErrConflict)
	n.Revision++
	_, err = s.Apply(signed(t, n))
	want(t, err, ErrSuccessor)
	must(t, s.Close())
	_, _, err = s.Current()
	want(t, err, os.ErrClosed)
	checkState(t, reopen(t, s, nil), Disabled)
}

func TestConcurrentApply(t *testing.T) {
	s := fresh(t)
	raw := signed(t, next(t, genesis()))
	var wg sync.WaitGroup
	results := make(chan bool, 12)
	for range cap(results) {
		wg.Go(func() {
			n, err := s.Apply(raw)
			if err != nil {
				t.Error(err)
				return
			}
			results <- n.Applied
		})
	}
	wg.Wait()
	close(results)
	count := 0
	for applied := range results {
		if applied {
			count++
		}
	}
	if count != 1 || bytes.Count(read(t, s.file.Name()), []byte("\n")) != 2 {
		t.Fatal(count)
	}
	checkState(t, reopen(t, s, nil), Observe)
}

func TestDamage(t *testing.T) {
	s := fresh(t)
	path, cp := s.file.Name(), s.checkpointPath
	first := read(t, path)
	_, err := s.Apply(signed(t, next(t, genesis())))
	must(t, err)
	full, checkpoint := read(t, path), read(t, cp)
	must(t, s.Close())
	put(t, path, first)
	reopen(t, s, ErrStorageRollback)
	for _, bad := range [][]byte{
		full[:len(full)-1],
		append(bytes.Clone(full), '\n'),
		append(bytes.Clone(full), first...),
		bytes.Replace(full, []byte("observe"), []byte("disable"), 1),
		bytes.Repeat([]byte("x"), MaxChangeBytes+2),
	} {
		put(t, path, bad)
		reopen(t, s, ErrCorrupt)
	}
	fork := next(t, genesis())
	fork.DefaultState = Disabled
	put(t, path, append(bytes.Clone(first), append(signed(t, fork), '\n')...))
	reopen(t, s, ErrCorrupt)
	put(t, path, full)
	for _, bad := range [][]byte{
		nil,
		bytes.Repeat([]byte("x"), maxCheckpointBytes+1),
		append(bytes.Clone(checkpoint), ' '),
		bytes.Replace(checkpoint, []byte(`"v":1`), []byte(`"v":1,"v":1`), 1),
		bytes.Replace(checkpoint, []byte(`"revision":2`), []byte(`"revision":1`), 1),
		bytes.Replace(checkpoint, []byte(`"sig":"`), []byte(`"sig":"!`), 1),
	} {
		put(t, cp, bad)
		reopen(t, s, ErrCheckpoint)
	}
	must(t, os.Remove(cp))
	reopen(t, s, ErrMissing)
	put(t, cp, checkpoint)
	must(t, os.Remove(path))
	reopen(t, s, ErrMissing)
}

var failure = errors.New("sync failure")

func TestSuffixRecovery(t *testing.T) {
	s := fresh(t)
	path, cp := s.file.Name(), s.checkpointPath
	old := read(t, cp)
	must(t, s.Close())
	put(t, path, append(read(t, path), append(signed(t, next(t, genesis())), '\n')...))
	func() { defer fsutil.InjectFileSyncFailure(s.dir, failure)(); reopen(t, s, failure) }()
	if !bytes.Equal(old, read(t, cp)) {
		t.Fatal("checkpoint advanced before sync")
	}
	checkState(t, reopen(t, s, nil), Observe)
	if bytes.Equal(old, read(t, cp)) {
		t.Fatal("lagging checkpoint")
	}
	if runtime.GOOS != "windows" {
		defer fsutil.InjectDirSyncFailure(filepath.Dir(cp), failure)()
		reopen(t, s, failure)
	}
}

func TestAppendFailure(t *testing.T) {
	s := fresh(t)
	path := s.file.Name()
	before := read(t, path)
	func() {
		defer fsutil.InjectFileSyncFailure(s.dir, failure)()
		n, err := s.Apply(signed(t, next(t, genesis())))
		want(t, err, failure)
		if n != nil || !bytes.Equal(before, read(t, path)) {
			t.Fatal("failed append committed")
		}
	}()
	must(t, s.Close())
	checkState(t, reopen(t, s, nil), RequiredFresh)
}

func TestRetryCheckpoint(t *testing.T) {
	for _, inject := range []func(string, error) func(){fsutil.InjectFileSyncFailure, fsutil.InjectDirSyncFailure} {
		s := fresh(t)
		raw := signed(t, next(t, genesis()))
		func() {
			defer inject(filepath.Dir(s.checkpointPath), failure)()
			n, err := s.Apply(raw)
			want(t, err, failure)
			if n == nil || !n.Applied || n.Downgrade == nil {
				t.Fatal(n)
			}
		}()
		before := read(t, s.file.Name())
		n, err := s.Apply(raw)
		must(t, err)
		if n.Applied || !n.Current || n.Downgrade == nil || s.pending || !bytes.Equal(before, read(t, s.file.Name())) {
			t.Fatal(n)
		}
		checkState(t, reopen(t, s, nil), Observe)
		if runtime.GOOS == "windows" {
			break
		}
	}
}

func TestLocations(t *testing.T) {
	dir, _ := paths(t)
	root := filepath.Dir(dir)
	for _, cp := range []string{filepath.Join(dir, "head"), filepath.Join(dir, "sub", "head"), filepath.Join(root, "head"), filepath.Join(root, "STATE", "head")} {
		if _, err := CreateStore(dir, cp, key, signed(t, genesis())); err == nil {
			t.Fatal(cp)
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	must(t, os.Mkdir(dir, 0700))
	alias := filepath.Join(root, "alias")
	must(t, os.Symlink(dir, alias))
	_, err := CreateStore(dir, filepath.Join(alias, "head"), key, signed(t, genesis()))
	want(t, err, ErrCheckpoint)
	s := fresh(t)
	for _, path := range []string{s.dir, filepath.Dir(s.checkpointPath), s.file.Name(), s.checkpointPath, s.lockPath} {
		fi, err := os.Stat(path)
		must(t, err)
		perm := os.FileMode(0600)
		if fi.IsDir() {
			perm = 0700
		}
		if fi.Mode().Perm() != perm {
			t.Fatal(path)
		}
		must(t, os.Chmod(path, perm|0044))
		reopen(t, s, ErrInvalid)
		must(t, os.Chmod(path, perm))
	}
	must(t, os.Remove(s.checkpointPath))
	must(t, os.Symlink(s.file.Name(), s.checkpointPath))
	reopen(t, s, ErrCheckpoint)
}

func TestReplacedPaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires symlinks and renaming open files")
	}
	for _, which := range []string{"lock", "journal", "parent", "alias"} {
		t.Run(which, func(t *testing.T) {
			dir, cp := paths(t)
			must(t, os.Mkdir(dir, 0700))
			alias := dir + "-link"
			must(t, os.Symlink(dir, alias))
			s, err := CreateStore(alias, cp, key, signed(t, genesis()))
			must(t, err)
			defer s.Close()
			switch which {
			case "lock", "journal":
				path := s.lockPath
				if which == "journal" {
					path = s.file.Name()
				}
				must(t, os.Rename(path, path+".saved"))
				put(t, path, read(t, path+".saved"))
			case "parent":
				parent := filepath.Dir(cp)
				must(t, os.Rename(parent, parent+".saved"))
				must(t, os.Mkdir(parent, 0700))
				put(t, cp, read(t, filepath.Join(parent+".saved", "head")))
			case "alias":
				must(t, os.Remove(alias))
				must(t, os.Symlink(filepath.Dir(cp), alias))
			}
			_, _, err = s.Current()
			want(t, err, ErrInvalid)
		})
	}
}

func TestSameSizeEdit(t *testing.T) {
	s := fresh(t)
	path := s.file.Name()
	data := read(t, path)
	data[len(data)/2] ^= 1
	put(t, path, data)
	_, err := s.Apply(signed(t, next(t, genesis())))
	want(t, err, ErrCorrupt)
}

func TestIndependentHandles(t *testing.T) {
	a := fresh(t)
	b := reopen(t, a, nil)
	raw := signed(t, next(t, genesis()))
	results := make(chan error, 2)
	for _, s := range []*Store{a, b} {
		go func() { _, err := s.Apply(raw); results <- err }()
	}
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	must(t, first)
	want(t, second, ErrCorrupt)
	checkState(t, reopen(t, a, nil), Observe)
}

func TestRetryDowngradeSurvivesReopen(t *testing.T) {
	s := fresh(t)
	raw := signed(t, next(t, genesis()))
	func() {
		defer fsutil.InjectFileSyncFailure(filepath.Dir(s.checkpointPath), failure)()
		n, err := s.Apply(raw)
		want(t, err, failure)
		if n == nil || !n.Applied || n.Downgrade == nil {
			t.Fatal(n)
		}
	}()
	must(t, s.Close())
	r := reopen(t, s, nil)
	before := read(t, r.file.Name())
	n, err := r.Apply(raw)
	must(t, err)
	if n.Applied || !n.Current || n.Downgrade == nil || len(n.Downgrade.Changes) == 0 || !bytes.Equal(before, read(t, r.file.Name())) {
		t.Fatal(n)
	}
	checkState(t, r, Observe)
}
