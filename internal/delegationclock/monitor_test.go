package delegationclock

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

var key = ed25519.NewKeyFromSeed(make([]byte, 32))

func paths(t *testing.T) (string, string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(root, "Floor", "clock"), filepath.Join(root, "private", "cp")
}
func fresh(t *testing.T) *Monitor {
	t.Helper()
	p, c := paths(t)
	m, err := Create(p, c, key)
	if err != nil {
		t.Fatal(err)
	}
	return m
}
func reopen(t *testing.T, m *Monitor) *Monitor {
	t.Helper()
	n, err := Open(m.path, m.cpPath, key)
	if err != nil {
		t.Fatal(err)
	}
	return n
}
func sample(sec int64) Sample {
	return Sample{time.Unix(1000+sec, 123456), time.Duration(sec) * time.Second, time.Second, true}
}
func observe(t *testing.T, m *Monitor, s Sample, want error) {
	t.Helper()
	v, err := m.Observe(s)
	check(t, err, want)
	if want != nil && v != (TrustedTime{}) {
		t.Fatal("trusted failed sample")
	}
	if want == nil && v != (TrustedTime{s.Wall.UTC(), s.Uncertainty}) {
		t.Fatal(v)
	}
}
func TestMonitor(t *testing.T) {
	m := fresh(t)
	_, err := m.Current()
	check(t, err, ErrNoReading)
	observe(t, m, sample(0), nil)
	for _, tc := range []struct {
		change func(*Sample)
		want   error
	}{
		{func(s *Sample) { s.Synchronized = false }, ErrUnsynchronized},
		{func(s *Sample) { s.Uncertainty = -1 }, ErrUncertainty},
		{func(s *Sample) { s.Uncertainty = MaxUncertainty + 1 }, ErrUncertainty},
		{func(s *Sample) { s.Wall = time.Time{} }, ErrInvalid},
		{func(s *Sample) { s.Monotonic = -1 }, ErrInvalid},
		{func(s *Sample) { s.Monotonic = 4*time.Second + time.Millisecond }, ErrClockRollback},
	} {
		s := sample(2)
		tc.change(&s)
		observe(t, m, s, tc.want)
	}
	observe(t, m, sample(2), nil)
	s := sample(3)
	s.Monotonic = 2*time.Second - 1
	observe(t, m, s, ErrMonotonicRollback)
	observe(t, m, sample(1), ErrClockRollback)
	s = sample(2)
	s.Wall = s.Wall.Add(-1)
	_, err = m.Recheck(s)
	check(t, err, ErrClockRollback)
	s = sample(10)
	s.Monotonic = 3 * time.Second
	_, err = m.Recheck(s)
	check(t, err, ErrClockJump)
	v, err := m.Current()
	if err != nil || !v.Now.Equal(sample(2).Wall) {
		t.Fatal(v, err)
	}
	observe(t, m, sample(4), ErrClockRollback)
	observe(t, reopen(t, m), sample(4), ErrClockRollback)
	s = sample(11)
	s.Monotonic = 4 * time.Second
	observe(t, m, s, nil)
	if err = m.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = m.Current()
	check(t, err, ErrNoReading)
	observe(t, m, s, ErrClosed)
	_, err = m.Recheck(s)
	check(t, err, ErrClosed)
}

func TestTolerance(t *testing.T) {
	for _, delta := range []time.Duration{-4*time.Second - 1, -4 * time.Second, 4 * time.Second, 4*time.Second + 1} {
		m := fresh(t)
		s := sample(0)
		s.Uncertainty = MaxUncertainty
		observe(t, m, s, nil)
		s = sample(5)
		s.Monotonic -= delta
		var want error
		if delta < -4*time.Second {
			want = ErrClockRollback
		}
		if delta > 4*time.Second {
			want = ErrClockJump
		}
		observe(t, m, s, want)
	}
}
func TestConcurrent(t *testing.T) {
	m := fresh(t)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			fn := m.Observe
			if i%2 == 0 {
				fn = m.Recheck
			}
			if _, err := fn(sample(0)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if reopen(t, m).seq != 1 {
		t.Fatal("unexpected advance")
	}
}

func get(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
func put(t *testing.T, p, b string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(b), 0600); err != nil {
		t.Fatal(err)
	}
}
func TestPersistence(t *testing.T) {
	m := fresh(t)
	genesis := get(t, m.path)
	if genesis != `{"v":1,"seq":0,"floor":"1970-01-01T00:00:00.000Z"}` {
		t.Fatal(genesis)
	}
	stale := reopen(t, m)
	observe(t, m, sample(1), nil)
	observe(t, stale, sample(2), ErrCorrupt)
	n := reopen(t, m)
	if n.seq != 1 || !n.floor.Equal(sample(1).Wall.Truncate(time.Millisecond)) {
		t.Fatal(n.seq, n.floor)
	}
	observe(t, n, sample(0), ErrClockRollback)
	put(t, m.path, genesis)
	_, err := Open(m.path, m.cpPath, key)
	check(t, err, ErrStorageRollback)
}
func TestFailures(t *testing.T) {
	m := fresh(t)
	observe(t, m, sample(1), nil)
	before := get(t, m.path)
	failure := errors.New("sync failed")
	restore := fsutil.InjectFileSyncFailure(filepath.Dir(m.path), failure)
	_, err := m.Observe(sample(2))
	restore()
	if !errors.Is(err, failure) || before != get(t, m.path) {
		t.Fatal(err)
	}
	observe(t, m, sample(2), nil)
	oldCP := get(t, m.cpPath)
	restore = fsutil.InjectFileSyncFailure(filepath.Dir(m.cpPath), failure)
	v, err := m.Observe(sample(3))
	restore()
	if !errors.Is(err, failure) || v != (TrustedTime{}) || oldCP != get(t, m.cpPath) {
		t.Fatal(v, err)
	}
	observe(t, m, sample(4), ErrCorrupt)
	n := reopen(t, m)
	if n.seq != 3 || oldCP == get(t, m.cpPath) {
		t.Fatal("checkpoint not repaired")
	}
	observe(t, reopen(t, n), sample(2), ErrClockRollback)
}
func TestPaths(t *testing.T) {
	p, c := paths(t)
	_, err := Open(p, c, key)
	check(t, err, ErrMissing)
	bad := append(ed25519.PrivateKey(nil), key...)
	bad[63] ^= 1
	for _, k := range []ed25519.PrivateKey{bad, key[:32]} {
		_, err = Create(p, c, k)
		check(t, err, ErrInvalid)
	}
	dir := filepath.Dir(p)
	for _, parent := range []string{dir, filepath.Join(dir, "nested")} {
		_, err = Create(p, filepath.Join(parent, "cp"), key)
		check(t, err, ErrInvalid)
	}
	alias := filepath.Join(filepath.Dir(dir), "alias")
	if os.Symlink(dir, alias) == nil {
		_, err = Create(p, filepath.Join(alias, "sub", "cp"), key)
		check(t, err, ErrInvalid)
	}
	lower := filepath.Join(filepath.Dir(dir), strings.ToLower(filepath.Base(dir)))
	if _, err = os.Stat(lower); err == nil {
		_, err = Create(p, filepath.Join(lower, "nested", "cp"), key)
		check(t, err, ErrInvalid)
	}
	for _, cp := range []bool{false, true} {
		m := fresh(t)
		path := m.path
		if cp {
			path = m.cpPath
		}
		if err = os.Remove(path); err != nil {
			t.Fatal(err)
		}
		_, err = Open(m.path, m.cpPath, key)
		check(t, err, ErrMissing)
		if _, err = Create(m.path, m.cpPath, key); !errors.Is(err, os.ErrExist) {
			t.Fatal(err)
		}
	}
}
func TestTamper(t *testing.T) {
	for _, cp := range []bool{false, true} {
		m := fresh(t)
		observe(t, m, sample(1), nil)
		p, want := m.path, ErrCorrupt
		if cp {
			p, want = m.cpPath, ErrCheckpoint
		}
		raw := get(t, p)
		cases := []string{raw + "{}", strings.Repeat(" ", 4097), strings.Replace(raw, `"v"`, `"V"`, 1), strings.Replace(raw, `"v":1`, `"v":1,"v":1`, 1), strings.Replace(raw, `"seq":1`, `"seq":null`, 1), strings.Replace(raw, `"v":1`, `"v":2`, 1)}
		if cp {
			cases = append(cases, strings.Replace(raw, `"sig":"`, `"sig":"!`, 1), strings.Replace(raw, "sha256:", "sha256:0", 1))
		} else {
			cases = append(cases, strings.Replace(raw, ".000Z", "Z", 1), raw+" ")
		}
		for _, b := range cases {
			put(t, p, b)
			observe(t, m, sample(2), want)
			_, err := Open(m.path, m.cpPath, key)
			check(t, err, want)
		}
		put(t, p, raw)
		if runtime.GOOS != "windows" {
			for _, name := range []string{p, filepath.Dir(p)} {
				info, err := os.Stat(name)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.Chmod(name, info.Mode().Perm()|0040); err != nil {
					t.Fatal(err)
				}
				_, err = Open(m.path, m.cpPath, key)
				check(t, err, ErrInvalid)
				if err = os.Chmod(name, info.Mode().Perm()); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

func TestCreateRetry(t *testing.T) {
	p, c := paths(t)
	failure := errors.New("sync failed")
	restore := fsutil.InjectFileSyncFailure(filepath.Dir(c), failure)
	_, err := Create(p, c, key)
	restore()
	if !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if _, err = Create(p, c, key); err != nil {
		t.Fatal(err)
	}
}

func TestDirectorySync(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no directory sync")
	}
	failure := errors.New("directory sync failed")
	for _, cp := range []bool{false, true} {
		m := fresh(t)
		path := m.path
		if cp {
			path = m.cpPath
		}
		restore := fsutil.InjectDirSyncFailure(filepath.Dir(path), failure)
		v, err := m.Observe(sample(1))
		_, openErr := Open(m.path, m.cpPath, key)
		restore()
		if v != (TrustedTime{}) || !errors.Is(err, failure) || !errors.Is(openErr, failure) {
			t.Fatal(v, err, openErr)
		}
		n := reopen(t, m)
		if n.seq != 1 {
			t.Fatal(n.seq)
		}
		observe(t, n, sample(0), ErrClockRollback)
	}
}

func TestRecoveryRequiresIncrease(t *testing.T) {
	m := fresh(t)
	observe(t, m, sample(1), nil)
	cp := get(t, m.cpPath)
	observe(t, m, sample(2), nil)
	raw := get(t, m.path)
	put(t, m.cpPath, cp)
	for _, bad := range []string{
		strings.Replace(raw, `"seq":2`, `"seq":3`, 1),
		strings.Replace(raw, "16:42", "16:40", 1),
		strings.Replace(raw, "16:42", "16:41", 1),
	} {
		put(t, m.path, bad)
		_, err := Open(m.path, m.cpPath, key)
		check(t, err, ErrCorrupt)
	}
	put(t, m.path, raw)
	put(t, m.path+".previous", raw)
	_, err := Open(m.path, m.cpPath, key)
	check(t, err, ErrCorrupt)
}
