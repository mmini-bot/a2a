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
		s.Uncertainty = MaxUncertainty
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
	peer := reopen(t, m)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			fn := m.Observe
			if i%2 == 0 {
				fn = m.Recheck
			}
			if _, err := fn(sample(0)); err != nil && err != ErrClockRollback && !errors.Is(err, ErrCorrupt) {
				t.Error(err)
			}
		})
	}
	wg.Go(func() {
		if err := peer.Close(); err != nil {
			t.Error(err)
		}
	})
	for i := range 16 {
		wg.Go(func() {
			var v TrustedTime
			var err error
			switch i % 4 {
			case 0:
				v, err = m.Current()
			case 1:
				v, err = peer.Current()
			case 2:
				v, err = peer.Observe(sample(int64(i)))
			case 3:
				v, err = m.Recheck(sample(int64(i)))
			}
			if err != nil && (v != (TrustedTime{}) || (!(i%4 == 2 && err == ErrClockJump) && err != ErrClosed && err != ErrNoReading && err != ErrClockRollback && !errors.Is(err, ErrCorrupt))) {
				t.Error(v, err)
			}
		})
	}
	wg.Wait()
	if n := reopen(t, m); n.seq == 0 || !n.floor.After(sample(0).Wall) {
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
	if genesis != `{"v":1,"seq":0,"floor":"1970-01-01T00:00:00.000Z","pending":false}` {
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
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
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

func TestCumulativeDrift(t *testing.T) {
	for _, direction := range []time.Duration{-1, 1} {
		m := fresh(t)
		for i := 0; i <= 9; i++ {
			s := sample(int64(i))
			s.Monotonic -= direction * time.Duration(i) * 250 * time.Millisecond
			if i < 9 {
				observe(t, m, s, nil)
				continue
			}
			if direction < 0 {
				prev, anchor, seen, floor, seq, current := m.baseline, m.anchor, m.seen, m.floor, m.seq, m.current
				observe(t, m, s, ErrClockRollback)
				if prev != m.baseline || anchor != m.anchor || seen != m.seen || floor != m.floor || seq != m.seq || current != m.current {
					t.Fatal("rollback changed state")
				}
			} else {
				observe(t, m, s, ErrClockJump)
				earlier := s
				earlier.Wall = earlier.Wall.Add(-1)
				observe(t, m, earlier, ErrClockRollback)
				s.Wall = s.Wall.Add(time.Second)
				s.Monotonic += time.Second
				observe(t, m, s, nil)
			}
		}
	}
}

func TestEndpointTolerance(t *testing.T) {
	for _, direction := range []time.Duration{-1, 1} {
		m := fresh(t)
		first := sample(0)
		first.Uncertainty = MaxUncertainty
		observe(t, m, first, nil)
		s := sample(5)
		s.Monotonic -= direction * 3 * time.Second
		observe(t, m, s, nil)
		// Move back toward the anchor, exceeding only the adjacent budget.
		next := sample(10)
		next.Uncertainty = 0
		next.Monotonic -= direction * (2*time.Second - 1)
		want := ErrClockRollback
		if direction < 0 {
			want = ErrClockJump
		}
		observe(t, m, next, want)
	}
}

func TestHighWater(t *testing.T) {
	m := fresh(t)
	s := sample(0)
	s.Uncertainty = 0
	base := s.Wall.Truncate(time.Millisecond)
	s.Wall = base.Add(800 * time.Microsecond)
	observe(t, m, s, nil)
	s.Wall = s.Wall.Add(100 * time.Microsecond)
	s.Monotonic += 100 * time.Microsecond
	observe(t, m, s, nil)
	s.Wall = base.Add(100 * time.Microsecond)
	s.Uncertainty = time.Second
	observe(t, m, s, ErrClockRollback)
	_, err := m.Recheck(s)
	check(t, err, ErrClockRollback)
	v, err := m.Current()
	if err != nil || !v.Now.Equal(base.Add(900*time.Microsecond)) {
		t.Fatal(v, err)
	}
	n := reopen(t, m)
	s.Wall = base.Add(time.Millisecond - 1)
	observe(t, n, s, ErrClockRollback)
	s.Wall = base.Add(time.Millisecond)
	observe(t, n, s, ErrClockJump)
	observe(t, n, sample(1), nil)
}

func TestDisjointStorage(t *testing.T) {
	p, c := paths(t)
	dir := filepath.Dir(p)
	root := filepath.Dir(dir)
	for _, cp := range []string{p, p + ".lock", p + ".previous", filepath.Join(root, "cp"), filepath.Join(dir, "sub", "cp")} {
		_, err := Create(p, cp, key)
		check(t, err, ErrCheckpoint)
		entries, err := os.ReadDir(root)
		if err != nil || len(entries) != 0 {
			t.Fatal(entries, err)
		}
	}
	alias := filepath.Join(root, "alias")
	if os.Symlink(root, alias) == nil {
		for _, cp := range []string{filepath.Join(alias, "cp"), filepath.Join(alias, "Floor", "clock.lock")} {
			_, err := Create(p, cp, key)
			check(t, err, ErrCheckpoint)
			if _, err = os.Stat(dir); !os.IsNotExist(err) {
				t.Fatal("created floor directory", err)
			}
		}
	}
	if _, err := Create(p, c, key); err != nil {
		t.Fatal(err)
	}
}

func TestIntermediateDrift(t *testing.T) {
	for _, direction := range []time.Duration{1, -1} {
		for _, u := range []time.Duration{time.Second, 500 * time.Millisecond} {
			m := fresh(t)
			observe(t, m, sample(0), nil)
			b := sample(2)
			b.Uncertainty = u
			b.Wall = b.Wall.Add(direction * (time.Second + u))
			observe(t, m, b, nil)
			observe(t, m, sample(4), nil)
			// B pinned the common offset to one endpoint. C cannot widen it.
			d := sample(6)
			d.Wall = d.Wall.Add(-direction * 2 * time.Second)
			want := ErrClockRollback
			if direction < 0 {
				want = ErrClockJump
			}
			v, err := m.Recheck(d)
			check(t, err, want)
			if v != (TrustedTime{}) {
				t.Fatal(v)
			}
			if direction > 0 {
				if m.low != time.Second || m.high != time.Second {
					t.Fatal("rollback changed bounds", m.low, m.high)
				}
				observe(t, m, sample(5), nil)
			}
		}
	}
}

func TestPendingJumpRecovery(t *testing.T) {
	m := fresh(t)
	at := func(wall, mono int64) Sample {
		s := sample(wall)
		s.Monotonic = time.Duration(mono) * time.Second
		s.Uncertainty = 0
		return s
	}
	observe(t, m, at(0, 0), nil)
	jump := at(60, 1)
	observe(t, m, jump, ErrClockJump)
	observe(t, m, jump, ErrClockJump)
	v, err := m.Recheck(jump)
	check(t, err, ErrClockJump)
	if v != (TrustedTime{}) {
		t.Fatal(v)
	}
	observe(t, m, at(61, 1), ErrClockJump)
	observe(t, m, at(60, 2), ErrClockRollback)
	observe(t, m, at(0, 0), ErrClockRollback)
	observe(t, m, at(90, 3), ErrClockJump)
	observe(t, m, at(90, 3), ErrClockJump)
	v, err = m.Current()
	if err != nil || !v.Now.Equal(sample(0).Wall) {
		t.Fatal(v, err)
	}
	v, err = m.Recheck(at(91, 4))
	if err != nil || !v.Now.Equal(sample(91).Wall) {
		t.Fatal(v, err)
	}
	observe(t, m, at(91, 4), nil)
	observe(t, m, at(91, 5), ErrClockRollback)
	observe(t, m, at(92, 5), nil)
}

func exact(wall, mono time.Duration) Sample {
	return Sample{time.Unix(0, 0).Add(wall), mono, 0, true}
}

func TestRestartPending(t *testing.T) {
	const sec = time.Second
	for _, call := range []func(*Monitor, Sample) (TrustedTime, error){(*Monitor).Observe, (*Monitor).Recheck} {
		m := fresh(t)
		run := func(wall, mono time.Duration, want error) {
			t.Helper()
			v, err := call(m, exact(wall, mono))
			check(t, err, want)
			if want != nil && v != (TrustedTime{}) || want == nil && !v.Now.Equal(exact(wall, mono).Wall) {
				t.Fatal(v)
			}
		}
		run(0, 0, nil)
		run(60*sec, sec, ErrClockJump)
		for i := range 2 {
			m.Close()
			m = reopen(t, m)
			if !m.pending {
				t.Fatal("lost pending")
			}
			run((120+2*time.Duration(i))*sec, sec, ErrClockJump)
			run((120+2*time.Duration(i))*sec, sec, ErrClockJump)
			run((121+2*time.Duration(i))*sec, sec, ErrClockJump)
			run((120+time.Duration(i))*sec, 2*sec, ErrClockRollback)
			_, err := m.Current()
			check(t, err, ErrNoReading)
		}
		run(180*sec, 2*sec, ErrClockJump)
		run(181*sec, 3*sec, nil)
		run(181*sec, 3*sec, nil)
		m.Close()
		m = reopen(t, m)
		if m.pending {
			t.Fatal("still pending")
		}
		run(182*sec, 0, ErrClockJump)
		run(183*sec, sec, nil)
	}
}

func TestPendingPublication(t *testing.T) {
	for _, checkpoint := range []bool{false, true} {
		for _, clearPending := range []bool{false, true} {
			m := fresh(t)
			observe(t, m, exact(0, 0), nil)
			s := exact(100, 1)
			if clearPending {
				observe(t, m, s, ErrClockJump)
				s = exact(101, 2)
			}
			path := m.path
			if checkpoint {
				path = m.cpPath
			}
			failure := errors.New("publication failed")
			restore := fsutil.InjectFileSyncFailure(filepath.Dir(path), failure)
			v, err := m.Observe(s)
			restore()
			if !errors.Is(err, failure) || v != (TrustedTime{}) || m.pending != clearPending || !m.current.Now.Equal(time.Unix(0, 0)) {
				t.Fatal(v, err)
			}
			n := reopen(t, m)
			if n.pending != (checkpoint || clearPending) {
				t.Fatal("unexpected recovery state")
			}
		}
	}
	m := fresh(t)
	observe(t, m, exact(0, 0), nil)
	observe(t, m, exact(100, 1), ErrClockJump)
	observe(t, m, exact(101, 2), nil)
	if n := reopen(t, m); n.seq != 2 || n.pending {
		t.Fatal(n.seq, n.pending)
	}
}

func TestExtremeWallWindow(t *testing.T) {
	const limit = time.Duration(1<<63 - 1)
	year := func(y int, d time.Duration) Sample {
		return Sample{time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC), d, 0, true}
	}
	m := fresh(t)
	observe(t, m, year(2000, 0), nil)
	observe(t, m, year(3000, limit), ErrClockJump)
	observe(t, m, year(2000, limit), ErrClockRollback)
	m = reopen(t, m)
	observe(t, m, year(4000, 0), ErrClockJump)
	observe(t, m, year(5000, limit), ErrClockJump)
	m = fresh(t)
	observe(t, m, year(9800, 0), nil)
	observe(t, m, year(9999, limit), ErrInvalid)
	m = fresh(t)
	observe(t, m, year(2000, 0), nil)
	observe(t, m, year(3000, 0), ErrClockJump)
	observe(t, m, year(4000, limit), ErrClockJump)
}

func TestStrictPending(t *testing.T) {
	raw := get(t, fresh(t).path)
	for _, field := range []string{"", `,"pending":null`, `,"pending":0`, `,"pending":true`, `,"pending":false,"pending":false`} {
		if _, _, _, err := parseFloor([]byte(strings.Replace(raw, `,"pending":false`, field, 1))); err == nil {
			t.Fatal(field)
		}
	}
}

func TestReopenedRecoveryBounds(t *testing.T) {
	for _, fail := range []bool{false, true} {
		m := fresh(t)
		observe(t, m, exact(0, 0), nil)
		observe(t, m, exact(time.Minute, time.Second), ErrClockJump)
		m.Close()
		m = reopen(t, m)
		origin := exact(2*time.Minute, 0)
		origin.Uncertainty = time.Second
		observe(t, m, origin, ErrClockJump)
		next := exact(123*time.Second, time.Second)
		next.Uncertainty = time.Second
		if fail {
			failure := errors.New("checkpoint failed")
			restore := fsutil.InjectFileSyncFailure(filepath.Dir(m.cpPath), failure)
			v, err := m.Recheck(next)
			restore()
			if !errors.Is(err, failure) || v != (TrustedTime{}) {
				t.Fatal(v, err)
			}
			m = reopen(t, m)
			observe(t, m, exact(124*time.Second, 0), ErrClockJump)
			continue
		}
		observe(t, m, next, nil)
		if m.pending || m.low != time.Second || m.high != time.Second {
			t.Fatal(m.pending, m.low, m.high)
		}
		observe(t, m, exact(124*time.Second, 3*time.Second), nil)
	}
}

func TestRepeatedJumpHighWater(t *testing.T) {
	const sec = time.Second
	for _, restart := range []bool{false, true} {
		m := fresh(t)
		observe(t, m, exact(0, 0), nil)
		observe(t, m, exact(60*sec, sec), ErrClockJump)
		if restart {
			m.Close()
			m = reopen(t, m)
			observe(t, m, exact(61*sec, sec), ErrClockJump)
		}
		highest := exact(120*sec, sec)
		observe(t, m, highest, ErrClockJump)
		seq := m.seq
		observe(t, m, highest, ErrClockJump)
		observe(t, m, exact(130*sec, 0), ErrMonotonicRollback)
		observe(t, m, exact(61*sec, 2*sec), ErrClockRollback)
		if m.seq != seq || !m.seen.Equal(highest.Wall) || !m.anchor.Wall.Equal(highest.Wall) {
			t.Fatal("recovery origin changed on retry or rollback")
		}
		n := reopen(t, m)
		if !n.pending || !n.floor.Equal(highest.Wall) {
			t.Fatal(n.pending, n.floor)
		}
		observe(t, n, exact(61*sec, 2*sec), ErrClockRollback)
		observe(t, m, exact(121*sec, 2*sec), nil)
	}
}

func TestFailedJumpReplayAfterOpen(t *testing.T) {
	m := fresh(t)
	observe(t, m, exact(0, 0), nil)
	jump := exact(time.Minute, time.Second)
	failure := errors.New("floor sync failed")
	restore := fsutil.InjectFileSyncFailure(filepath.Dir(m.path), failure)
	v, err := m.Observe(jump)
	restore()
	if !errors.Is(err, failure) || v != (TrustedTime{}) {
		t.Fatal(v, err)
	}
	m.Close()
	m = reopen(t, m)
	if m.pending {
		t.Fatal("failed publication unexpectedly persisted")
	}
	invalid := jump
	invalid.Synchronized = false
	observe(t, m, invalid, ErrUnsynchronized)
	invalid = jump
	invalid.Uncertainty = -1
	observe(t, m, invalid, ErrUncertainty)
	observe(t, m, exact(0, 0), ErrClockRollback)
	observe(t, m, jump, ErrClockJump)
	observe(t, m, jump, ErrClockJump)
	observe(t, m, exact(time.Minute, 2*time.Second), ErrClockRollback)
	_, err = m.Current()
	check(t, err, ErrNoReading)
	observe(t, m, exact(61*time.Second, 2*time.Second), nil)
	observe(t, m, exact(62*time.Second, 3*time.Second), nil)
}

func TestFailedRepeatedJumpPublicationInvalidates(t *testing.T) {
	const sec = time.Second
	for _, advancing := range []bool{false, true} {
		m := fresh(t)
		observe(t, m, exact(0, 0), nil)
		observe(t, m, exact(60*sec, sec), ErrClockJump)
		next := exact(120*sec, sec)
		if advancing {
			next = exact(120*sec, 2*sec)
		}
		failure := errors.New("floor sync failed")
		restore := fsutil.InjectFileSyncFailure(filepath.Dir(m.path), failure)
		v, err := m.Observe(next)
		restore()
		if !errors.Is(err, failure) || v != (TrustedTime{}) {
			t.Fatal(v, err)
		}
		for _, s := range []Sample{exact(61*sec, 2*sec), exact(121*sec, 3*sec)} {
			if v, err := m.Observe(s); v != (TrustedTime{}) || !errors.Is(err, ErrCorrupt) {
				t.Fatalf("sample %v after failed jump: %v %v", s, v, err)
			}
		}
		if _, err := m.Current(); !errors.Is(err, ErrCorrupt) {
			t.Fatal(err)
		}
		m.Close()
		m = reopen(t, m)
		observe(t, m, exact(61*sec, 2*sec), ErrClockJump)
	}
}
