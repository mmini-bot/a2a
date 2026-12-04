package roster

// Tests for review finding 1: Store.Install must not hold the roster mutex
// while it calls the fetch callback. In the daemon the callback is a network
// call that looks the peer up through Store.Current, so holding the mutex
// across it deadlocks, and every other roster read (including request
// authentication) waits behind it.
//
// These tests give Install a fetch callback that does exactly what the daemon's
// does (calls Current) or that blocks until the test releases it. Every wait in
// a test has a deadline, so a deadlock shows up as a clear failure, not a hung
// suite. A deadlocked goroutine is left behind when that happens; the test
// process ends anyway.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// chain is a run of signed roster versions 1..n under one coordinator key.
type chain struct {
	pub ed25519.PublicKey
	sk  ed25519.PrivateKey
	v   [][]byte // v[i] is seq i+1
}

func newChain(t *testing.T, n int) *chain {
	t.Helper()
	pub, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &chain{pub: pub, sk: sk}
	var prev []byte
	for i := 1; i <= n; i++ {
		raw, err := SignV1(&Roster{Nodes: []Node{{ID: "a"}, {ID: fmt.Sprintf("n%d", i)}}}, sk, prev, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.v = append(c.v, raw)
		prev = raw
	}
	return c
}

func (c *chain) at(seq uint64) []byte { return c.v[seq-1] }

// alt signs a different successor of version prevSeq: a valid roster with the
// same seq as at(prevSeq+1) and different content.
func (c *chain) alt(t *testing.T, prevSeq uint64, id string) []byte {
	t.Helper()
	raw, err := SignV1(&Roster{Nodes: []Node{{ID: "a"}, {ID: id}}}, c.sk, c.at(prevSeq), nil)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// storeAt returns a store on an existing v1 deployment whose current roster is
// version seq. It is seeded rather than installed: a node with no roster
// refuses a v1 roster (batch eleven, item 1), so a v1 test base is the state a
// node that has been running already holds.
func storeAt(t *testing.T, c *chain, seq uint64) *Store {
	t.Helper()
	return seedStore(t, t.TempDir(), Keyring{Captain: c.pub}, c.at(seq))
}

type installResult struct {
	ok  bool
	err error
}

// installAsync runs Install in a goroutine.
func installAsync(s *Store, raw []byte, fetch func(uint64) ([]byte, error)) <-chan installResult {
	done := make(chan installResult, 1)
	go func() {
		ok, err := s.Install(raw, fetch)
		done <- installResult{ok, err}
	}()
	return done
}

// within runs f and reports whether it returned inside d.
func within(d time.Duration, f func()) bool {
	done := make(chan struct{})
	go func() {
		f()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// blockingFetch returns a fetch callback that signals when it is entered and
// then waits for release, plus the two channels and a safe way to release.
func blockingFetch(c *chain) (fetch func(uint64) ([]byte, error), entered <-chan struct{}, release func()) {
	in := make(chan struct{})
	rel := make(chan struct{})
	var enterOnce, releaseOnce sync.Once
	fetch = func(seq uint64) ([]byte, error) {
		enterOnce.Do(func() { close(in) })
		<-rel
		return c.at(seq), nil
	}
	return fetch, in, func() { releaseOnce.Do(func() { close(rel) }) }
}

// assertHistoryConsistent checks the store on disk and in memory after a race:
// current is the newest history file and equals current.json's content, each
// version from base+1 up to current links to the hash of the one before it,
// no version sits in history without its ancestor, and nothing lies beyond
// current.
func assertHistoryConsistent(t *testing.T, s *Store, base uint64) {
	t.Helper()
	cur, raw := s.Current()
	if cur == nil {
		t.Fatal("the store has no current roster")
	}
	if got, err := s.Get(cur.Seq); err != nil || !bytes.Equal(got, raw) {
		t.Errorf("current is seq %d but history/%06d.json is missing or different (%v)", cur.Seq, cur.Seq, err)
	}
	for seq := cur.Seq; seq > base; seq-- {
		b, err := s.Get(seq)
		if err != nil {
			t.Errorf("seq %d is missing from history: %v", seq, err)
			return
		}
		pb, err := s.Get(seq - 1)
		if err != nil {
			t.Errorf("seq %d is in history but its ancestor %d is not: %v", seq, seq-1, err)
			return
		}
		r, _ := Parse(b)
		ph, _ := Hash(pb)
		if r.Seq != seq || r.Prev != ph {
			t.Errorf("history seq %d does not link to the hash of seq %d (prev %q, want %q)", seq, seq-1, r.Prev, ph)
		}
	}
	entries, err := os.ReadDir(filepath.Join(s.dir, "history"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		seq, err := strconv.ParseUint(strings.TrimSuffix(e.Name(), ".json"), 10, 64)
		if err != nil {
			continue
		}
		if seq > cur.Seq {
			t.Errorf("history holds seq %d, newer than current %d", seq, cur.Seq)
		}
		if seq > base {
			if _, err := s.Get(seq - 1); err != nil {
				t.Errorf("history holds seq %d without its ancestor %d", seq, seq-1)
			}
		}
	}
}

// The daemon's fetch callback calls Store.Current (through Node.call and
// rosterNode). Install must still finish.
//
// Expected to fail on the current code at roster.go:234-235, where Install
// locks the mutex and defers the unlock, then calls fetch at roster.go:260
// with the mutex held; fetch's call to Current (roster.go:193) waits for the
// same mutex, so neither can proceed.
func TestInstallDoesNotDeadlockWhenFetchReadsTheStore(t *testing.T) {
	c := newChain(t, 12)
	s := storeAt(t, c, 10)
	var fetched []uint64
	done := installAsync(s, c.at(12), func(seq uint64) ([]byte, error) {
		fetched = append(fetched, seq)
		s.Current() // what Node.call does to find the peer's address and pin
		return c.at(seq), nil
	})
	select {
	case r := <-done:
		if r.err != nil || !r.ok {
			t.Fatalf("Install(seq 12) = %v, %v; want it to become current", r.ok, r.err)
		}
		if len(fetched) != 1 || fetched[0] != 11 {
			t.Errorf("fetch was called for %v, want exactly seq 11", fetched)
		}
		if s.Seq() != 12 {
			t.Errorf("current is seq %d, want 12", s.Seq())
		}
		assertHistoryConsistent(t, s, 10)
	case <-time.After(3 * time.Second):
		if within(300*time.Millisecond, func() { s.Seq() }) {
			t.Fatal("Install did not return within 3 s although Seq() still answers; something other than the roster mutex is stuck")
		}
		t.Fatal("DEADLOCK: Install did not return within 3 s. The roster mutex is still held (a second reader, " +
			"Seq(), is blocked too): Install holds it while its fetch callback runs, and the callback's call to " +
			"Current() waits for that same mutex.")
	}
}

// While a fetch for a missing version is in flight, the authentication path
// (Current, Seq, Get) must keep answering, and with the old, still-valid
// roster.
//
// Expected to fail on the current code for Current and Seq, which take the
// mutex that Install holds across fetch (roster.go:193 and 200 against
// 234-235). Get reads a file without the mutex and is expected to pass.
func TestInstallLeavesReadsLiveWhileFetching(t *testing.T) {
	c := newChain(t, 12)
	s := storeAt(t, c, 10)
	fetch, entered, release := blockingFetch(c)
	defer release()
	done := installAsync(s, c.at(12), fetch)
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("Install never called fetch for the missing seq 11")
	}

	// Results are read only if the call returned in time, so a call that is
	// still stuck cannot touch the test after it has ended.
	var blocked []string
	var cur *Roster
	var curRaw []byte
	if within(time.Second, func() { cur, curRaw = s.Current() }) {
		if cur == nil || cur.Seq != 10 || !bytes.Equal(curRaw, c.at(10)) {
			t.Errorf("Current() during a fetch did not return the unchanged seq 10")
		}
	} else {
		blocked = append(blocked, "Current()")
	}
	var seq uint64
	if within(time.Second, func() { seq = s.Seq() }) {
		if seq != 10 {
			t.Errorf("Seq() during a fetch returned %d, want 10", seq)
		}
	} else {
		blocked = append(blocked, "Seq()")
	}
	if !within(time.Second, func() { _ = s.Fork() }) {
		blocked = append(blocked, "Fork()")
	}
	var got []byte
	var getErr error
	if within(time.Second, func() { got, getErr = s.Get(10) }) {
		if getErr != nil || !bytes.Equal(got, c.at(10)) {
			t.Errorf("Get(10) during a fetch failed: %v", getErr)
		}
	} else {
		blocked = append(blocked, "Get(10)")
	}
	if len(blocked) > 0 {
		t.Errorf("while a fetch was in flight these calls did not return within 1 s: %s; request authentication "+
			"would hang with them", strings.Join(blocked, ", "))
	}

	release()
	select {
	case r := <-done:
		if r.err != nil || !r.ok || s.Seq() != 12 {
			t.Errorf("after the fetch finished Install = %v, %v and current is seq %d, want true, nil, 12", r.ok, r.err, s.Seq())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Install did not finish after its fetch was released")
	}
}

// The base can change while a fetch is in flight. The first Install must not
// publish a chain built on a base that is no longer current. The required
// behaviour is retry: it notices the base moved, plans again against the new
// current (seq 11, which already holds its parent), needs no further fetch,
// and publishes seq 12. Two peers offering the same versions is routine, so
// giving up here would only delay catch-up by a probe interval.
//
// Expected to fail on the current code: the second Install cannot even run
// while the first holds the mutex across fetch (roster.go:234-235, 260), so
// the "second install" check below times out.
func TestInstallDoesNotPublishOnAStaleBase(t *testing.T) {
	c := newChain(t, 12)
	s := storeAt(t, c, 10)
	blocking, entered, release := blockingFetch(c)
	defer release()
	var fetchCalls atomic.Int32
	fetch := func(seq uint64) ([]byte, error) {
		fetchCalls.Add(1)
		return blocking(seq)
	}
	first := installAsync(s, c.at(12), fetch)
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the first Install never called fetch")
	}

	// While it waits, another Install publishes seq 11 through the same store.
	second := installAsync(s, c.at(11), nil)
	select {
	case r := <-second:
		if r.err != nil || !r.ok {
			t.Errorf("the second Install (seq 11) = %v, %v; want it to become current", r.ok, r.err)
		}
	case <-time.After(2 * time.Second):
		t.Errorf("the second Install (seq 11) could not run while the first was fetching: the roster mutex is held across fetch")
	}

	release()
	var r installResult
	select {
	case r = <-first:
	case <-time.After(3 * time.Second):
		t.Fatal("the first Install did not finish after its fetch was released")
	}
	if !r.ok || r.err != nil {
		t.Errorf("the first Install returned (%v, %v); after its base moved it must retry and publish seq 12", r.ok, r.err)
	}
	if final := s.Seq(); final != 12 {
		t.Errorf("current is seq %d, want 12", final)
	}
	if n := fetchCalls.Load(); n != 1 {
		t.Errorf("fetch was called %d times; the retry must use seq 11 from history and not fetch again", n)
	}
	assertHistoryConsistent(t, s, 10)
}

// If the base keeps moving, Install gives up after three attempts with
// ErrBaseMoved instead of looping, and leaves the store as the other installs
// left it: every attempt's own work is discarded, nothing of the candidate is
// published. The fetch callback stands in for the other installers: on the
// first fetch of each attempt it publishes the next version through the same
// store (legal now that fetch runs outside the lock).
//
// Expected to fail on the current code: ErrBaseMoved does not exist and the
// callback's own Install would deadlock on the mutex held across fetch
// (roster.go:234-235, 260), which the 5 s deadline reports.
func TestInstallGivesUpWhenTheBaseKeepsMoving(t *testing.T) {
	c := newChain(t, 15)
	s := storeAt(t, c, 10)
	var attempts, nextBase uint64 = 0, 11
	var fetchCalls []uint64
	fetch := func(seq uint64) ([]byte, error) {
		fetchCalls = append(fetchCalls, seq)
		if seq == 14 { // the first fetch of every attempt: the highest missing version
			attempts++
			if ok, err := s.Install(c.at(nextBase), nil); !ok || err != nil {
				return nil, fmt.Errorf("test setup: the competing install of seq %d failed: %v %v", nextBase, ok, err)
			}
			nextBase++
		}
		return c.at(seq), nil
	}
	done := installAsync(s, c.at(15), fetch)
	var r installResult
	select {
	case r = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Install did not return within 5 s while its base kept moving")
	}
	if r.ok || !errors.Is(r.err, ErrBaseMoved) {
		t.Fatalf("Install returned (%v, %v); want false and ErrBaseMoved", r.ok, r.err)
	}
	if !strings.Contains(r.err.Error(), "15") || !strings.Contains(r.err.Error(), "3 attempts") {
		t.Errorf("the error should name the candidate seq 15 and the 3 attempts: %v", r.err)
	}
	if attempts != 3 {
		t.Errorf("Install made %d attempts, want exactly 3 (fetch calls: %v)", attempts, fetchCalls)
	}
	if got := s.Seq(); got != 13 {
		t.Errorf("current is seq %d, want 13 (the three competing installs)", got)
	}
	for _, seq := range []uint64{14, 15} {
		if historyFileExists(s, seq) {
			t.Errorf("seq %d is in history although the install gave up", seq)
		}
	}
	assertHistoryConsistent(t, s, 10)
}

// What already worked and must keep working: a candidate whose chain is
// complete is published whole or not at all, and a fork is still reported.
//
// Expected to PASS on the current code.
func TestInstallKeepsCompleteChainsAtomicAndStillDetectsForks(t *testing.T) {
	c := newChain(t, 12)

	t.Run("complete chain publishes", func(t *testing.T) {
		s := storeAt(t, c, 10)
		if ok, err := s.Install(c.at(11), nil); !ok || err != nil {
			t.Fatalf("seq 11 on seq 10: %v %v", ok, err)
		}
		fetchCalled := false
		ok, err := s.Install(c.at(12), func(uint64) ([]byte, error) { fetchCalled = true; return nil, errors.New("not needed") })
		if !ok || err != nil || fetchCalled {
			t.Fatalf("seq 12 with its parent present: ok=%v err=%v fetch called=%v", ok, err, fetchCalled)
		}
		if _, raw := s.Current(); !bytes.Equal(raw, c.at(12)) {
			t.Error("current is not seq 12")
		}
		assertHistoryConsistent(t, s, 10)
	})

	t.Run("a broken chain publishes nothing", func(t *testing.T) {
		s := storeAt(t, c, 10)
		wrong := c.alt(t, 10, "elsewhere") // a valid seq 11, but not the parent of c's seq 12
		ok, err := s.Install(c.at(12), func(uint64) ([]byte, error) { return wrong, nil })
		if ok || err == nil {
			t.Fatalf("a chain with a wrong parent was accepted: ok=%v err=%v", ok, err)
		}
		if s.Seq() != 10 {
			t.Errorf("current moved to seq %d", s.Seq())
		}
		for _, seq := range []uint64{11, 12} {
			if historyFileExists(s, seq) {
				t.Errorf("seq %d was written although the chain was refused", seq)
			}
		}
		if _, raw := s.Current(); !bytes.Equal(raw, c.at(10)) {
			t.Error("current content changed")
		}
	})

	t.Run("fork is detected", func(t *testing.T) {
		s := storeAt(t, c, 10)
		if ok, err := s.Install(c.at(11), nil); !ok || err != nil {
			t.Fatalf("seq 11: %v %v", ok, err)
		}
		_, err := s.Install(c.alt(t, 10, "rival"), nil)
		if !errors.Is(err, ErrFork) {
			t.Fatalf("a second seq 11 gave %v, want ErrFork", err)
		}
		if s.Fork() == nil || s.Seq() != 11 {
			t.Errorf("fork recorded: %v, current seq %d; want a fork record and seq 11", s.Fork() != nil, s.Seq())
		}
	})
}
