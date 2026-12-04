package enckeys

// Batch thirteen, item 4: expiry is a fact about the key, not about when the
// pruner last ran; Prune and Retain share the lock; a failed prune leaves a
// state a restart reads consistently.

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func newKey(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// An expired key is refused whether or not Prune has run, so a restart cannot
// keep a key usable past its window just because the pruner has not run yet.
func TestExpiredKeyIsRefusedBeforePrune(t *testing.T) {
	dir := t.TempDir()
	h, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	k := newKey(t)
	id := KeyID(k.PublicKey())
	retired := time.Now().Add(-31 * 24 * time.Hour)
	if err := h.Retain(k, retired); err != nil {
		t.Fatal(err)
	}

	got, retained, ok := h.Resolve(id)
	if ok || got != nil {
		t.Fatalf("an expired key resolved before Prune (retained=%v)", retained)
	}
	if !retained {
		t.Fatalf("an expired-but-still-stored key should report retained=true, so the caller knows it is a retention, not a stranger")
	}

	// Prune then removes it, and it is gone for good.
	removed, perr := h.Prune(time.Now())
	if perr != nil {
		t.Fatalf("prune: %v", perr)
	}
	if len(removed) != 1 || removed[0] != id {
		t.Fatalf("prune removed %v, want [%s]", removed, id)
	}
	if _, _, ok := h.Resolve(id); ok {
		t.Fatalf("the key still resolved after it was pruned")
	}
}

// A removal that fails is reported, keeps the in-memory entry, and leaves a
// state a restart reads the same way (the key is still expired and refused).
func TestPruneFailureLeavesAConsistentStateAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	h, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	k := newKey(t)
	id := KeyID(k.PublicKey())
	if err := h.Retain(k, time.Now().Add(-31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	h.remove = func(p string) error {
		if strings.HasSuffix(p, ".x25519") {
			return errors.New("simulated removal failure")
		}
		return os.Remove(p)
	}
	removed, perr := h.Prune(time.Now())
	if perr == nil {
		t.Fatalf("a failed removal was swallowed")
	}
	if len(removed) != 0 {
		t.Fatalf("prune reported %d removed although a file survived", len(removed))
	}
	if len(h.Retained()) != 1 {
		t.Fatalf("the in-memory entry was dropped although its files survived")
	}

	// Restart over the same directory: no problems, and the key is still not
	// usable because it is expired.
	h2, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p := h2.Problems(); len(p) != 0 {
		t.Fatalf("a restart after a failed prune reported problems: %v", p)
	}
	if _, _, ok := h2.Resolve(id); ok {
		t.Fatalf("an expired key resolved after restart")
	}

	// With removal working again, the key is pruned cleanly.
	h2.remove = os.Remove
	if removed, err := h2.Prune(time.Now()); err != nil || len(removed) != 1 {
		t.Fatalf("clean prune: removed=%v err=%v", removed, err)
	}
}

// A retain racing a prune never loses the pair it wrote: whichever runs second,
// a restart finds the key and can open it.
func TestRetainPruneRaceLosesNothing(t *testing.T) {
	for i := 0; i < 100; i++ {
		dir := t.TempDir()
		h, err := Open(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		k := newKey(t)
		id := KeyID(k.PublicKey())
		if err := h.Retain(k, time.Now().Add(-31*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _ = h.Retain(k, time.Now()) }()
		go func() { defer wg.Done(); _, _ = h.Prune(time.Now()) }()
		wg.Wait()

		h2, err := Open(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, ok := h2.Resolve(id); !ok {
			t.Fatalf("iteration %d: a retain/prune race lost the key across restart", i)
		}
	}
}
