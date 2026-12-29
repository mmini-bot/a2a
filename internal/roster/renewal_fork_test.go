package roster

import (
	"bytes"
	"errors"
	"testing"
)

func TestRenewalHistoryRawRefusesUnresolvedFork(t *testing.T) {
	c := newChain(t, 12)
	s := storeAt(t, c, 10)
	if ok, err := s.Install(c.at(11), nil); !ok || err != nil {
		t.Fatalf("setup: install seq 11: ok=%v err=%v", ok, err)
	}
	if raw, err := s.RenewalHistoryRaw(10); err != nil || !bytes.Equal(raw, c.at(10)) {
		t.Fatalf("RenewalHistoryRaw(10) without a fork = %v, want authenticated history", err)
	}
	if _, err := s.Install(c.alt(t, 10, "rival"), nil); !errors.Is(err, ErrFork) {
		t.Fatalf("recording a fork: got %v, want ErrFork", err)
	}
	if s.Fork() == nil {
		t.Fatal("no unresolved fork recorded")
	}
	if raw, err := s.RenewalHistoryRaw(10); err == nil || raw != nil {
		t.Fatalf("RenewalHistoryRaw(10) under a fork = %q, %v; want nil and an error", raw, err)
	}
	// The exact-history API is unchanged; only the renewal exception refuses.
	if raw, err := s.Get(10); err != nil || !bytes.Equal(raw, c.at(10)) {
		t.Fatalf("Get(10) under a fork = %v, want authenticated history", err)
	}
}
