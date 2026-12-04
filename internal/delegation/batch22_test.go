package delegation

// Batch twenty-two, item 14: a chain is history, and it is verified against the
// roster that applied when it was made. Resolving today's keys for yesterday's
// hop reports a signature failure for a document that was correct then.

import (
	"crypto/ed25519"
	"testing"
)

func TestAChainIsVerifiedAgainstTheRosterItWasIssuedUnder(t *testing.T) {
	keys := newTestKeys(t, "keeper", "steward", "worker")
	sink := &auditSink{}
	l, err := Open(t.TempDir(), keys.lookup, sink.sink)
	if err != nil {
		t.Fatal(err)
	}
	// The grant was issued under roster sequence 3. Sequence 1 is a different
	// roster the test's lookup also knows, with different key material: using
	// it is the mistake this item is about.
	facts := &fakeFacts{
		seqs:    map[uint64][]string{3: keys.names()},
		keepers: map[uint64]string{3: "keeper"},
		keys:    keys,
		cur:     3,
	}
	l.SetRosterFacts(facts)
	l.SetClearance(testClearance)

	g := &Grant{Keeper: "keeper", Requester: "steward", Purpose: "settle a reconciliation query",
		Dataset: testDataset, Slice: grantSlice(), RosterSeq: 3, ExpiresAt: inHour(),
		Redelegate: true, Allow: []string{"worker"}}
	raw, err := SignGrant(g, keys.m["keeper"])
	if err != nil {
		t.Fatal(err)
	}
	gid, err := l.AddGrant(raw)
	if err != nil {
		t.Fatal(err)
	}
	rid, err := delegate(t, l, signedRecord(t, keys, "steward", &Record{Grant: gid, Worker: "worker", Slice: recordSlice()}))
	if err != nil {
		t.Fatal(err)
	}

	var asked []uint64
	lookup := func(seq uint64, node string) (ed25519.PublicKey, bool) {
		asked = append(asked, seq)
		if seq != 3 {
			return nil, false
		}
		return keys.lookup(node)
	}
	c, err := l.ChainOfVerified(rid, lookup)
	if err != nil {
		t.Fatalf("a chain issued under roster seq 3 was refused: %v", err)
	}
	if c.Grant.RosterSeq != 3 {
		t.Fatalf("the chain names roster seq %d, want 3", c.Grant.RosterSeq)
	}
	if len(asked) != 2 {
		t.Fatalf("the lookup was asked %d time(s), want the keeper and the delegator: %v", len(asked), asked)
	}
	for _, seq := range asked {
		if seq != 3 {
			t.Fatalf("the lookup was asked for roster seq %d; the grant was issued under 3", seq)
		}
	}

	// And a lookup that only knows today's roster refuses the chain as a
	// roster problem, not as a bad signature.
	_, err = l.ChainOfVerified(rid, func(seq uint64, node string) (ed25519.PublicKey, bool) {
		if seq != 9 {
			return nil, false
		}
		return keys.lookup(node)
	})
	if err == nil {
		t.Fatal("a chain whose roster the node does not hold was verified anyway")
	}
	if !contains(err.Error(), "roster seq 3") {
		t.Fatalf("the refusal %q does not name the roster that applied", err)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
