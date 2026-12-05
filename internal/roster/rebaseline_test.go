package roster

// A re-baseline is the supported way out of an in-place upgrade whose signed
// form changed: the old history's prev links name identities this build no
// longer computes, so the chain cannot be walked below the upgrade point. The
// tests here build exactly that shape (a version that names a different parent
// than the file kept below it holds - the observable symptom of the canonical
// form changing) and check that rebaseline is a narrow, audited confession: it
// refuses an intact chain, a one-key signing set, and a standing fork, and the
// chain verifies from the baseline roster forward afterwards.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// seedHistory lays raws on disk as a node that accepted them holds them: one
// history file per version and the newest as current.json, then opens the
// store over them.
func seedHistory(t *testing.T, kr Keyring, raws [][]byte) (s *Store, dir string) {
	t.Helper()
	dir = t.TempDir()
	rd := filepath.Join(dir, "roster")
	if err := os.MkdirAll(filepath.Join(rd, "history"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, raw := range raws {
		r, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rd, "history", fmt.Sprintf("%06d.json", r.Seq)), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(rd, "current.json"), raws[len(raws)-1], 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := OpenStore(dir, kr)
	if err != nil {
		t.Fatalf("opening the seeded store: %v", err)
	}
	return s, dir
}

// intactChain is a normal run of n versions under the routine pair, linked the
// way this build links them.
func intactChain(t *testing.T, k v2keys, n int) [][]byte {
	t.Helper()
	raws := make([][]byte, n)
	var prev []byte
	for seq := 1; seq <= n; seq++ {
		raw := signV2(t, k, &Roster{Nodes: []Node{{ID: "a"}, {ID: fmt.Sprintf("n%d", seq)}}}, []string{KeyCaptain, KeyMate}, prev)
		raws[seq-1] = raw
		prev = raw
	}
	return raws
}

// brokenChain is a run of n versions where the join between breakAt and
// breakAt+1 does not link: version breakAt+1 was signed against a version at
// breakAt that is not the one kept on disk. Both documents verify on their own
// signatures; only the identity the join compares differs. That is exactly what
// a chain written under a different canonical form looks like to this build.
func brokenChain(t *testing.T, k v2keys, n, breakAt int) [][]byte {
	t.Helper()
	raws := make([][]byte, n)
	var prev []byte
	for seq := 1; seq <= n; seq++ {
		p := prev
		if seq == breakAt+1 {
			var altPrev []byte
			if breakAt >= 2 {
				altPrev = raws[breakAt-2] // version breakAt-1
			}
			alt := signV2(t, k, &Roster{Nodes: []Node{{ID: "a"}, {ID: "alt"}}}, []string{KeyCaptain, KeyMate}, altPrev)
			p = alt
		}
		raw := signV2(t, k, &Roster{Nodes: []Node{{ID: "a"}, {ID: fmt.Sprintf("n%d", seq)}}}, []string{KeyCaptain, KeyMate}, p)
		raws[seq-1] = raw
		prev = raw
	}
	return raws
}

func unexplained(problems []HistoryProblem) []HistoryProblem {
	var out []HistoryProblem
	for _, p := range problems {
		if !p.Explained {
			out = append(out, p)
		}
	}
	return out
}

// A broken chain, re-baselined: no unexplained problem remains, the baseline is
// recorded with both hashes and the reason, and the chain verifies from the
// baseline roster forward - including a normal two-signature roster installed
// on top of it.
func TestRebaselineRepairsTheBreakAndTheChainVerifiesForward(t *testing.T) {
	k := newV2Keys(t)
	raws := brokenChain(t, k, 8, 7)
	s, dir := seedHistory(t, k.kr, raws)

	_, problems, err := s.VerifiedHistory()
	if err != nil {
		t.Fatal(err)
	}
	var brk *HistoryProblem
	for i := range problems {
		if !problems[i].Explained && problems[i].Seq == 7 {
			brk = &problems[i]
		}
	}
	if brk == nil {
		t.Fatalf("no unexplained break at seq 7: %+v", problems)
	}
	if brk.Expected == "" || brk.Stored == "" {
		t.Fatalf("the break does not name both hashes it compared: %+v", brk)
	}
	if brk.Expected == brk.Stored {
		t.Fatalf("the break names the same hash on both sides: %+v", brk)
	}

	why := "the signed form changed in this build; the older roster history no longer links"
	bl, err := s.Rebaseline(k.signers(KeyCaptain, KeyMate), why)
	if err != nil {
		t.Fatalf("rebaseline: %v", err)
	}
	if bl.Seq != 9 {
		t.Errorf("baseline seq = %d, want 9 (the next version above the current 8)", bl.Seq)
	}
	if bl.FailedSeq != 7 {
		t.Errorf("baseline failed_seq = %d, want 7", bl.FailedSeq)
	}
	if bl.ExpectedParent != brk.Expected || bl.StoredHash != brk.Stored {
		t.Errorf("baseline hashes = (%s, %s), want the ones the walk compared (%s, %s)",
			bl.ExpectedParent, bl.StoredHash, brk.Expected, brk.Stored)
	}
	if strings.Join(bl.Signers, ",") != KeyCaptain+","+KeyMate {
		t.Errorf("baseline signers = %v, want the routine pair", bl.Signers)
	}
	if bl.Why != why {
		t.Errorf("baseline reason = %q, want %q", bl.Why, why)
	}

	// Recorded on disk, in the audit event stream, and in memory.
	onDisk, err := os.ReadFile(filepath.Join(dir, "roster", "baseline.json"))
	if err != nil {
		t.Fatalf("reading baseline.json: %v", err)
	}
	if !bytes.Contains(onDisk, []byte(why)) || !bytes.Contains(onDisk, []byte(`"failed_seq": 7`)) {
		t.Errorf("baseline.json does not hold the reason and the failed seq: %s", onDisk)
	}
	if audit, err := os.ReadFile(filepath.Join(dir, "log", "audit.log")); err == nil {
		if !bytes.Contains(audit, []byte("roster_rebaseline")) {
			t.Errorf("the re-baseline is not in log/audit.log: %s", audit)
		}
	} else {
		t.Errorf("reading log/audit.log: %v", err)
	}
	if s.ActiveBaseline() == nil {
		t.Error("the store does not know about the baseline it just wrote")
	}

	// From here forward the chain is intact, and nothing is left unexplained.
	versions, problems, err := s.VerifiedHistory()
	if err != nil {
		t.Fatal(err)
	}
	if u := unexplained(problems); len(u) > 0 {
		t.Fatalf("after rebaseline these are still unexplained: %+v", u)
	}
	if len(versions) == 0 || versions[0].Seq != 9 {
		t.Fatalf("verified versions start at %+v, want the baseline roster at seq 9", versions)
	}

	// A normal two-signature roster installs on top and the chain verifies from
	// the baseline forward (seq 10 -> seq 9, then stop at the baseline).
	cur, curRaw := s.Current()
	next := signV2(t, k, &Roster{Nodes: append([]Node(nil), cur.Nodes...)}, []string{KeyCaptain, KeyMate}, curRaw)
	if ok, err := s.Install(next, nil); !ok || err != nil {
		t.Fatalf("a normal roster after a rebaseline: ok=%v err=%v", ok, err)
	}
	versions, problems, err = s.VerifiedHistory()
	if err != nil {
		t.Fatal(err)
	}
	if u := unexplained(problems); len(u) > 0 {
		t.Fatalf("after a normal install these are unexplained: %+v", u)
	}
	if len(versions) != 2 || versions[0].Seq != 10 || versions[1].Seq != 9 {
		t.Fatalf("verified versions = %+v, want seq 10 then the baseline at seq 9", versions)
	}

	// The baseline survives a reopen: a fresh store reads baseline.json, binds it
	// to the signed version on disk, and still trusts the chain from there.
	reopened, err := OpenStore(dir, k.kr)
	if err != nil {
		t.Fatalf("reopening the store after a rebaseline: %v", err)
	}
	if reopened.ActiveBaseline() == nil {
		t.Fatal("a reopened store lost the baseline record")
	}
	versions, problems, err = reopened.VerifiedHistory()
	if err != nil {
		t.Fatal(err)
	}
	if u := unexplained(problems); len(u) > 0 {
		t.Fatalf("a reopened store sees these as unexplained: %+v", u)
	}
	if len(versions) != 2 || versions[0].Seq != 10 || versions[1].Seq != 9 {
		t.Fatalf("a reopened store's verified versions = %+v, want seq 10 then the baseline at seq 9", versions)
	}
}

// A re-baseline is a confession: an intact chain has nothing to confess, and
// the command says so rather than quietly throwing away trusted history.
func TestRebaselineRefusesAnIntactChain(t *testing.T) {
	k := newV2Keys(t)
	s, _ := seedHistory(t, k.kr, intactChain(t, k, 5))
	_, err := s.Rebaseline(k.signers(KeyCaptain, KeyMate), "no reason to do this")
	if err == nil {
		t.Fatal("rebaseline accepted an intact chain")
	}
	if !strings.Contains(err.Error(), "verifies") {
		t.Errorf("refusal = %v; want it to say the chain verifies", err)
	}
}

// Rebaseline is not a way to sign with one key: one signature is refused by the
// signature rule, in its own words, before any baseline decision is made.
func TestRebaselineRefusesOneSignatureAsASignatureProblem(t *testing.T) {
	k := newV2Keys(t)
	s, _ := seedHistory(t, k.kr, brokenChain(t, k, 8, 7))
	_, err := s.Rebaseline(k.signers(KeyCaptain), "only the captain is around")
	if err == nil {
		t.Fatal("rebaseline signed a baseline roster with one key")
	}
	if !strings.Contains(err.Error(), "at least two signatures") {
		t.Errorf("refusal = %v; want the signature rule's words", err)
	}
	if strings.Contains(err.Error(), "verifies") || strings.Contains(err.Error(), "fork") {
		t.Errorf("refusal = %v; a one-key request must fail as a signature problem, not as a state problem", err)
	}
}

// A baseline is not a way past a fork: while a fork stands, resolving it is the
// only path, so rebaseline refuses.
func TestRebaselineRefusesWhileAForkStands(t *testing.T) {
	c := newForkChain(t)
	s := forkStore(t, c, c.a, c.b)
	if s.Fork() == nil {
		t.Fatal("the fixture did not record a fork")
	}
	_, err := s.Rebaseline([]Signer{{KeyID: KeyCaptain, Key: c.captain}, {KeyID: KeyMate, Key: c.mate}}, "trying to skip the fork")
	if !errors.Is(err, ErrFork) {
		t.Fatalf("rebaseline over a standing fork = %v, want ErrFork", err)
	}
}

// A re-baseline is a signing event like any other, and a failover note records
// one: the baseline roster carries no note, even when the roster it supersedes
// did. Keeping it would leave a failover claim on the chain long after the
// failover it describes.
func TestRebaselineClearsTheFailoverNote(t *testing.T) {
	k := newV2Keys(t)
	pair := []string{KeyCaptain, KeyMate}
	// v2 was signed against a v1 that is not the one kept on disk: the join
	// does not link, which is what a re-baseline exists for.
	alt := signV2(t, k, &Roster{Nodes: []Node{{ID: "a"}, {ID: "alt"}}}, pair, nil)
	v1 := signV2(t, k, &Roster{Nodes: []Node{{ID: "a"}, {ID: "n1"}}}, pair, nil)
	v2 := signV2(t, k, &Roster{Nodes: []Node{{ID: "a"}, {ID: "n2"}}}, pair, alt)
	note := &Failover{SignedOn: "a", CaptainLastSeen: "2026-12-04T10:11:12Z", Reason: "captain gone"}
	v3, err := Sign(&Roster{Nodes: []Node{{ID: "a"}, {ID: "n3"}}, Failover: note}, k.signers(pair...), v2, note)
	if err != nil {
		t.Fatalf("sign the version carrying the note: %v", err)
	}
	s, _ := seedHistory(t, k.kr, [][]byte{v1, v2, v3})
	cur, _ := s.Current()
	if cur == nil || cur.Failover == nil {
		t.Fatalf("the seeded current roster does not carry the note: %+v", cur)
	}

	if _, err := s.Rebaseline(k.signers(pair...), "the signed form changed in this build"); err != nil {
		t.Fatalf("rebaseline: %v", err)
	}
	after, _ := s.Current()
	if after == nil {
		t.Fatal("no current roster after the re-baseline")
	}
	if after.Failover != nil {
		t.Fatalf("the baseline roster kept the failover note: %+v", after.Failover)
	}
}
