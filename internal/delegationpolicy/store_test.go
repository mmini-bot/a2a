package delegationpolicy

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func signedPolicy(t *testing.T, f fixture, mutate func(p *Policy)) []byte {
	t.Helper()
	p := f.policy
	p.Rules = []Rule{f.policy.Rules[0]}
	if mutate != nil {
		mutate(&p)
	}
	raw, err := Sign(&p, f.policyKey)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return raw
}

// chain returns policies 1..n as signed documents, each a valid successor of
// the previous.
func chain(t *testing.T, f fixture, n int) [][]byte {
	t.Helper()
	out := make([][]byte, 0, n)
	prev := ""
	for seq := int64(1); seq <= int64(n); seq++ {
		s := seq
		pr := prev
		raw := signedPolicy(t, f, func(p *Policy) { p.Seq = s; p.Prev = pr })
		out = append(out, raw)
		v, err := Verify(raw, f.policyPub)
		if err != nil {
			t.Fatalf("verify seq %d: %v", seq, err)
		}
		prev, err = v.Digest()
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func digestOf(t *testing.T, raw []byte, pub ed25519.PublicKey) string {
	t.Helper()
	v, err := Verify(raw, pub)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	d, err := v.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestStoreInstallChain(t *testing.T) {
	f := newFixture(t)
	dir := privateTestDir(t)
	s, err := CreateStore(dir, filepath.Join(privateTestDir(t), "checkpoint"), testStoreKey(), f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	if head, err := s.Head(); err != nil || head != nil {
		t.Fatalf("empty store head: %v %v", head, err)
	}
	raws := chain(t, f, 3)
	for i, raw := range raws {
		got, err := s.Install(raw, f.policyPub)
		if err != nil {
			t.Fatalf("install %d: %v", i+1, err)
		}
		if got.Seq != int64(i+1) {
			t.Fatalf("installed seq %d, want %d", got.Seq, i+1)
		}
	}
	head, err := s.Head()
	if err != nil || head == nil || head.Seq != 3 {
		t.Fatalf("head after chain: %+v %v", head, err)
	}
	if d, _ := head.Digest(); d != digestOf(t, raws[2], f.policyPub) {
		t.Fatalf("head digest mismatch")
	}
	// Installing the head again is a success.
	if got, err := s.Install(raws[2], f.policyPub); err != nil || got.Seq != 3 {
		t.Fatalf("reinstall head: %v %v", got, err)
	}
	seqs, err := s.History()
	if err != nil || len(seqs) != 3 || seqs[0] != 1 || seqs[2] != 3 {
		t.Fatalf("history: %v %v", seqs, err)
	}
}

func TestOpenStoreValidatesHistory(t *testing.T) {
	f := newFixture(t)
	dir := privateTestDir(t)
	s, err := CreateStore(dir, filepath.Join(privateTestDir(t), "checkpoint"), testStoreKey(), f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range chain(t, f, 3) {
		if _, err := s.Install(raw, f.policyPub); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := OpenStore(dir, s.checkpointPath, testStoreKey(), f.policyPub); err != nil {
		t.Fatal(err)
	}
	path := s.policyPath(1)
	replacement := signedPolicy(t, f, func(p *Policy) { p.Rules[0].DestinationAgent = "agent-c" })
	if err := os.WriteFile(path, replacement, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(dir, s.checkpointPath, testStoreKey(), f.policyPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("broken link: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(dir, s.checkpointPath, testStoreKey(), f.policyPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("policy directory: %v", err)
	}
}

func TestStoreFirstPolicyMustBeSeqOne(t *testing.T) {
	f := newFixture(t)
	s := createTestStore(t, privateTestDir(t), f.policyPub)
	raw := signedPolicy(t, f, func(p *Policy) { p.Seq = 2; p.Prev = "sha256:" + strings.Repeat("ab", 32) })
	if _, err := s.Install(raw, f.policyPub); !errors.Is(err, ErrGap) {
		t.Fatalf("first policy seq 2: got %v", err)
	}
	if head, err := s.Head(); err != nil || head != nil {
		t.Fatalf("store changed after refusal: %v %v", head, err)
	}
}

func TestStoreGapRollbackAndBadSuccessor(t *testing.T) {
	f := newFixture(t)
	s := createTestStore(t, privateTestDir(t), f.policyPub)
	raws := chain(t, f, 2)
	for _, raw := range raws {
		if _, err := s.Install(raw, f.policyPub); err != nil {
			t.Fatal(err)
		}
	}
	// A sequence ahead of the head plus one.
	ahead := signedPolicy(t, f, func(p *Policy) { p.Seq = 4; p.Prev = "sha256:" + strings.Repeat("cd", 32) })
	if _, err := s.Install(ahead, f.policyPub); !errors.Is(err, ErrGap) {
		t.Fatalf("ahead seq: got %v", err)
	}
	// A superseded sequence is refused.
	if _, err := s.Install(raws[0], f.policyPub); !errors.Is(err, ErrRollback) {
		t.Fatalf("rollback: got %v", err)
	}
	// A successor that does not name the head digest is refused.
	bad := signedPolicy(t, f, func(p *Policy) { p.Seq = 3; p.Prev = "sha256:" + strings.Repeat("ef", 32) })
	if _, err := s.Install(bad, f.policyPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad successor: got %v", err)
	}
	if head, _ := s.Head(); head == nil || head.Seq != 2 {
		t.Fatalf("head moved after refusals: %v", head)
	}
	if forked, _ := s.Forked(); forked {
		t.Fatal("fork marked on a non-conflicting refusal")
	}
}

func TestStoreRejectsSameRosterSeqDifferentDigest(t *testing.T) {
	f := newFixture(t)
	s := createTestStore(t, privateTestDir(t), f.policyPub)
	raw1 := signedPolicy(t, f, nil)
	if _, err := s.Install(raw1, f.policyPub); err != nil {
		t.Fatal(err)
	}
	d1 := digestOf(t, raw1, f.policyPub)
	raw2 := signedPolicy(t, f, func(p *Policy) {
		p.Seq = 2
		p.Prev = d1
		p.RosterDigest = "sha256:" + strings.Repeat("cd", 32)
	})
	if _, err := s.Install(raw2, f.policyPub); !errors.Is(err, ErrInvalid) {
		t.Fatalf("same roster_seq with a new digest: got %v", err)
	}
}

func TestStoreConflictAndFork(t *testing.T) {
	f := newFixture(t)
	s := createTestStore(t, privateTestDir(t), f.policyPub)
	raws := chain(t, f, 2)
	if _, err := s.Install(raws[0], f.policyPub); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Install(raws[1], f.policyPub); err != nil {
		t.Fatal(err)
	}
	d1 := digestOf(t, raws[0], f.policyPub)
	// Another valid successor of seq 1, with a different digest.
	other := signedPolicy(t, f, func(p *Policy) {
		p.Seq = 2
		p.Prev = d1
		p.Rules[0].DestinationAgent = "agent-c"
	})
	before := string(readBytes(t, s.checkpointPath))
	if _, err := s.Install(other, f.policyPub); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflict: got %v", err)
	}
	if forked, err := s.Forked(); err != nil || !forked {
		t.Fatalf("fork not marked: %v %v", forked, err)
	}
	if head, _ := s.Head(); head == nil || head.Seq != 2 {
		t.Fatalf("head moved on conflict: %v", head)
	}
	// While forked, even a valid successor is refused.
	raw3 := signedPolicy(t, f, func(p *Policy) {
		p.Seq = 3
		p.Prev = digestOf(t, raws[1], f.policyPub)
	})
	if _, err := s.Install(raw3, f.policyPub); !errors.Is(err, ErrForked) {
		t.Fatalf("install while forked: got %v", err)
	}
	if string(readBytes(t, s.checkpointPath)) != before {
		t.Fatal("fork changed checkpoint")
	}
	reopened, err := OpenStore(s.dir, s.checkpointPath, testStoreKey(), f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	s = reopened
	if _, err := s.Install(raw3, f.policyPub); !errors.Is(err, ErrForked) {
		t.Fatalf("fork after reopen: %v", err)
	}
	if err := s.ResolveFork(); err != nil {
		t.Fatal(err)
	}
	if forked, _ := s.Forked(); forked {
		t.Fatal("fork still marked after resolve")
	}
	if _, err := s.Install(raw3, f.policyPub); err != nil {
		t.Fatalf("install after resolve: %v", err)
	}
	if err := s.ResolveFork(); err != nil {
		t.Fatalf("resolving a clean store: %v", err)
	}
}

func TestStoreConflictAtSupersededSequence(t *testing.T) {
	f := newFixture(t)
	s := createTestStore(t, privateTestDir(t), f.policyPub)
	raws := chain(t, f, 3)
	for _, raw := range raws {
		if _, err := s.Install(raw, f.policyPub); err != nil {
			t.Fatal(err)
		}
	}
	// A conflicting valid successor of seq 1, presented after seq 3 is the head.
	conflict := signedPolicy(t, f, func(p *Policy) {
		p.Seq = 2
		p.Prev = digestOf(t, raws[0], f.policyPub)
		p.Rules[0].DestinationAgent = "agent-c"
	})
	if _, err := s.Install(conflict, f.policyPub); !errors.Is(err, ErrConflict) {
		t.Fatalf("superseded conflict: got %v", err)
	}
	if forked, err := s.Forked(); err != nil || !forked {
		t.Fatalf("fork not marked: %v %v", forked, err)
	}
	if head, _ := s.Head(); head == nil || head.Seq != 3 {
		t.Fatalf("head moved on conflict: %v", head)
	}
	// The installed history is unchanged and further installs are refused.
	if _, err := s.Install(raws[0], f.policyPub); !errors.Is(err, ErrForked) {
		t.Fatalf("install while forked: got %v", err)
	}
	if err := s.ResolveFork(); err != nil {
		t.Fatal(err)
	}
	next := signedPolicy(t, f, func(p *Policy) {
		p.Seq = 4
		p.Prev = digestOf(t, raws[2], f.policyPub)
	})
	if _, err := s.Install(next, f.policyPub); err != nil {
		t.Fatalf("install after resolve: %v", err)
	}
}

func TestStoreConcurrentConflictAndSuccessor(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < 200; i++ {
		s := createTestStore(t, privateTestDir(t), f.policyPub)
		raw1 := signedPolicy(t, f, nil)
		if _, err := s.Install(raw1, f.policyPub); err != nil {
			t.Fatal(err)
		}
		d1 := digestOf(t, raw1, f.policyPub)
		successor := signedPolicy(t, f, func(p *Policy) { p.Seq = 2; p.Prev = d1 })
		conflict := signedPolicy(t, f, func(p *Policy) { p.Rules[0].DestinationAgent = "agent-c" })
		var wg sync.WaitGroup
		var succErr, confErr error
		wg.Add(2)
		go func() { defer wg.Done(); _, succErr = s.Install(successor, f.policyPub) }()
		go func() { defer wg.Done(); _, confErr = s.Install(conflict, f.policyPub) }()
		wg.Wait()
		if !errors.Is(confErr, ErrConflict) {
			t.Fatalf("iter %d: conflict install: %v", i, confErr)
		}
		if succErr != nil && !errors.Is(succErr, ErrForked) {
			t.Fatalf("iter %d: successor install: %v", i, succErr)
		}
		head, err := s.Head()
		if err != nil || head == nil {
			t.Fatalf("iter %d: head: %v %v", i, head, err)
		}
		if succErr == nil && head.Seq != 2 {
			t.Fatalf("iter %d: successor reported success but head is %d", i, head.Seq)
		}
		if errors.Is(succErr, ErrForked) && head.Seq != 1 {
			t.Fatalf("iter %d: successor refused but head is %d", i, head.Seq)
		}
		if forked, _ := s.Forked(); !forked {
			t.Fatalf("iter %d: fork not marked", i)
		}
	}
}

func TestStoreConcurrentInstallSameSequence(t *testing.T) {
	f := newFixture(t)
	s := createTestStore(t, privateTestDir(t), f.policyPub)
	raw1 := signedPolicy(t, f, nil)
	if _, err := s.Install(raw1, f.policyPub); err != nil {
		t.Fatal(err)
	}
	d1 := digestOf(t, raw1, f.policyPub)
	a := signedPolicy(t, f, func(p *Policy) { p.Seq = 2; p.Prev = d1 })
	b := signedPolicy(t, f, func(p *Policy) {
		p.Seq = 2
		p.Prev = d1
		p.Rules[0].DestinationAgent = "agent-c"
	})
	errs := make([]error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, errs[0] = s.Install(a, f.policyPub) }()
	go func() { defer wg.Done(); _, errs[1] = s.Install(b, f.policyPub) }()
	wg.Wait()
	ok, conflict := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrConflict):
			conflict++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if ok != 1 || conflict != 1 {
		t.Fatalf("want one install and one conflict, got ok=%d conflict=%d (%v)", ok, conflict, errs)
	}
	if forked, _ := s.Forked(); !forked {
		t.Fatal("fork not marked after concurrent conflict")
	}
}

func TestStoreRefusesCorruptOrForeignFiles(t *testing.T) {
	f := newFixture(t)
	dir := privateTestDir(t)
	s := createTestStore(t, dir, f.policyPub)
	raw1 := signedPolicy(t, f, nil)
	if _, err := s.Install(raw1, f.policyPub); err != nil {
		t.Fatal(err)
	}
	// A foreign file in the store is refused rather than ignored.
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Head(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("foreign file: got %v", err)
	}
	os.Remove(filepath.Join(dir, "notes.txt"))

	// A gap in the stored chain is refused.
	os.WriteFile(filepath.Join(dir, "00000000000000000003.json"), raw1, 0o600)
	if _, err := s.Head(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("gap: got %v", err)
	}
	os.Remove(filepath.Join(dir, "00000000000000000003.json"))

	// A stored document whose seq disagrees with its file name is refused.
	os.WriteFile(filepath.Join(dir, "00000000000000000002.json"), raw1, 0o600)
	if _, err := s.Head(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("seq mismatch: got %v", err)
	}
	os.Remove(filepath.Join(dir, "00000000000000000002.json"))

	// Corrupt content is refused.
	path := filepath.Join(dir, "00000000000000000001.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Head(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("corrupt file: got %v", err)
	}
	os.WriteFile(path, raw1, 0o600)

	// A non-regular file at a policy path is refused.
	os.Remove(filepath.Join(dir, "00000000000000000002.json"))
	if err := os.Mkdir(filepath.Join(dir, "00000000000000000002.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Head(); err == nil {
		t.Fatal("directory at policy path accepted")
	}
}

func TestResolveForkWaitsForStoreLock(t *testing.T) {
	f := newFixture(t)
	s, err := CreateStore(privateTestDir(t), filepath.Join(privateTestDir(t), "checkpoint"), testStoreKey(), f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.forkPath(), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	unlock, err := lockStore(s.lockPath())
	if err != nil {
		t.Fatal(err)
	}

	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		done <- s.ResolveFork()
	}()
	<-started
	select {
	case err := <-done:
		unlock()
		t.Fatalf("ResolveFork returned while store was locked: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	forked, err := s.Forked()
	unlock()
	if err != nil || !forked {
		t.Fatalf("fork marker while locked: %v %v", forked, err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ResolveFork did not finish after unlocking")
	}
	if forked, err := s.Forked(); err != nil || forked {
		t.Fatalf("fork marker after resolution: %v %v", forked, err)
	}
}

func TestVerifiedHeadRefusesRollback(t *testing.T) {
	f := newFixture(t)
	dir := privateTestDir(t)
	s, err := CreateStore(dir, filepath.Join(privateTestDir(t), "checkpoint"), testStoreKey(), f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	raws := chain(t, f, 2)
	for _, raw := range raws {
		if _, err := s.Install(raw, f.policyPub); err != nil {
			t.Fatal(err)
		}
	}
	head, err := s.VerifiedHead()
	if err != nil || head == nil || head.Seq != 2 {
		t.Fatalf("verified head: %+v %v", head, err)
	}
	if err := os.Remove(s.policyPath(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifiedHead(); !errors.Is(err, ErrStorageRollback) {
		t.Fatalf("rollback accepted: %v", err)
	}
}
