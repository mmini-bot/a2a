package acceptance

// T12: a blob chunk that authenticates but whose plaintext is not the length
// its associated data declares must be refused by the receiver, before any of
// it is written to the partial file, and must fail the transfer rather than
// leave a short or misaligned partial behind.
//
// The receiver's own checks are unit-tested in internal/blob and
// internal/daemon. This test drives them over the real wire through both
// sender paths - the sender serving a GET (the receiver dials) and the sender
// pushing with PUT (the receiver cannot dial) - by arming a sender-side fault
// that declares the true chunk length in the associated data and seals one
// byte less. Everything else is the normal code path: the same CLI, the same
// daemons, the same frame reader and the same commit loop, so a frame that the
// receiver accepts here is a frame it accepts from a hostile peer.
//
// What it pins is the outcome, not a phrase: after the receiver has had a
// bounded time to finish, the message is not available, nothing is in the
// verified store, and the resume point and the partial file are on the last
// accepted chunk boundary. Those assertions always run. A recorded refusal is
// required as supporting evidence and is matched by meaning (it names chunk 1
// and speaks of a length), so a reworded refusal still passes. Two receiver
// checks refuse such a chunk (blob.OpenChunk and the second check in
// commitFrames); they are redundant by design, and this test passes with
// either one in place.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// t12Size is three full chunks, so the forged chunk is a middle one: a
// receiver that accepted it would have to look for chunk 2 at an offset that is
// not a chunk boundary.
const t12Size = 3 * mib

// t12SettleBound is how long the receiver gets, after the forged frame is on
// the wire, to refuse or install. A refusal takes well under a second; the
// bound covers a retry and a slow host.
const t12SettleBound = 90 * time.Second

// t12FaultShot waits until the sender really put the forged frame on the wire
// through the given path ("serving" a GET, "pushing" a PUT), and returns that
// log line. Without it the test would prove nothing, so this is a precondition,
// not the outcome.
func t12FaultShot(t *testing.T, b *Bench, path string, deadline time.Duration) string {
	t.Helper()
	line := "FAULT: " + path + " a blob chunk shorter than its declared length"
	end := time.Now().Add(deadline)
	for {
		if l := b.A.LogLines(line, `"chunk":1`); len(l) > 0 {
			return l[0]
		}
		if time.Now().After(end) {
			t.Fatalf("the sender never put a short chunk on the wire through the %s path within %s:\n%s",
				path, deadline, b.A.LogTail(20))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// meansLengthRefusal reports whether s says that chunk 1 was refused for its
// length, whatever the exact words.
func meansLengthRefusal(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(l, "chunk 1") && strings.Contains(l, "length")
}

// t12RefusalEvidence returns the receiver's record of refusing chunk 1 of this
// message for its length: a log line about the message, or the message's
// blob_error. Empty if there is none.
func t12RefusalEvidence(t *testing.T, b *Bench, id string) string {
	t.Helper()
	for _, l := range b.B.LogLines(id) {
		if meansLengthRefusal(l) {
			return l
		}
	}
	if m, ok := findMsg(t, b.B, id, true); ok && meansLengthRefusal(m.BlobError) {
		return "blob_error: " + m.BlobError
	}
	return ""
}

// t12Installed reports whether the receiver installed the content or made the
// message available, which it must never do here.
func t12Installed(t *testing.T, b *Bench, id, want string) bool {
	t.Helper()
	if _, err := os.Stat(blobFile(b.B, want)); err == nil {
		return true
	}
	m, ok := findMsg(t, b.B, id, true)
	return ok && (m.State == "AVAILABLE" || m.State == "TAKEN")
}

// t12Observed describes the receiver's state for a failure message.
func t12Observed(t *testing.T, b *Bench, id, want string) string {
	t.Helper()
	m, ok := findMsg(t, b.B, id, true)
	_, stored := os.Stat(blobFile(b.B, want))
	p, havePartial := readPartial(b.B, want)
	size := int64(-1)
	if st, err := os.Stat(strings.TrimSuffix(partJSON(b.B, want), ".json")); err == nil {
		size = st.Size()
	}
	return fmt.Sprintf("message listed=%v state=%q blob_error=%q; verified store has it=%v; resume point present=%v at %d; partial file %d bytes",
		ok, m.State, m.BlobError, stored == nil, havePartial, p.Offset, size)
}

// t12Settle waits up to bound for the receiver to settle: it refused chunk 1
// for its length, or it installed the content. It returns which, with the
// evidence, or "neither".
func t12Settle(t *testing.T, b *Bench, id, want string, bound time.Duration) (outcome, evidence string) {
	t.Helper()
	end := time.Now().Add(bound)
	for {
		if t12Installed(t, b, id, want) {
			return "installed", ""
		}
		if ev := t12RefusalEvidence(t, b, id); ev != "" {
			return "refused", ev
		}
		if time.Now().After(end) {
			return "neither", ""
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// t12AssertOutcome always checks what matters, at the moment the receiver
// settled and again 5 s later: the message is not in the agent inbox and is
// neither AVAILABLE nor TAKEN, nothing is in the verified store, the receiver
// never logged that the blob verified or that the message became available,
// and the resume point and the partial file are exactly at the last accepted
// chunk boundary - no byte of the forged chunk on disk. Then it requires the
// refusal as supporting evidence.
func t12AssertOutcome(t *testing.T, b *Bench, id, want string, boundary int64, outcome, evidence string) inboxMsg {
	t.Helper()
	switch outcome {
	case "installed":
		t.Errorf("the receiver installed content from a transfer with a forged chunk: %s", t12Observed(t, b, id, want))
	case "neither":
		t.Errorf("within %s the receiver neither refused nor installed: %s", t12SettleBound, t12Observed(t, b, id, want))
	}
	var m inboxMsg
	for i, delay := range []time.Duration{0, 5 * time.Second} {
		time.Sleep(delay)
		when := "when the receiver settled"
		if i > 0 {
			when = "5 s later"
		}
		if _, ok := findMsg(t, b.B, id, false); ok {
			t.Errorf("%s: the message is listed in the agent inbox", when)
		}
		mm, ok := findMsg(t, b.B, id, true)
		if !ok {
			t.Errorf("%s: message %s is not in inbox --all", when, id)
		}
		if m = mm; m.State == "AVAILABLE" || m.State == "TAKEN" {
			t.Errorf("%s: message state is %s; a refused chunk must fail the transfer", when, m.State)
		}
		if _, err := os.Stat(blobFile(b.B, want)); err == nil {
			t.Errorf("%s: content that failed the transfer is in the verified store", when)
		}
		if l := b.B.LogLines(`"msg":"blob verified"`); len(l) != 0 {
			t.Errorf("%s: B logged blob verified: %s", when, l[0])
		}
		if l := b.B.LogLines(`"msg":"message available"`); len(l) != 0 {
			t.Errorf("%s: B logged message available: %s", when, l[0])
		}
		if p, ok := readPartial(b.B, want); !ok {
			t.Errorf("%s: no resume point for %s (state: %s)", when, want, t12Observed(t, b, id, want))
		} else if p.Offset != boundary {
			t.Errorf("%s: resume point %d, want it left at the last accepted chunk boundary %d", when, p.Offset, boundary)
		}
		partPath := strings.TrimSuffix(partJSON(b.B, want), ".json")
		if st, err := os.Stat(partPath); err != nil {
			t.Errorf("%s: partial file %s: %v", when, partPath, err)
		} else if st.Size() != boundary {
			t.Errorf("%s: partial file holds %d bytes, want exactly the %d bytes of the last accepted chunk (no part of the forged chunk)",
				when, st.Size(), boundary)
		}
	}
	if evidence == "" {
		evidence = t12RefusalEvidence(t, b, id)
	}
	if evidence == "" {
		t.Errorf("the receiver recorded no refusal of chunk 1 for its length, in its log or in the message's blob_error")
	}
	return m
}

// T12 pull: the receiver dials the sender, which serves the frames on GET.
func TestT12ShortChunkRefusedPull(t *testing.T) {
	t.Parallel()
	srcDir := t.TempDir()
	b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true, EnvA: []string{"A2A_FAULT_SHORT_BLOB_CHUNK=1"}, AttachRoot: srcDir})
	b.WaitReady()
	src := filepath.Join(srcDir, "src-3MiB.bin")
	want := makeFile(t, src, t12Size)
	id := sendFile(t, b.A, src)

	shot := t12FaultShot(t, b, "serving", 120*time.Second)
	outcome, evidence := t12Settle(t, b, id, want, t12SettleBound)
	m := t12AssertOutcome(t, b, id, want, mib, outcome, evidence)
	if !meansLengthRefusal(m.BlobError) {
		t.Errorf("B's blob_error does not say chunk 1 was refused for its length: %q", m.BlobError)
	}
	if s := b.A.StatusOf(id); s.State != "ACCEPTED" {
		t.Errorf("sender state %s, want ACCEPTED (the envelope was accepted; the blob never completed)", s.State)
	}
	if !t.Failed() {
		t.Logf("T12 PULL PASS: sender sealed chunk 1 one byte short of its declared 1048576 (%s)", shot)
		t.Logf("B refused it: %s", evidence)
		t.Logf("message stays %s, not in the agent inbox, resume point 1 MiB, partial file exactly 1 MiB, blob_error: %s", m.State, m.BlobError)
	}
}

// T12 push: the receiver cannot dial the sender, so the sender pushes the
// frames in a PUT body; the forged frame must be refused there too.
func TestT12ShortChunkRefusedPush(t *testing.T) {
	t.Parallel()
	// A listens on a black-hole address, so B cannot dial it and only a push can
	// move the blob. There is no WaitReady here on purpose: in this topology one
	// side genuinely cannot reach the other, and the bench readiness check waits
	// for both directions.
	srcDir := t.TempDir()
	b := NewLocalBench(t, PairOptions{SealA: true, ListenB: true, EnvA: []string{"A2A_FAULT_SHORT_BLOB_CHUNK=1"}, AttachRoot: srcDir})
	waitMode(t, b.A, "b", "I_DIAL", 70*time.Second)
	waitMode(t, b.B, "a", "THEY_DIAL", 70*time.Second)
	src := filepath.Join(srcDir, "src-3MiB.bin")
	want := makeFile(t, src, t12Size)
	id := sendFile(t, b.A, src)

	shot := t12FaultShot(t, b, "pushing", 120*time.Second)
	outcome, evidence := t12Settle(t, b, id, want, t12SettleBound)
	m := t12AssertOutcome(t, b, id, want, mib, outcome, evidence)
	if !t.Failed() {
		t.Logf("T12 PUSH PASS: sender sealed chunk 1 one byte short of its declared 1048576 (%s)", shot)
		t.Logf("B refused it while reading the PUT body: %s", evidence)
		t.Logf("message stays %s, not in the agent inbox, resume point 1 MiB, partial file exactly 1 MiB", m.State)
	}
}
