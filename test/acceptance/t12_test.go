package acceptance

// T12: a blob chunk that authenticates but whose plaintext is not the length
// its associated data declares must be refused by the receiver, before any of
// it is written to the partial file, and must fail the transfer rather than
// leave a short or misaligned partial behind.
//
// The receiver's own check is unit-tested in internal/daemon. This test drives
// it over the real wire through both sender paths - the sender serving a GET
// (the receiver dials) and the sender pushing with PUT (the receiver cannot
// dial) - by arming a sender-side fault that declares the true chunk length in
// the associated data and seals one byte less. Everything else is the normal
// code path: the same CLI, the same daemons, the same frame reader and the same
// commit loop, so a frame that the receiver accepts here is a frame it accepts
// from a hostile peer.

import (
	"os"
	"strings"
	"testing"
	"time"
)

// t12Size is three full chunks, so the forged chunk is a middle one: a
// receiver that accepted it would have to look for chunk 2 at an offset that is
// not a chunk boundary.
const t12Size = 3 * mib

// t12FaultShot reports whether the sender really put the forged frame on the
// wire through the given path ("serving" a GET, "pushing" a PUT), and returns
// that log line.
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

// t12Refusal returns the receiver's first log line naming the length refusal.
func t12Refusal(t *testing.T, b *Bench, deadline time.Duration) string {
	t.Helper()
	end := time.Now().Add(deadline)
	for {
		for _, l := range b.B.LogLines("does not match the expected length 1048576", "chunk 1") {
			return l
		}
		if time.Now().After(end) {
			t.Fatalf("B never logged a refusal of the short chunk:\n%s", b.B.LogTail(25))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// t12AssertRefused checks the receiver's side: the message never becomes
// available, the blob never verifies, nothing reaches the verified store, and
// the resume point stays on the last chunk that was accepted before the forged
// one, with no byte of the forged chunk on disk.
func t12AssertRefused(t *testing.T, b *Bench, id, want string, boundary int64) inboxMsg {
	t.Helper()
	var m inboxMsg
	for i, delay := range []time.Duration{0, 5 * time.Second} {
		time.Sleep(delay)
		when := "at first refusal"
		if i > 0 {
			when = "5 s later"
		}
		if _, ok := findMsg(t, b.B, id, false); ok {
			t.Fatalf("%s: the message is listed in the agent inbox", when)
		}
		mm, ok := findMsg(t, b.B, id, true)
		if !ok {
			t.Fatalf("%s: message %s is not in inbox --all:\n%s", when, id, b.B.LogTail(20))
		}
		if m = mm; m.State == "AVAILABLE" || m.State == "TAKEN" {
			t.Fatalf("%s: message state is %s; a refused chunk must fail the transfer", when, m.State)
		}
		if _, err := os.Stat(blobFile(b.B, want)); err == nil {
			t.Fatalf("%s: content that failed the transfer is in the verified store", when)
		}
		if l := b.B.LogLines(`"msg":"blob verified"`); len(l) != 0 {
			t.Fatalf("%s: B logged blob verified: %s", when, l[0])
		}
		if l := b.B.LogLines(`"msg":"message available"`); len(l) != 0 {
			t.Fatalf("%s: B logged message available: %s", when, l[0])
		}
		p, ok := readPartial(b.B, want)
		if !ok {
			t.Fatalf("%s: no partial state file for %s", when, want)
		}
		if p.Offset != boundary {
			t.Fatalf("%s: resume point %d, want it left at the last accepted chunk boundary %d", when, p.Offset, boundary)
		}
		partPath := strings.TrimSuffix(partJSON(b.B, want), ".json")
		st, err := os.Stat(partPath)
		if err != nil {
			t.Fatalf("%s: partial file %s: %v", when, partPath, err)
		}
		if st.Size() != boundary {
			t.Fatalf("%s: partial file holds %d bytes, want exactly the %d bytes of the last accepted chunk (no part of the forged chunk)",
				when, st.Size(), boundary)
		}
	}
	return m
}

// T12 pull: the receiver dials the sender, which serves the frames on GET.
func TestT12ShortChunkRefusedPull(t *testing.T) {
	t.Parallel()
	b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true, EnvA: []string{"A2A_FAULT_SHORT_BLOB_CHUNK=1"}})
	b.WaitReady()
	src := t.TempDir() + "/src-3MiB.bin"
	want := makeFile(t, src, t12Size)
	id := sendFile(t, b.A, src)

	shot := t12FaultShot(t, b, "serving", 120*time.Second)
	refused := t12Refusal(t, b, 120*time.Second)
	m := t12AssertRefused(t, b, id, want, mib)
	if !strings.Contains(m.BlobError, "does not match the expected length 1048576") || !strings.Contains(m.BlobError, "chunk 1") {
		t.Fatalf("B's blob_error does not name the length refusal: %q", m.BlobError)
	}
	if s := b.A.StatusOf(id); s.State != "ACCEPTED" {
		t.Fatalf("sender state %s, want ACCEPTED (the envelope was accepted; the blob never completed)", s.State)
	}
	t.Logf("T12 PULL PASS: sender sealed chunk 1 one byte short of its declared 1048576 (%s)", shot)
	t.Logf("B refused it: %s", refused)
	t.Logf("message stays %s, not in the agent inbox, resume point 1 MiB, partial file exactly 1 MiB, blob_error: %s", m.State, m.BlobError)
}

// T12 push: the receiver cannot dial the sender, so the sender pushes the
// frames in a PUT body; the forged frame must be refused there too.
func TestT12ShortChunkRefusedPush(t *testing.T) {
	t.Parallel()
	// A listens on a black-hole address, so B cannot dial it and only a push can
	// move the blob. There is no WaitReady here on purpose: in this topology one
	// side genuinely cannot reach the other, and the bench readiness check waits
	// for both directions.
	b := NewLocalBench(t, PairOptions{SealA: true, ListenB: true, EnvA: []string{"A2A_FAULT_SHORT_BLOB_CHUNK=1"}})
	waitMode(t, b.A, "b", "I_DIAL", 70*time.Second)
	waitMode(t, b.B, "a", "THEY_DIAL", 70*time.Second)
	src := t.TempDir() + "/src-3MiB.bin"
	want := makeFile(t, src, t12Size)
	id := sendFile(t, b.A, src)

	shot := t12FaultShot(t, b, "pushing", 120*time.Second)
	refused := t12Refusal(t, b, 120*time.Second)
	m := t12AssertRefused(t, b, id, want, mib)
	t.Logf("T12 PUSH PASS: sender sealed chunk 1 one byte short of its declared 1048576 (%s)", shot)
	t.Logf("B refused it while reading the PUT body: %s", refused)
	t.Logf("message stays %s, not in the agent inbox, resume point 1 MiB, partial file exactly 1 MiB", m.State)
}
