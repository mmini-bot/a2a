package acceptance

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// statusDump is what a human would type to see why a message is stuck.
func statusDump(b *Bench) string {
	aso, ase, _ := b.A.Run("status")
	bso, bse, _ := b.B.Run("status")
	return "a2a status on a:\n" + aso + ase + "a2a status on b:\n" + bso + bse
}

func waitAvailable(t *testing.T, b *Bench, id string, timeout time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for {
		if m, ok := findMsg(t, b.B, id, false); ok && m.State == "AVAILABLE" {
			return time.Since(start)
		}
		if time.Since(start) > timeout {
			m, _ := findMsg(t, b.B, id, true)
			t.Fatalf("file never became AVAILABLE at B within %s (B state %s, blob_wait %q)\n%s\n%s\n%s",
				timeout, m.State, m.BlobWait, statusDump(b), b.A.LogTail(15), b.B.LogTail(15))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func jsonField[T any](t *testing.T, line, field string) T {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Fatalf("bad log line: %s", line)
	}
	var v T
	if err := json.Unmarshal(m[field], &v); err != nil {
		t.Fatalf("log line has no %s: %s", field, line)
	}
	return v
}

// T9 one-way file: a file must cross a one-way pair in either direction.
func TestT9OneWayFile(t *testing.T) {
	t.Parallel()

	// The field failure: the receiver cannot dial the sender (the sender's
	// inbound is unreachable), so only a sender push can deliver the blob.
	// The transfer is interrupted at 50% by killing the receiver and resumed.
	t.Run("push-receiver-cannot-dial-sender", func(t *testing.T) {
		t.Parallel()
		const size = 50 * mib
		b := NewLocalBench(t, PairOptions{SealA: true, ListenB: true})
		sealErr := dialProbe(b.A.Advertised)
		if sealErr == nil {
			t.Fatalf("A's advertised address %s accepted a TCP connection: the receiver CAN dial the sender", b.A.Advertised)
		}
		if err := dialProbe(b.B.Listen); err != nil {
			t.Fatalf("control dial to B's listener %s failed: %v", b.B.Listen, err)
		}
		waitMode(t, b.A, "b", "I_DIAL", 70*time.Second)
		waitMode(t, b.B, "a", "THEY_DIAL", 70*time.Second)
		refused := b.B.LogLines(`"msg":"probe failed"`, `"peer":"a"`, "connection refused")
		if len(refused) == 0 {
			t.Fatal("B's probe of A did not fail at the socket level (no 'connection refused' probe line)")
		}

		src := filepath.Join(b.Dir, "src-50MiB.bin")
		want := makeFile(t, src, size)
		id := sendFile(t, b.A, src)
		b.A.WaitState(id, 10*time.Second, "ACCEPTED", "BLOB_WAITING")

		// Interrupt at 50% of real progress: B's committed offset.
		var seen partial
		for end := time.Now().Add(2 * time.Minute); ; time.Sleep(2 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("push never reached 50%% (last committed %d)\n%s", seen.Offset, statusDump(b))
			}
			if p, ok := readPartial(b.B, want); ok {
				seen = p
				if p.Offset >= size/2 {
					break
				}
			}
		}
		b.B.KillDaemon()
		killedAt := time.Now()
		committed, ok := readPartial(b.B, want)
		if !ok || committed.Offset <= 0 || committed.Offset >= size {
			t.Fatalf("after kill: part.json %+v", committed)
		}
		// A's interrupted PUT must end before its counter is read.
		for end := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			fails := 0
			for _, l := range b.A.LogLines(`"msg":"blob push failed"`) {
				if logTime(t, l).After(killedAt) {
					fails++
				}
			}
			if fails > 0 {
				break
			}
			if time.Now().After(end) {
				t.Fatal("A never noticed the receiver went away")
			}
		}
		pushedBefore := b.A.blobStats(t).Pushed[want]
		b.B.StartDaemon()
		el := waitAvailable(t, b, id, 3*time.Minute)

		// Resume really started at the committed offset, on both sides.
		var sess, firstWin string
		for _, l := range b.B.LogLines(`"msg":"blob push session opened"`, want) {
			if logTime(t, l).After(killedAt) && sess == "" {
				sess = l
			}
		}
		for _, l := range b.A.LogLines(`"msg":"blob push window"`, want) {
			if logTime(t, l).After(killedAt) && firstWin == "" && jsonField[int64](t, l, "receiver_committed") > 0 {
				firstWin = l
			}
		}
		if sess == "" || jsonField[int64](t, sess, "committed_offset") != committed.Offset {
			t.Fatalf("push session after restart did not report committed offset %d: %s", committed.Offset, sess)
		}
		if firstWin == "" || jsonField[int64](t, firstWin, "range_start") != committed.Offset {
			t.Fatalf("first push window after restart did not start at %d: %s", committed.Offset, firstWin)
		}
		resume := b.A.LogLines(`"msg":"blob push resume"`, want)
		if len(resume) == 0 || jsonField[int64](t, resume[len(resume)-1], "offset") != committed.Offset {
			t.Fatalf("A's push resume line does not name offset %d: %v", committed.Offset, resume)
		}
		// Direction: only pushes. A never served a GET; B never dialled anyone.
		if l := b.A.LogLines(`"msg":"blob served"`); len(l) != 0 {
			t.Fatalf("A served a GET, so B reached A: %s", l[0])
		}
		if l := b.B.LogLines(`"msg":"peer connection opened"`, `"dir":"outbound"`); len(l) != 0 {
			t.Fatalf("B opened an outbound connection: %s", l[0])
		}
		if l := b.B.LogLines(`"msg":"blob verified"`, `"via":"push"`); len(l) != 1 {
			t.Fatalf("want one 'blob verified via push' line on B, got %d", len(l))
		}
		got, n := sha256File(t, blobFile(b.B, want))
		if got != want || n != size {
			t.Fatalf("hash %s (%d bytes), want %s", got, n, want)
		}
		// Bytes counted in A's HTTP layer (PUT bodies) and on A's sockets.
		pushedTotal := b.A.blobStats(t).Pushed[want]
		recv2 := b.B.blobStats(t).Received[want]
		wireA, connsA, err := b.A.WireTotal()
		if err != nil {
			t.Fatal(err)
		}
		limit := int64(float64(size) * 1.2)
		if pushedTotal >= limit || wireA >= limit {
			t.Fatalf("too many bytes: pushed %d, A socket bytes %d, limit %d", pushedTotal, wireA, limit)
		}
		t.Logf("log b %s", refused[0])
		t.Logf("log b %s", sess)
		t.Logf("log a %s", firstWin)
		t.Logf("T9 PUSH PASS: B cannot dial A (dial %s -> %v; B probe refused; modes a=I_DIAL b=THEY_DIAL); %d-byte file pushed by A; "+
			"B killed at committed offset %d (%.1f%%), resumed at %d; AVAILABLE %s after restart; hash %s matches; "+
			"A PUT frame bytes: %d before kill + %d after = %d (%.3fx of %d); B committed after restart %d + before kill %d (part.json); "+
			"A all peer-connection bytes in+out over %d conns: %d (%.3fx); A served 0 GETs, B opened 0 outbound connections",
			b.A.Advertised, sealErr, size, committed.Offset, 100*float64(committed.Offset)/size, committed.Offset,
			el.Round(time.Millisecond), want, pushedBefore, pushedTotal-pushedBefore, pushedTotal, float64(pushedTotal)/size, int64(size),
			recv2, committed.WireBytes, connsA, wireA, float64(wireA)/size)
	})

	// The other direction (T3's 200 MiB with the receiver's inbound
	// unreachable): the sender cannot dial the receiver, so the receiver pulls.
	t.Run("pull-sender-cannot-dial-receiver-200MiB", func(t *testing.T) {
		t.Parallel()
		const size = 200 * mib
		b := NewLocalBench(t, PairOptions{ListenA: true, SealB: true})
		sealErr := dialProbe(b.B.Advertised)
		if sealErr == nil {
			t.Fatalf("B's advertised address %s accepted a TCP connection: the sender CAN dial the receiver", b.B.Advertised)
		}
		if err := dialProbe(b.A.Listen); err != nil {
			t.Fatalf("control dial to A's listener %s failed: %v", b.A.Listen, err)
		}
		waitMode(t, b.A, "b", "THEY_DIAL", 70*time.Second)
		waitMode(t, b.B, "a", "I_DIAL", 70*time.Second)
		src := filepath.Join(b.Dir, "src-200MiB.bin")
		want := makeFile(t, src, size)
		id := sendFile(t, b.A, src)
		el := waitAvailable(t, b, id, 3*time.Minute)
		if l := b.A.LogLines(`"msg":"blob push`); len(l) != 0 {
			t.Fatalf("A pushed although it cannot dial B: %s", l[0])
		}
		if l := b.A.LogLines(`"msg":"peer connection opened"`, `"dir":"outbound"`); len(l) != 0 {
			t.Fatalf("A opened an outbound connection: %s", l[0])
		}
		if l := b.B.LogLines(`"msg":"blob verified"`, `"via":"pull"`); len(l) != 1 {
			t.Fatalf("want one 'blob verified via pull' line on B, got %d", len(l))
		}
		got, n := sha256File(t, blobFile(b.B, want))
		if got != want || n != size {
			t.Fatalf("hash %s (%d bytes), want %s", got, n, want)
		}
		t.Logf("T9 PULL PASS: A cannot dial B (dial %s -> %v; modes a=THEY_DIAL b=I_DIAL); %d-byte file pulled by B with GET; "+
			"AVAILABLE %s after send; hash %s matches; A pushed nothing, A opened 0 outbound connections",
			b.B.Advertised, sealErr, size, el.Round(time.Millisecond), want)
	})
}

// A file whose blob cannot move must not sit silently in ACCEPTED: both sides
// show BLOB_WAITING with the reason and its age, in logs and in `a2a status`.
func TestBlobWaitingVisible(t *testing.T) {
	t.Parallel()
	b := NewLocalBench(t, PairOptions{SealA: true, ListenB: true, EnvA: []string{"A2A_FAULT_NO_BLOB_PUSH=1"}})
	waitMode(t, b.A, "b", "I_DIAL", 70*time.Second)
	waitMode(t, b.B, "a", "THEY_DIAL", 70*time.Second)
	src := filepath.Join(b.Dir, "src-4MiB.bin")
	makeFile(t, src, 4*mib)
	id := sendFile(t, b.A, src)
	sent := time.Now()
	var m inboxMsg
	var full struct {
		BlobWait     string `json:"blob_wait"`
		BlobWaitAgeS int64  `json:"blob_wait_age_s"`
	}
	for end := time.Now().Add(60 * time.Second); ; time.Sleep(250 * time.Millisecond) {
		var in []json.RawMessage
		b.B.MustJSON(&in, "inbox", "--all")
		for _, raw := range in {
			json.Unmarshal(raw, &m)
			if m.MsgID == id {
				json.Unmarshal(raw, &full)
				break
			}
		}
		if m.MsgID == id && m.State == "BLOB_WAITING" {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("B never left ACCEPTED: state %s\n%s", m.State, statusDump(b))
		}
	}
	waited := time.Since(sent)
	if !strings.Contains(full.BlobWait, "cannot dial a") || !strings.Contains(full.BlobWait, "must push") || full.BlobWaitAgeS < 15 {
		t.Fatalf("B's reason/age not explicit: %q age %d", full.BlobWait, full.BlobWaitAgeS)
	}
	var st []struct {
		State        string `json:"state"`
		BlobWait     string `json:"blob_wait"`
		BlobWaitAgeS int64  `json:"blob_wait_age_s"`
	}
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(250 * time.Millisecond) {
		b.A.MustJSON(&st, "status", id)
		if st[0].State == "BLOB_WAITING" {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("A never left ACCEPTED: %+v", st)
		}
	}
	if !strings.Contains(st[0].BlobWait, "this node must push") {
		t.Fatalf("A's reason not explicit: %q", st[0].BlobWait)
	}
	aso, _, _ := b.A.Run("status")
	bso, _, _ := b.B.Run("status")
	if !strings.Contains(aso, "STUCK") || !strings.Contains(bso, "STUCK") || !strings.Contains(bso, "(incoming)") {
		t.Fatalf("a2a status does not flag the stuck message:\n%s", statusDump(b))
	}
	wa, wb := b.A.LogLines(`"msg":"blob waiting"`, id), b.B.LogLines(`"msg":"blob waiting"`, id)
	if len(wa) == 0 || len(wb) == 0 {
		t.Fatalf("no 'blob waiting' log line (a %d, b %d)", len(wa), len(wb))
	}
	t.Logf("log a %s", wa[0])
	t.Logf("log b %s", wb[0])
	t.Logf("a2a status on b:\n%s", bso)
	t.Logf("a2a status on a:\n%s", aso)
	t.Logf("BLOB_WAITING PASS: with the sender's push disabled and the receiver unable to dial it, B left ACCEPTED for BLOB_WAITING "+
		"%s after send (age %ds, reason %q); A shows BLOB_WAITING (%q); both logged it; a2a status prints STUCK on both sides",
		waited.Round(time.Millisecond), full.BlobWaitAgeS, full.BlobWait, st[0].BlobWait)
}
