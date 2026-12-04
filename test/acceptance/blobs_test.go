package acceptance

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const mib = 1 << 20

// makeFile writes size random bytes in 1 MiB pieces and returns the SHA-256
// computed by the test itself (independent of the code under test).
func makeFile(t *testing.T, path string, size int64) string {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, mib)
	for left := size; left > 0; left -= mib {
		n := int64(mib)
		if left < n {
			n = left
		}
		if _, err := rand.Read(buf[:n]); err != nil {
			t.Fatal(err)
		}
		f.Write(buf[:n])
		h.Write(buf[:n])
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func sha256File(t *testing.T, path string) (string, int64) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		t.Fatal(err)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), n
}

func blobFile(h *Host, hash string) string {
	x := strings.TrimPrefix(hash, "sha256:")
	return filepath.Join(h.Dir, "blobs", "sha256", x[:2], x)
}

func partJSON(h *Host, hash string) string {
	return filepath.Join(h.Dir, "blobs", "partial", strings.TrimPrefix(hash, "sha256:")+".part.json")
}

type partial struct {
	Offset    int64 `json:"offset"`
	WireBytes int64 `json:"wire_bytes"`
	Sessions  int   `json:"sessions"`
}

func readPartial(h *Host, hash string) (partial, bool) {
	var p partial
	b, err := os.ReadFile(partJSON(h, hash))
	if err != nil || json.Unmarshal(b, &p) != nil {
		return p, false
	}
	return p, true
}

type blobStats struct {
	Served   map[string]int64 `json:"served_wire_bytes"`
	Pushed   map[string]int64 `json:"pushed_wire_bytes"`
	Received map[string]int64 `json:"received_wire_bytes"`
}

func (h *Host) blobStats(t *testing.T) blobStats {
	t.Helper()
	var s blobStats
	if err := h.LocalGET("/local/v1/blobstats", &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func (h *Host) maxRSS(t *testing.T) int64 {
	t.Helper()
	var hl map[string]any
	if err := h.LocalGET("/local/v1/health", &hl); err != nil {
		t.Fatal(err)
	}
	v, _ := hl["max_rss_bytes"].(float64)
	return int64(v)
}

type inboxMsg struct {
	MsgID     string `json:"msg_id"`
	State     string `json:"state"`
	BlobError string `json:"blob_error"`
	BlobWait  string `json:"blob_wait"`
	Blobs     []struct {
		Hash string `json:"hash"`
		Size int64  `json:"size"`
	} `json:"blobs"`
}

func findMsg(t *testing.T, h *Host, id string, all bool) (inboxMsg, bool) {
	t.Helper()
	args := []string{"inbox"}
	if all {
		args = append(args, "--all")
	}
	var in []inboxMsg
	h.MustJSON(&in, args...)
	for _, m := range in {
		if m.MsgID == id {
			return m, true
		}
	}
	return inboxMsg{}, false
}

func logTime(t *testing.T, line string) time.Time {
	t.Helper()
	var v struct {
		Time time.Time `json:"time"`
	}
	if err := json.Unmarshal([]byte(line), &v); err != nil {
		t.Fatalf("log line: %v: %s", err, line)
	}
	return v.Time
}

func sendFile(t *testing.T, a *Host, src string) string {
	t.Helper()
	so, se, code := a.Run("send", "--to", "b", "--attach", src, "--text", "file "+filepath.Base(src))
	if code != 0 {
		t.Fatalf("send --attach: exit %d: %s", code, se)
	}
	return strings.TrimSpace(so)
}

// T3 File: 200 MiB, sha256 matches, AVAILABLE only after verify; and a
// control in which verification fails and the message never becomes AVAILABLE.
func TestT3File(t *testing.T) {
	t.Parallel()
	t.Run("200MiB", func(t *testing.T) {
		t.Parallel()
		const size = 200 * mib
		b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true})
		b.WaitReady()
		src := filepath.Join(b.Dir, "src-200MiB.bin")
		want := makeFile(t, src, size)
		start := time.Now()
		id := sendFile(t, b.A, src)

		// Until AVAILABLE, the message must not be listed for agents; record
		// samples in which it was ACCEPTED with a partial transfer on disk.
		midTransfer := 0
		var availAt time.Time
		for deadline := time.Now().Add(3 * time.Minute); availAt.IsZero(); time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("not AVAILABLE after 3 min:\n%s", b.B.LogTail(10))
			}
			// One sample, one read: the state this iteration asserts on is
			// the state it saw. Two listings (the agent view, then the full
			// inbox) let the row become AVAILABLE between them, and the
			// second read then convicted a state the first had not seen.
			m, ok := findMsg(t, b.B, id, true)
			if !ok {
				continue
			}
			if m.State == "ACCEPTED" {
				if p, ok := readPartial(b.B, want); ok && p.Offset > 0 && p.Offset < size {
					midTransfer++
				}
				continue
			}
			if m.State != "AVAILABLE" {
				t.Fatalf("before AVAILABLE the state is %s, want ACCEPTED", m.State)
			}
			// AVAILABLE is stable from here on, so the agent view may be
			// read after it without a race.
			if am, ok := findMsg(t, b.B, id, false); !ok || am.State != "AVAILABLE" {
				t.Fatalf("inbox --all says AVAILABLE but the agent inbox does not list %s as AVAILABLE", id)
			}
			if _, err := os.Stat(blobFile(b.B, want)); err != nil {
				t.Fatalf("message AVAILABLE but verified blob is not in the store: %v", err)
			}
			availAt = time.Now()
		}
		if midTransfer == 0 {
			t.Fatal("never observed the message ACCEPTED (not AVAILABLE) with a partial transfer on disk")
		}
		// Ordering from B's own records: blob verified, then AVAILABLE.
		ver := b.B.LogLines(`"msg":"blob verified"`, want)
		if len(ver) != 1 {
			t.Fatalf("want one 'blob verified' line, got %d", len(ver))
		}
		var tr struct {
			Receiver struct {
				History []struct {
					At    string `json:"at"`
					State string `json:"state"`
					Why   string `json:"why"`
				} `json:"history"`
			} `json:"receiver"`
		}
		b.B.MustJSON(&tr, "audit", "trace", id)
		var accAt, avAt time.Time
		for _, h := range tr.Receiver.History {
			ts, _ := time.Parse(time.RFC3339Nano, h.At)
			switch h.State {
			case "ACCEPTED":
				accAt = ts
			case "AVAILABLE":
				avAt = ts
			}
		}
		// The record history is stored at millisecond precision; compare the
		// log time at the same precision.
		verAt := logTime(t, ver[0]).Truncate(time.Millisecond)
		if accAt.IsZero() || avAt.IsZero() || !accAt.Before(verAt) || avAt.Before(verAt) {
			t.Fatalf("order wrong: ACCEPTED %s, blob verified %s, AVAILABLE %s", accAt, verAt, avAt)
		}
		// Hashes: the store copy and an exported copy, hashed by the test.
		gotStore, n := sha256File(t, blobFile(b.B, want))
		dest := filepath.Join(b.Dir, "received.bin")
		if _, se, code := b.B.Run("blob", "get", want, dest); code != 0 {
			t.Fatalf("blob get: %s", se)
		}
		gotOut, n2 := sha256File(t, dest)
		if gotStore != want || gotOut != want || n != size || n2 != size {
			t.Fatalf("hash mismatch: source %s, B store %s (%d), exported %s (%d)", want, gotStore, n, gotOut, n2)
		}
		rssA, rssB := b.A.maxRSS(t), b.B.maxRSS(t)
		t.Logf("T3 PASS: %d bytes, source %s = B store = exported copy; ACCEPTED %s, blob verified %s, AVAILABLE %s "+
			"(%d samples read as ACCEPTED mid-transfer in one read each; every AVAILABLE read was also listed for agents); send->AVAILABLE %s; "+
			"peak RSS A %.1f MiB, B %.1f MiB", size, want, accAt.UTC().Format("15:04:05.000Z"), verAt.UTC().Format("15:04:05.000Z"),
			avAt.UTC().Format("15:04:05.000Z"), midTransfer, availAt.Sub(start).Round(time.Millisecond),
			float64(rssA)/mib, float64(rssB)/mib)
	})

	t.Run("corrupt-control", func(t *testing.T) {
		t.Parallel()
		const size = 16 * mib
		b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true, EnvA: []string{"A2A_FAULT_CORRUPT_BLOB_CHUNK=3"}})
		b.WaitReady()
		src := filepath.Join(b.Dir, "src-16MiB.bin")
		want := makeFile(t, src, size)
		id := sendFile(t, b.A, src)
		var mism []string
		for deadline := time.Now().Add(90 * time.Second); len(mism) == 0; time.Sleep(100 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("no hash mismatch reported:\n%s", b.B.LogTail(15))
			}
			mism = b.B.LogLines(`"msg":"blob hash mismatch`, id)
		}
		check := func(when string) inboxMsg {
			if _, ok := findMsg(t, b.B, id, false); ok {
				t.Fatalf("%s: corrupt message is listed in the agent inbox", when)
			}
			m, ok := findMsg(t, b.B, id, true)
			if !ok || m.State != "ACCEPTED" || !strings.Contains(m.BlobError, "blob hash mismatch") || !strings.Contains(m.BlobError, want) {
				t.Fatalf("%s: inbox --all = %+v, want ACCEPTED with a hash-mismatch blob_error", when, m)
			}
			if _, err := os.Stat(blobFile(b.B, want)); err == nil {
				t.Fatalf("%s: corrupt content is in the verified store", when)
			}
			if l := b.B.LogLines(`"msg":"blob verified"`); len(l) != 0 {
				t.Fatalf("%s: B logged blob verified: %s", when, l[0])
			}
			if l := b.B.LogLines(`"msg":"message available"`); len(l) != 0 {
				t.Fatalf("%s: B logged message available: %s", when, l[0])
			}
			return m
		}
		check("at first mismatch")
		time.Sleep(5 * time.Second)
		m := check("5 s later")
		faults := b.A.LogLines(`FAULT: corrupting blob chunk`)
		if len(faults) == 0 {
			t.Fatal("fault was not exercised on A")
		}
		if s := b.A.StatusOf(id); s.State != "ACCEPTED" {
			t.Fatalf("sender state %s, want ACCEPTED (envelope accepted, never processed)", s.State)
		}
		n := len(b.B.LogLines(`"msg":"blob hash mismatch`, id))
		t.Logf("log b %s", mism[0])
		t.Logf("T3 CONTROL PASS: chunk 3 corrupted at the sender before encryption (every chunk authenticates); "+
			"B reported %d hash mismatch(es), state stays %s, not in agent inbox, nothing in verified store; blob_error: %s",
			n, m.State, m.BlobError)
	})
}

// T4 Resume: kill B at 50%; bytes moved < 1.2 x size; hash ok.
func TestT4Resume(t *testing.T) {
	t.Parallel()
	const size = 200 * mib
	b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true})
	b.WaitReady()
	src := filepath.Join(b.Dir, "src-200MiB.bin")
	want := makeFile(t, src, size)
	id := sendFile(t, b.A, src)

	// Kill B when its committed offset reaches 50%, measured from the
	// resume-state file the receiver writes after each synced chunk.
	var seen partial
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("transfer never reached 50%% (last offset %d)", seen.Offset)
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
	if !ok || committed.Offset < seen.Offset || committed.Offset <= 0 || committed.Offset >= size {
		t.Fatalf("after kill: part.json %+v (observed %d)", committed, seen.Offset)
	}
	fi, err := os.Stat(filepath.Join(b.B.Dir, "blobs", "partial", strings.TrimPrefix(want, "sha256:")+".part"))
	if err != nil || fi.Size() < committed.Offset {
		t.Fatalf(".part file missing or shorter than committed offset: %v", err)
	}
	if _, err := os.Stat(blobFile(b.B, want)); err == nil {
		t.Fatal("blob already complete at kill time; the kill did not interrupt the transfer")
	}

	b.B.StartDaemon()
	for deadline := time.Now().Add(3 * time.Minute); ; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("not AVAILABLE after restart:\n%s", b.B.LogTail(15))
		}
		if m, ok := findMsg(t, b.B, id, false); ok && m.State == "AVAILABLE" {
			break
		}
	}

	// The resumed transfer started exactly at the committed offset.
	res := b.B.LogLines(`"msg":"blob transfer resume"`, want)
	if len(res) != 1 || !strings.Contains(res[0], fmt.Sprintf(`"offset":%d,`, committed.Offset)) {
		t.Fatalf("resume log: %v (committed %d)", res, committed.Offset)
	}
	// Each "blob served" line is written when its response ends, so the
	// response cut off by the kill is logged after the kill; select serves by
	// the time they began. Every serve that began after the kill must start
	// at the committed offset, and the first one must exist.
	var firstAfter string
	var servedBefore, servedAfter int64
	for _, l := range b.A.LogLines(`"msg":"blob served"`, want) {
		var s struct {
			Began      time.Time `json:"began"`
			RangeStart int64     `json:"range_start"`
			WireBytes  int64     `json:"wire_bytes"`
		}
		if err := json.Unmarshal([]byte(l), &s); err != nil || s.Began.IsZero() {
			t.Fatalf("bad serve line: %s", l)
		}
		if s.Began.Before(killedAt) {
			servedBefore += s.WireBytes
			continue
		}
		servedAfter += s.WireBytes
		if firstAfter == "" {
			firstAfter = l
			if s.RangeStart != committed.Offset {
				t.Fatalf("first serve after the kill started at %d, want %d: %s", s.RangeStart, committed.Offset, l)
			}
		} else if s.RangeStart < committed.Offset {
			t.Fatalf("a serve after the kill went back below the committed offset: %s", l)
		}
	}
	if firstAfter == "" {
		t.Fatal("no serve began after the kill")
	}

	// Counted bytes. A served every blob byte; B's counters are per incarnation.
	servedTotal := b.A.blobStats(t).Served[want]
	if servedBefore+servedAfter != servedTotal {
		t.Fatalf("serve log sums %d+%d != counter %d", servedBefore, servedAfter, servedTotal)
	}
	recvAfter := b.B.blobStats(t).Received[want]
	wireA, connsA, err := b.A.WireTotal()
	if err != nil {
		t.Fatal(err)
	}
	limit := int64(float64(size) * 1.2)
	got, n := sha256File(t, blobFile(b.B, want))
	if got != want || n != size {
		t.Fatalf("final hash %s (%d bytes), want %s", got, n, want)
	}
	if servedTotal >= limit || wireA >= limit {
		t.Fatalf("too many bytes: blob frames served %d, all A peer-connection bytes %d, limit %d", servedTotal, wireA, limit)
	}
	t.Logf("log b %s", res[0])
	t.Logf("log a %s", firstAfter)
	t.Logf("T4 PASS: B killed when committed offset reached %d (%.1f%%); committed offset at kill %d, resumed at %d; "+
		"A /v1/blob frame bytes: %d before kill + %d after restart = %d (%.3fx of %d); "+
		"B committed frame bytes: %d (incarnation 1, part.json) + %d (incarnation 2) = %d; "+
		"A all peer-connection bytes in+out over %d conns: %d (%.3fx); final hash %s matches",
		seen.Offset, 100*float64(seen.Offset)/size, committed.Offset, committed.Offset,
		servedBefore, servedAfter, servedTotal, float64(servedTotal)/size, int64(size),
		committed.WireBytes, recvAfter, committed.WireBytes+recvAfter,
		connsA, wireA, float64(wireA)/size, got)
}
