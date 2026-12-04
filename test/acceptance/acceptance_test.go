package acceptance

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "a2a-acceptance-bin-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "acceptance: temp dir:", err)
		os.Exit(1)
	}
	binPath, err = buildBinary(dir)
	if err != nil {
		// Every test then fails with this reason; nothing is skipped.
		fmt.Fprintln(os.Stderr, "acceptance: cannot build a2a:", err)
		binPath = ""
	} else if observerPath, err = goBuild(dir, "observer", "./test/acceptance/observer"); err != nil {
		fmt.Fprintln(os.Stderr, "acceptance: cannot build the T5 observer:", err)
		observerPath = ""
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func portOf(t *testing.T, addr string) int {
	t.Helper()
	i := strings.LastIndex(addr, ":")
	p, err := strconv.Atoi(addr[i+1:])
	if err != nil {
		t.Fatalf("bad address %q", addr)
	}
	return p
}

func send(t *testing.T, h *Host, args ...string) string {
	t.Helper()
	so, se, code := h.Run(append([]string{"send", "--to", "b"}, args...)...)
	if code != 0 {
		t.Fatalf("send: exit %d: %s", code, se)
	}
	return strings.TrimSpace(so)
}

// T1 Push: text A->B reaches DONE; B's signed receipts verify offline.
func TestT1Push(t *testing.T) {
	t.Parallel()
	b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true})
	b.WaitReady()
	id := send(t, b.A, "--text", "hello from A")
	_, acc := b.A.WaitState(id, 10*time.Second, "ACCEPTED", "PROCESSED", "DONE")

	var inbox []Message
	b.B.MustJSON(&inbox, "inbox")
	if len(inbox) != 1 || inbox[0].MsgID != id || inbox[0].Text != "hello from A" || inbox[0].From != "a" {
		t.Fatalf("B inbox = %+v", inbox)
	}
	if _, se, code := b.B.Run("ack", id); code != 0 {
		t.Fatalf("ack: %s", se)
	}
	if _, se, code := b.B.Run("complete", id, "--outcome", "done", "--text", "ok"); code != 0 {
		t.Fatalf("complete: %s", se)
	}
	s, done := b.A.WaitState(id, 15*time.Second, "DONE")
	if strings.Join(s.ReceiptStages, ",") != "accepted,processed,outcome" {
		t.Fatalf("receipt stages = %v", s.ReceiptStages)
	}

	// Offline: both daemons stopped, no network; only A's data directory.
	b.A.KillDaemon()
	b.B.KillDaemon()
	so, se, code := b.A.Run("audit", "verify")
	if code != 0 || !strings.Contains(so, "receipts_verified=3 failures=0") {
		t.Fatalf("audit verify: exit %d\n%s%s", code, so, se)
	}
	summary := strings.TrimSpace(so[strings.LastIndex(strings.TrimSpace(so), "\n")+1:])

	// The check has teeth: a copy with one receipt signature altered fails.
	bad := filepath.Join(b.Dir, "a-tampered")
	if err := copyDir(b.A.Dir, bad); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(bad, "state", "outbox", id+".json")
	var rec map[string]any
	raw, _ := os.ReadFile(f)
	json.Unmarshal(raw, &rec)
	rcs := rec["receipts"].([]any)
	r1 := rcs[1].(map[string]any)
	sig := []byte(r1["sig"].(string))
	sig[0] ^= 0x01
	r1["sig"] = string(sig)
	out, _ := json.Marshal(rec)
	os.WriteFile(f, out, 0o600)
	tb := &Host{t: t, Name: "a-tampered", Dir: bad}
	if so, _, code := tb.Run("audit", "verify"); code == 0 || !strings.Contains(so, "failures=1") {
		t.Fatalf("tampered receipt passed audit verify (exit %d):\n%s", code, so)
	}
	t.Logf("T1 PASS: msg %s ACCEPTED in %s, DONE %s after complete; %s; tampered copy rejected",
		id, acc.Round(time.Millisecond), done.Round(time.Millisecond), summary)
}

// T6 Dedupe: response dropped after commit; one inbox copy; attempts=2.
func TestT6Dedupe(t *testing.T) {
	t.Parallel()
	b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true, EnvB: []string{"A2A_FAULT_DROP_SYNC_RESPONSE=1"}})
	b.WaitReady()
	id := send(t, b.A, "--text", "exactly once please")
	s, el := b.A.WaitState(id, 20*time.Second, "ACCEPTED")
	if s.Attempts != 2 {
		t.Fatalf("sender attempts = %d, want 2", s.Attempts)
	}
	var inbox []Message
	b.B.MustJSON(&inbox, "inbox", "--all")
	copies := 0
	for _, m := range inbox {
		if m.MsgID == id {
			copies++
		}
	}
	if copies != 1 || len(inbox) != 1 {
		t.Fatalf("B inbox has %d copies (%d items), want 1", copies, len(inbox))
	}
	var tr struct {
		Sender   *struct{ Attempts int } `json:"sender"`
		Receiver *struct {
			AttemptsSeen int `json:"attempts_seen"`
		} `json:"receiver"`
		AuditLog []map[string]any `json:"audit_log"`
	}
	b.B.MustJSON(&tr, "audit", "trace", id)
	if tr.Receiver == nil || tr.Receiver.AttemptsSeen != 2 {
		t.Fatalf("B audit trace: %+v", tr.Receiver)
	}
	b.A.MustJSON(&tr, "audit", "trace", id)
	if tr.Sender == nil || tr.Sender.Attempts != 2 {
		t.Fatalf("A audit trace attempts: %+v", tr.Sender)
	}
	logB, _ := os.ReadFile(filepath.Join(b.B.Dir, "log", "a2a.log"))
	if !strings.Contains(string(logB), "FAULT: dropping sync response after commit") {
		t.Fatal("fault was not exercised (no FAULT line in B's log)")
	}
	t.Logf("T6 PASS: msg %s response dropped after commit, ACCEPTED in %s; B inbox copies=1; audit attempts=2 (A) attempts_seen=2 (B)",
		id, el.Round(time.Millisecond))
}

// T7 Unroutable: no listeners; send exits 3 within 1 s; no outbox row.
func TestT7Unroutable(t *testing.T) {
	t.Parallel()
	b := NewLocalBench(t, PairOptions{})
	start := time.Now()
	_, se, code := b.A.Run("send", "--to", "b", "--text", "nobody can carry this")
	el := time.Since(start)
	if code != 3 {
		t.Fatalf("send exit = %d, want 3 (%s)", code, se)
	}
	if el > time.Second {
		t.Fatalf("send took %s, want <= 1 s", el)
	}
	if !strings.Contains(se, "UNROUTABLE") {
		t.Fatalf("stderr lacks UNROUTABLE: %s", se)
	}
	var st []Status
	b.A.MustJSON(&st, "status", "--all")
	ents, _ := os.ReadDir(filepath.Join(b.A.Dir, "state", "outbox"))
	if len(st) != 0 || len(ents) != 0 {
		t.Fatalf("outbox not empty: status=%d files=%d", len(st), len(ents))
	}
	t.Logf("T7 PASS: send exit=3 in %s, outbox rows=0, stderr: %s", el.Round(time.Millisecond), strings.TrimSpace(se))
}

// T8 Indifference: no agent on B; ACCEPTED within 2 s; UNPROCESSED at 60 s deadline.
func TestT8Indifference(t *testing.T) {
	t.Parallel()
	b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true})
	b.WaitReady()
	mon, how, err := startOSConnMonitor(portOf(t, b.A.Listen), portOf(t, b.B.Listen))
	if err != nil {
		t.Fatalf("T8 cannot measure connection lifetimes here: %v", err)
	}
	start := time.Now()
	id := send(t, b.A, "--text", "no agent will read this", "--deadline", "60s")
	_, acc := b.A.WaitState(id, 2*time.Second, "ACCEPTED")
	if acc > 2*time.Second {
		t.Fatalf("ACCEPTED after %s", acc)
	}
	_, _ = b.A.WaitState(id, 70*time.Second, "UNPROCESSED")
	unp := time.Since(start)
	if unp < 59*time.Second || unp > 65*time.Second {
		t.Fatalf("UNPROCESSED at %s, want at the 60 s deadline", unp)
	}

	// Primary measurement, every OS: each daemon's record of every peer
	// connection it accepted or dialled since start-up, open and closed.
	var inproc []string
	for _, h := range []*Host{b.A, b.B} {
		recs, err := h.Conns()
		if err != nil {
			t.Fatalf("connection records: %v", err)
		}
		var in, out, closed int
		var longest float64
		for _, r := range recs {
			if r.Dir == "inbound" {
				in++
			} else {
				out++
			}
			if !r.Open {
				closed++
			}
			if r.DurationS > longest {
				longest = r.DurationS
			}
			if r.DurationS >= 30 {
				t.Fatalf("%s: connection %d %s %s->%s open %.1fs (>= 30 s), open=%v", h.Name, r.ID, r.Dir, r.Local, r.Remote, r.DurationS, r.Open)
			}
		}
		if in == 0 || out == 0 || closed == 0 {
			t.Fatalf("%s: implausible connection record (inbound=%d outbound=%d closed=%d); measurement not working", h.Name, in, out, closed)
		}
		inproc = append(inproc, fmt.Sprintf("%s in=%d out=%d closed=%d longest=%.1fs", h.Name, in, out, closed, longest))
	}
	osNote := how
	if mon != nil {
		conns, maxLife := mon.Stop()
		if conns == 0 {
			t.Fatal("OS connection monitor saw no connections; measurement is not working")
		}
		if maxLife >= 30*time.Second {
			t.Fatalf("OS monitor: a connection stayed open %s (>= 30 s)", maxLife)
		}
		osNote = fmt.Sprintf("%s: %d conns, longest %s", how, conns, maxLife.Round(time.Millisecond))
	}
	// B's sweeper runs once a second, so allow it a few seconds to expire its copy.
	var inbox []Message
	for wait := time.Now().Add(5 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		b.B.MustJSON(&inbox, "inbox", "--all")
		if len(inbox) == 1 && inbox[0].State == "EXPIRED" {
			break
		}
		if time.Now().After(wait) {
			t.Fatalf("B inbox = %+v, want one EXPIRED", inbox)
		}
	}
	t.Logf("T8 PASS: msg %s ACCEPTED in %s, UNPROCESSED at %s (deadline 60s); B state EXPIRED; in-process conns: %s; OS cross-check: %s",
		id, acc.Round(time.Millisecond), unp.Round(time.Millisecond), strings.Join(inproc, "; "), osNote)
}

// dialProbe makes a real TCP dial and returns nil on success.
func dialProbe(addr string) error {
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err == nil {
		c.Close()
	}
	return err
}

// lastMode returns the last "pair mode change" log line of h for peer.
func lastMode(h *Host, peer string) string {
	ls := h.LogLines(`"msg":"pair mode change"`, `"peer":"`+peer+`"`)
	if len(ls) == 0 {
		return ""
	}
	return ls[len(ls)-1]
}

func waitMode(t *testing.T, h *Host, peer, want string, timeout time.Duration) {
	t.Helper()
	for end := time.Now().Add(timeout); ; time.Sleep(250 * time.Millisecond) {
		var ps []PathInfo
		h.MustJSON(&ps, "peers")
		if len(ps) == 1 && ps[0].Peer == peer && ps[0].Mode == want {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%s: mode toward %s = %+v after %s, want %s", h.Name, peer, ps, timeout, want)
		}
	}
}

type trace struct {
	Sender *struct {
		Path     string `json:"path"`
		Attempts int    `json:"attempts"`
		State    string `json:"state"`
	} `json:"sender"`
	Receiver *struct {
		Path string `json:"path"`
	} `json:"receiver"`
}

// T2 One-way: inbound to A blocked; both directions delivered; B->A <= 35 s.
func TestT2OneWay(t *testing.T) {
	t.Parallel()
	b := NewLocalBench(t, PairOptions{SealA: true, ListenB: true})

	// The seal is real: a dial to the only address anyone holds for A fails,
	// and the same kind of dial to B's listener succeeds.
	sealErr := dialProbe(b.A.Advertised)
	if sealErr == nil {
		t.Fatalf("A's advertised address %s accepted a TCP connection: inbound to A is NOT blocked", b.A.Advertised)
	}
	if err := dialProbe(b.B.Listen); err != nil {
		t.Fatalf("control dial to B's listener %s failed: %v", b.B.Listen, err)
	}
	t.Logf("seal: dial A %s -> %v; control: dial B %s -> connected", b.A.Advertised, sealErr, b.B.Listen)

	waitMode(t, b.A, "b", "I_DIAL", 70*time.Second)
	waitMode(t, b.B, "a", "THEY_DIAL", 70*time.Second)

	// A -> B: A can dial, so it pushes at once.
	so, se, code := b.A.Run("send", "--to", "b", "--text", "A to B over A's own dial")
	if code != 0 {
		t.Fatalf("send A->B: %s", se)
	}
	ab := strings.TrimSpace(so)
	_, abAcc := b.A.WaitState(ab, 5*time.Second, "ACCEPTED")

	// B -> A: B holds it; A collects it on its 30 s sync.
	start := time.Now()
	so, se, code = b.B.Run("send", "--to", "a", "--text", "B to A, collected by A")
	if code != 0 {
		t.Fatalf("send B->A: %s", se)
	}
	ba := strings.TrimSpace(so)
	if s := b.B.StatusOf(ba); s.State != "QUEUED" {
		t.Fatalf("B->A at send: %s, want QUEUED (held)", s.State)
	}
	var baEl time.Duration
	for {
		var in []Message
		b.A.MustJSON(&in, "inbox")
		if len(in) == 1 && in[0].MsgID == ba {
			baEl = time.Since(start)
			break
		}
		if time.Since(start) > 35*time.Second {
			t.Fatalf("B->A not in A's inbox after 35 s (A inbox %+v)", in)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Both directions to DONE: B's receipts travel back inside A's pulls.
	bCompleted := time.Now()
	for _, step := range [][]string{{"ack", ab}, {"complete", ab, "--outcome", "done"}} {
		if _, se, code := b.B.Run(step...); code != 0 {
			t.Fatalf("B %v: %s", step, se)
		}
	}
	for _, step := range [][]string{{"ack", ba}, {"complete", ba, "--outcome", "done"}} {
		if _, se, code := b.A.Run(step...); code != 0 {
			t.Fatalf("A %v: %s", step, se)
		}
	}
	_, baDone := b.B.WaitState(ba, 10*time.Second, "DONE")
	b.A.WaitState(ab, 40*time.Second, "DONE")
	abDone := time.Since(bCompleted)

	// Direction, from the records and the logs.
	var trB, trA trace
	b.B.MustJSON(&trB, "audit", "trace", ba)
	b.A.MustJSON(&trA, "audit", "trace", ba)
	if trB.Sender == nil || trB.Sender.Path != "pulled-by-peer" || trA.Receiver == nil || trA.Receiver.Path != "pull" {
		t.Fatalf("B->A was not a pull: sender %+v receiver %+v", trB.Sender, trA.Receiver)
	}
	modeA, modeB := lastMode(b.A, "b"), lastMode(b.B, "a")
	if !strings.Contains(modeA, `"to":"I_DIAL"`) || !strings.Contains(modeB, `"to":"THEY_DIAL"`) {
		t.Fatalf("final pair modes wrong:\nA: %s\nB: %s", modeA, modeB)
	}
	if ls := b.B.LogLines(`"msg":"sync"`, `"role":"initiator"`); len(ls) != 0 {
		t.Fatalf("B initiated %d syncs toward A (must never push): %s", len(ls), ls[0])
	}
	recs, err := b.B.Conns()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if r.Dir == "outbound" {
			t.Fatalf("B holds an outbound connection record %s->%s: B reached A", r.Local, r.Remote)
		}
	}
	probeFails := b.B.LogLines(`"msg":"probe failed"`, `"peer":"a"`)
	pulled := b.A.LogLines(`"msg":"envelope accepted"`, ba)
	handed := b.B.LogLines(`"role":"responder"`, `"handed_out":1`)
	if len(probeFails) == 0 || len(pulled) != 1 || len(handed) == 0 {
		t.Fatalf("log evidence missing: probe_failed=%d pulled=%d handed_out=%d", len(probeFails), len(pulled), len(handed))
	}
	sealErr2 := dialProbe(b.A.Advertised)
	if sealErr2 == nil {
		t.Fatalf("A's advertised address became reachable during the test")
	}
	if baEl > 35*time.Second {
		t.Fatalf("B->A took %s > 35 s", baEl)
	}
	var evidence []string
	for _, l := range b.A.LogLines(`"msg":"pair mode change"`) {
		evidence = append(evidence, "a "+l)
	}
	for _, l := range b.B.LogLines(`"msg":"pair mode change"`) {
		evidence = append(evidence, "b "+l)
	}
	evidence = append(evidence, "b "+probeFails[0], "b "+handed[0], "a "+pulled[0])
	for _, l := range evidence {
		t.Logf("log %s", l)
	}
	t.Logf("T2 PASS: seal dial A %s refused before and after (%v); A->B ACCEPTED in %s (push), DONE %s after B ack+complete; "+
		"B->A in A's inbox %s after send (pull, B outbound conns=0, B initiator syncs=0), B->A DONE %s after A ack+complete",
		b.A.Advertised, sealErr2, abAcc.Round(time.Millisecond), abDone.Round(time.Millisecond),
		baEl.Round(time.Millisecond), baDone.Round(time.Millisecond))
}
