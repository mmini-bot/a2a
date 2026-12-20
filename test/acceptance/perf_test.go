//go:build !windows

package acceptance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// Performance scenarios (ARCH-380). They are opt-in and slow, so a default
// `go test ./...` never runs them:
//
//	A2A_PERF=1 go test ./test/acceptance -run TestPerformance -v -timeout 90m
//	A2A_PERF_SCENARIOS=S1,S2,S3    # subset
//	A2A_PERF_OUT=report.md      # also write the table to a file
//
// A2A_BENCH is already taken: it selects a multi-host driver that is not built
// yet, and setting it makes NewLocalBench fail on purpose.
//
// What these measure is the daemon, not the CLI: every call goes to the local
// API over a keep-alive connection, so process start-up is not in the numbers.
// Rounds are serial for latency and concurrent for throughput, and every
// scenario states which one it is.
const perfEnv = "A2A_PERF"

func TestPerformance(t *testing.T) {
	if os.Getenv(perfEnv) == "" {
		t.Skipf("set %s=1 to run the performance scenarios; they start real daemons and take minutes", perfEnv)
	}
	want := map[string]bool{}
	for _, s := range strings.Split(os.Getenv("A2A_PERF_SCENARIOS"), ",") {
		if s = strings.TrimSpace(s); s != "" {
			want[s] = true
		}
	}
	run := func(name string) bool { return len(want) == 0 || want[name] }

	var blocks []string
	if run("S1") {
		blocks = append(blocks, perfLatency(t)...)
	}
	if run("S2") {
		blocks = append(blocks, perfPeers(t)...)
	}
	if run("S3") {
		blocks = append(blocks, perfBlob(t)...)
	}
	if run("S5") {
		blocks = append(blocks, perfBacklog(t)...)
	}
	if run("S6") {
		blocks = append(blocks, perfScaleSim(t)...)
	}
	if run("S7") {
		blocks = append(blocks, perfRelay(t)...)
	}

	report := strings.Join(blocks, "\n")
	t.Logf("\n%s", report)
	if p := os.Getenv("A2A_PERF_OUT"); p != "" {
		if err := os.WriteFile(p, []byte(report+"\n"), 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
}

// S1: one message at a time, send until the receiver has committed it. This is
// the number an agent feels when it waits for an answer.
func perfLatency(t *testing.T) []string {
	t.Helper()
	b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true})
	defer b.A.KillDaemon()
	defer b.B.KillDaemon()
	b.WaitReady()

	c := &http.Client{Timeout: 60 * time.Second}
	tokA := perfToken(t, b.A.Dir)
	text := strings.Repeat("x", 1024)

	const rounds = 500
	cpu0, rss0, resOK := perfSampleBoth(b)
	samples := make([]time.Duration, 0, rounds)
	for i := 0; i < rounds; i++ {
		start := time.Now()
		id := perfSend(t, c, b.A.API, tokA, map[string]any{
			"to": "b", "kind": "msg.text", "text": text,
		})
		perfWaitState(t, c, b.A.API, tokA, id, 60*time.Second,
			"ACCEPTED", "PROCESSED", "DONE")
		samples = append(samples, time.Since(start))
	}
	rows := []string{
		"### S1 - single-message round trip (serial, 1 KiB, " + fmt.Sprint(rounds) + " messages)",
		"",
		"| metric | value |",
		"|---|---|",
		fmt.Sprintf("| p50 | %s |", perfPct(samples, 0.50)),
		fmt.Sprintf("| p95 | %s |", perfPct(samples, 0.95)),
		fmt.Sprintf("| p99 | %s |", perfPct(samples, 0.99)),
		fmt.Sprintf("| max | %s |", perfPct(samples, 1.00)),
		fmt.Sprintf("| throughput | %.1f msg/s |", float64(rounds)/perfSum(samples).Seconds()),
	}
	if cpu1, rss1, ok := perfSampleBoth(b); resOK && ok {
		delta := cpu1 - cpu0
		rows = append(rows,
			fmt.Sprintf("| CPU, both daemons | %.2f s |", delta),
			fmt.Sprintf("| CPU per message | %.2f ms |", delta*1000/float64(rounds)),
			fmt.Sprintf("| peak RSS | %d MiB / %d MiB |", rss0/1024, rss1/1024),
		)
	}
	return append(rows, "",
		"Serial: each round waits for the receiver's commit before the next send, so this is",
		"latency, not capacity. Loopback: no real RTT, no packet loss, no TLS handshake per",
		"message (the connection is reused).",
		"",
	)
}

// S2: one sender with 2, 5 and 10 listening peers. Each message is 1 KiB and
// serial, so p50/p95/p99 describe delivery to any one peer while the overall
// rate shows how the node behaves as the peer set grows. This is a loopback
// profile for shape and regressions, not a WAN or 100-node claim.
func perfPeers(t *testing.T) []string {
	t.Helper()
	lines := []string{
		"### S2 - direct messages vs peer count (serial, 1 KiB, 50 messages per peer)",
		"",
		"| peers | messages | elapsed | throughput | p50 | p95 | p99 | CPU, all daemons | peak RSS |",
		"|---|---|---|---|---|---|---|---|---|",
	}
	for _, n := range []int{2, 5, 10} {
		b := NewLocalBenchN(t, n, PairOptions{ListenA: true, ListenB: true})
		b.WaitReadyN()
		c := &http.Client{Timeout: 60 * time.Second}
		tokA := perfToken(t, b.A.Dir)
		text := strings.Repeat("z", 1024)
		const perPeer = 50
		samples := make([]time.Duration, 0, n*perPeer)
		cpu0, _, resOK := perfSampleHosts(b.Hosts)
		start := time.Now()
		for i := 0; i < perPeer; i++ {
			for _, peer := range b.Hosts[1:] {
				t0 := time.Now()
				id := perfSend(t, c, b.A.API, tokA, map[string]any{
					"to": peer.Name, "kind": "msg.text", "text": text,
				})
				perfWaitState(t, c, b.A.API, tokA, id, 60*time.Second,
					"ACCEPTED", "PROCESSED", "DONE")
				samples = append(samples, time.Since(t0))
			}
		}
		elapsed := time.Since(start)
		row := fmt.Sprintf("| %d | %d | %s | %.1f msg/s | %s | %s | %s |",
			n, len(samples), elapsed.Round(time.Millisecond), float64(len(samples))/elapsed.Seconds(),
			perfPct(samples, 0.50), perfPct(samples, 0.95), perfPct(samples, 0.99))
		if cpu1, rss1, ok := perfSampleHosts(b.Hosts); resOK && ok {
			row += fmt.Sprintf(" %.2f s | %d MiB |", cpu1-cpu0, rss1/1024)
		} else {
			row += " - | - |"
		}
		lines = append(lines, row)
		for _, h := range b.Hosts {
			h.KillDaemon()
		}
	}
	return append(lines, "",
		"All nodes run on one host over loopback. Per-message latency is dominated by the",
		"same durability flushes as S1; as the peer count grows the sender's 4 outbound",
		"session slots and probe/sync schedule set the shape rather than the network.", "")
}

// S6: a local simulation of 100 nodes and 100 agents. Every node is a real
// daemon over loopback with a full 100-node roster. It is a protocol-shape and
// resource simulation, not a multi-host production capacity claim.
func perfScaleSim(t *testing.T) []string {
	t.Helper()
	const nodes = 100
	lines := []string{
		"### S6 - 100-node / 100-agent local simulation",
		"",
		"| metric | value |",
		"|---|---|",
	}
	start := time.Now()
	b := NewLocalBenchN(t, nodes, PairOptions{ListenA: true, ListenB: true})
	ready := b.WaitReadyN()
	lines = append(lines, fmt.Sprintf("| nodes | %d |", nodes))
	lines = append(lines, fmt.Sprintf("| cold ready time | %s |", ready.Round(time.Millisecond)))
	lines = append(lines, fmt.Sprintf("| total start through ready | %s |", time.Since(start).Round(time.Millisecond)))
	cpu0, rss0, resOK := perfSampleHosts(b.Hosts)
	c := &http.Client{Timeout: 60 * time.Second}
	tokA := perfToken(t, b.A.Dir)
	text := strings.Repeat("s", 1024)
	const rounds = 20
	samples := make([]time.Duration, 0, rounds)
	for i := 0; i < rounds; i++ {
		t0 := time.Now()
		id := perfSend(t, c, b.A.API, tokA, map[string]any{
			"to": b.B.Name, "kind": "msg.text", "text": text,
		})
		perfWaitState(t, c, b.A.API, tokA, id, 60*time.Second, "ACCEPTED", "PROCESSED", "DONE")
		samples = append(samples, time.Since(t0))
	}
	lines = append(lines,
		fmt.Sprintf("| direct 1 KiB messages | %d serial to %s |", rounds, b.B.Name),
		fmt.Sprintf("| direct p50 | %s |", perfPct(samples, 0.50)),
		fmt.Sprintf("| direct p95 | %s |", perfPct(samples, 0.95)),
		fmt.Sprintf("| direct p99 | %s |", perfPct(samples, 0.99)),
	)
	if cpu1, rss1, ok := perfSampleHosts(b.Hosts); resOK && ok {
		lines = append(lines,
			fmt.Sprintf("| CPU, all %d daemons | %.2f s |", nodes, cpu1-cpu0),
			fmt.Sprintf("| largest daemon RSS, start -> end | %d MiB -> %d MiB |", rss0/1024, rss1/1024),
		)
	} else {
		lines = append(lines, "| CPU / RSS | unavailable on this platform |")
	}
	for _, h := range b.Hosts {
		h.KillDaemon()
	}
	return append(lines, "",
		"All 100 nodes are separate daemon processes on one host over loopback with a fully",
		"connected 100-node roster. The profile measures startup/readiness and resource shape;",
		"it is not an independent multi-host or WAN capacity claim.", "")
}

// S7: single-relay baseline. Sender A and receiver B do not listen; the
// configured hub H holds the mailbox. It measures how long messages take to
// reach hub custody, how long the receiver takes to pull them, and hub disk
// bytes for a fixed batch.
func perfRelay(t *testing.T) []string {
	t.Helper()
	const messages = 32
	h := &Host{Name: "h"}
	b := prepareLocalBench(t, PairOptions{}, h)
	a, dest := b.A, b.B
	for _, host := range []*Host{a, h, dest} {
		configureRelay(t, host, true)
	}
	h.StartDaemon()
	a.StartDaemon()
	c := &http.Client{Timeout: 60 * time.Second}
	tokA := perfToken(t, a.Dir)
	text := strings.Repeat("r", 1024)
	cpu0, rss0, resOK := perfSampleHosts([]*Host{a, h})
	sendStart := time.Now()
	for i := 0; i < messages; i++ {
		perfSend(t, c, a.API, tokA, map[string]any{
			"to": "b", "kind": "msg.text", "text": text,
		})
	}
	enqueue := time.Since(sendStart)
	waitRelay(t, 180*time.Second, "all messages in hub mailbox", func() bool {
		return len(relayMail(t, h, dest)) == messages
	})
	custody := time.Since(sendStart)
	hubBytes := dirBytes(filepath.Join(h.Dir, "state", "hub"))
	dest.StartDaemon()
	pickupStart := time.Now()
	waitRelay(t, 180*time.Second, "receiver pulls all messages", func() bool {
		so, _, code := dest.Run("inbox", "--json")
		if code != 0 {
			return false
		}
		var rows []Message
		return json.Unmarshal([]byte(so), &rows) == nil && len(rows) >= messages
	})
	pickup := time.Since(pickupStart)
	cpu1, rss1, ok := perfSampleHosts([]*Host{a, h, dest})
	lines := []string{
		"### S7 - single-relay baseline (A -> H -> B, no direct listeners)",
		"",
		"| metric | value |",
		"|---|---|",
		fmt.Sprintf("| messages | %d x 1 KiB |", messages),
		fmt.Sprintf("| sender enqueue API calls | %s |", enqueue.Round(time.Millisecond)),
		fmt.Sprintf("| enqueue start to all envelopes in H mailbox | %s |", custody.Round(time.Millisecond)),
		fmt.Sprintf("| hub mailbox bytes | %d |", hubBytes),
		fmt.Sprintf("| B start to all messages AVAILABLE in inbox | %s |", pickup.Round(time.Millisecond)),
	}
	if resOK && ok {
		lines = append(lines,
			fmt.Sprintf("| CPU, all 3 daemons | %.2f s |", cpu1-cpu0),
			fmt.Sprintf("| largest daemon RSS, start -> end | %d MiB -> %d MiB |", rss0/1024, rss1/1024),
		)
	}
	for _, host := range []*Host{a, h, dest} {
		host.KillDaemon()
	}
	return append(lines, "",
		"A and B have no listeners; delivery uses only H's mailbox. The run uses a single",
		"relay on one host and a 32-message batch; it is a baseline, not a sustained soak.",
		"")
}

func dirBytes(dir string) int64 {
	var total int64
	_ = filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total
}

// S3: blob transfer, which is what this fleet actually moves (snapshots, documents).
// The clock runs until the receiver reports the blob AVAILABLE, i.e. until every
// chunk has arrived and the SHA-256 matched.
func perfBlob(t *testing.T) []string {
	t.Helper()
	sizes := []struct {
		name string
		mb   int
	}{
		{"1 MiB", 1},
		{"10 MiB", 10},
		{"100 MiB", 100},
	}
	lines := []string{
		"### S3 - blob transfer (one peer, one message at a time)",
		"",
		"| size | elapsed | MiB/s | CPU | peak RSS |",
		"|---|---|---|---|---|",
	}
	for _, s := range sizes {
		b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true})
		b.WaitReady()
		c := &http.Client{Timeout: 30 * time.Minute}
		tokA, tokB := perfToken(t, b.A.Dir), perfToken(t, b.B.Dir)

		src := filepath.Join(b.Dir, fmt.Sprintf("blob-%d.bin", s.mb))
		if err := perfWriteFile(t, src, s.mb<<20); err != nil {
			t.Fatalf("write %s: %v", src, err)
		}

		cpu0, rss0, resOK := perfSampleBoth(b)
		start := time.Now()
		id := perfSend(t, c, b.A.API, tokA, map[string]any{
			"to": "b", "kind": "file", "attach": src,
		})
		perfWaitInboxState(t, c, b.B.API, tokB, id, 30*time.Minute, "AVAILABLE")
		elapsed := time.Since(start)

		row := fmt.Sprintf("| %s | %s | %.1f |", s.name, elapsed.Round(time.Millisecond), float64(s.mb)/elapsed.Seconds())
		if cpu1, rss1, ok := perfSampleBoth(b); resOK && ok {
			// The blob is hashed by both sides and written to disk, so the CPU here is
			// the whole transfer, not the socket work.
			row += fmt.Sprintf(" %.2f s | %d MiB / %d MiB |", cpu1-cpu0, rss0/1024, rss1/1024)
		}
		lines = append(lines, row)

		b.A.KillDaemon()
		b.B.KillDaemon()
	}
	return append(lines, "",
		"\"AVAILABLE\" is the receiver's own statement that every chunk arrived and the whole",
		"blob hashed to the name it was sent under, so this is the end of the transfer, not",
		"the first byte.",
		"")
}

// S5: a peer goes away, messages pile up, the peer comes back. This is the
// question an operator asks after an outage: how long until we are current.
func perfBacklog(t *testing.T) []string {
	t.Helper()
	b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true})
	defer b.A.KillDaemon()
	b.WaitReady()

	c := &http.Client{Timeout: 120 * time.Second}
	tokA := perfToken(t, b.A.Dir)
	text := strings.Repeat("y", 1024)

	// B is gone, so A cannot deliver and holds the messages.
	b.B.KillDaemon()
	time.Sleep(2 * time.Second)

	const n = 200
	ids := make([]string, 0, n)
	for i := 0; i < n; i++ {
		ids = append(ids, perfSend(t, c, b.A.API, tokA, map[string]any{
			"to": "b", "kind": "msg.text", "text": text,
		}))
	}

	// Let A notice that B is unreachable, so the backlog is real and not just a
	// queue that has not been tried yet.
	time.Sleep(3 * time.Second)

	start := time.Now()
	b.B.StartDaemon()
	b.WaitReady()
	// Sampled after the restart, because B is a new process from here: its CPU
	// counter starts at zero, so the delta is the drain and nothing else. start stays
	// before the restart: the question this scenario asks is how long until we are
	// current, which includes coming back, not just draining.
	cpu0, rss0, resOK := perfSampleBoth(b)
	deadline := time.Now().Add(10 * time.Minute)
	for time.Now().Before(deadline) {
		pending := 0
		for _, id := range ids {
			if st := perfState(t, c, b.A.API, tokA, id); st != "ACCEPTED" && st != "PROCESSED" && st != "DONE" {
				pending++
			}
		}
		if pending == 0 {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	elapsed := time.Since(start)
	rows := []string{
		fmt.Sprintf("### S5 - %d messages queued while the peer was down", n),
		"",
		"| metric | value |",
		"|---|---|",
		fmt.Sprintf("| drain time after the peer returned | %s |", elapsed.Round(time.Millisecond)),
		fmt.Sprintf("| rate | %.1f msg/s |", float64(n)/elapsed.Seconds()),
	}
	if cpu1, rss1, ok := perfSampleBoth(b); resOK && ok {
		rows = append(rows,
			fmt.Sprintf("| CPU, both daemons | %.2f s |", cpu1-cpu0),
			fmt.Sprintf("| CPU per message | %.2f ms |", (cpu1-cpu0)*1000/float64(n)),
			fmt.Sprintf("| peak RSS | %d MiB / %d MiB |", rss0/1024, rss1/1024),
		)
	}
	return append(rows,
		"",
		"The drain is capped by the protocol's own limits (4 outbound sessions, batch caps),",
		"so this number is a property of the design as much as of the machine.",
		"",
	)
}

// --- helpers -------------------------------------------------------------

func perfToken(t *testing.T, dataDir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dataDir, "run", "api.token"))
	if err != nil {
		t.Fatalf("read bearer in %s: %v", dataDir, err)
	}
	return strings.TrimSpace(string(raw))
}

func perfDo(t *testing.T, c *http.Client, method, url, tok string, body any, out any) int {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("%s %s: decode %q: %v", method, url, raw, err)
		}
	}
	return resp.StatusCode
}

func perfSend(t *testing.T, c *http.Client, api, tok string, req map[string]any) string {
	t.Helper()
	var resp struct {
		MsgID string `json:"msg_id"`
	}
	code := perfDo(t, c, "POST", "http://"+api+"/local/v1/send", tok, req, &resp)
	if code != http.StatusOK || resp.MsgID == "" {
		t.Fatalf("send returned %d with msg_id %q", code, resp.MsgID)
	}
	return resp.MsgID
}

// perfState reads the sender's own row for one message. The endpoint answers
// with a list (the same shape `a2a status` prints), so one id still arrives
// wrapped in an array.
func perfState(t *testing.T, c *http.Client, api, tok, id string) string {
	t.Helper()
	var rows []struct {
		State string `json:"state"`
	}
	code := perfDo(t, c, "GET", "http://"+api+"/local/v1/status?msg_id="+id, tok, nil, &rows)
	if code != http.StatusOK {
		return fmt.Sprintf("HTTP%d", code)
	}
	if len(rows) == 0 {
		return "ABSENT"
	}
	return rows[0].State
}

func perfWaitState(t *testing.T, c *http.Client, api, tok, id string, timeout time.Duration, states ...string) {
	t.Helper()
	want := map[string]bool{}
	for _, s := range states {
		want[s] = true
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if st := perfState(t, c, api, tok, id); want[st] {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("message %s did not reach %v within %s (last: %s)", id, states, timeout, perfState(t, c, api, tok, id))
}

func perfWaitInboxState(t *testing.T, c *http.Client, api, tok, id string, timeout time.Duration, want string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		var inbox []struct {
			MsgID string `json:"msg_id"`
			State string `json:"state"`
		}
		perfDo(t, c, "GET", "http://"+api+"/local/v1/inbox", tok, nil, &inbox)
		for _, m := range inbox {
			if m.MsgID == id && m.State == want {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("message %s never reached %s on the receiver within %s", id, want, timeout)
}

func perfWriteFile(t *testing.T, path string, size int) error {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	// A repeating pattern: the store is content-addressed, so the bytes only need
	// to be a size. Random data would cost more than the transfer being measured.
	block := bytes.Repeat([]byte("a2a-perf"), 1<<17) // 1 MiB
	for written := 0; written < size; {
		n := len(block)
		if size-written < n {
			n = size - written
		}
		if _, err := f.Write(block[:n]); err != nil {
			return err
		}
		written += n
	}
	return f.Sync()
}

func perfPct(s []time.Duration, p float64) time.Duration {
	if len(s) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), s...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := int(p * float64(len(cp)-1))
	return cp[idx].Round(time.Microsecond)
}

func perfSum(s []time.Duration) time.Duration {
	var total time.Duration
	for _, d := range s {
		total += d
	}
	return total
}
