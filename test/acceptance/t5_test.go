package acceptance

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const t5Pcap = "/tmp/a2a-t5.pcap"

// t5Commands is the operator procedure, with real paths, ready to paste.
func t5Commands() string {
	iface, z := "lo", " -Z root"
	if runtime.GOOS == "darwin" {
		iface, z = "lo0", ""
	}
	// Filter 'tcp or udp' on the whole loopback interface: no host or port
	// restriction, so traffic to ::1 or any other 127.x address, and any DNS
	// over loopback, cannot escape the capture; only non-TCP/UDP frames
	// (ICMP and the like) are left out.
	return fmt.Sprintf(`# 1. Root shell. Capture all TCP and UDP on loopback and leave it running:
sudo tcpdump -i %s -n -U -s 0%s -w %s 'tcp or udp'`, iface, z, t5Pcap) + fmt.Sprintf(`
# 2. Build user, second shell. Clean run; must PASS:
cd %s && A2A_PCAP=%s go test ./test/acceptance -run 'T5' -count=1 -v
# 3. Negative control; must FAIL and name the observer 4-tuple:
cd %s && A2A_PCAP=%s A2A_FAULT_THIRD_PARTY=1 go test ./test/acceptance -run 'T5' -count=1 -v
# 4. Root shell: press Ctrl-C to stop tcpdump, then remove the capture:
sudo rm -f %s`, modRoot, t5Pcap, modRoot, t5Pcap, t5Pcap)
}

type observerEvent struct {
	Event  string `json:"event"`
	Addr   string `json:"addr"`
	Remote string `json:"remote"`
	Local  string `json:"local"`
	Time   string `json:"time"`
}

// startObserver runs the third process (no A2A code) on a free loopback port.
func startObserver(t *testing.T, dir string) (string, func() []observerEvent) {
	t.Helper()
	if observerPath == "" {
		t.Fatal("observer binary was not built (see TestMain output)")
	}
	addr := freePort(t)
	logPath := filepath.Join(dir, "observer.jsonl")
	cmd := exec.Command(observerPath, "-listen", addr, "-log", logPath)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start observer: %v", err)
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	read := func() []observerEvent {
		var evs []observerEvent
		f, err := os.Open(logPath)
		if err != nil {
			return nil
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var e observerEvent
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				evs = append(evs, e)
			}
		}
		return evs
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if evs := read(); len(evs) > 0 && evs[0].Event == "ready" {
			break
		}
		if time.Now().After(end) {
			cmd.Process.Kill()
			t.Fatal("observer did not become ready")
		}
	}
	stopped := false
	stop := func() []observerEvent {
		if !stopped {
			stopped = true
			if runtime.GOOS == "windows" {
				cmd.Process.Kill()
			} else {
				cmd.Process.Signal(os.Interrupt)
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				cmd.Process.Kill()
				<-done
			}
		}
		return read()
	}
	t.Cleanup(func() { stop() })
	return addr, stop
}

func port16(t *testing.T, addr string) uint16 {
	t.Helper()
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		t.Fatalf("bad address %q", addr)
	}
	return ap.Port()
}

// recordedClients reads every outbound peer connection a daemon logged.
func recordedClients(t *testing.T, h *Host) []ClientConn {
	t.Helper()
	var res []ClientConn
	for _, l := range h.LogLines(`"msg":"peer connection opened"`, `"dir":"outbound"`) {
		var v struct {
			Time   time.Time `json:"time"`
			Local  string    `json:"local"`
			Remote string    `json:"remote"`
		}
		if err := json.Unmarshal([]byte(l), &v); err != nil {
			t.Fatalf("bad log line %s", l)
		}
		res = append(res, ClientConn{Node: h.Name, LocalPort: port16(t, v.Local), RemotePort: port16(t, v.Remote), Opened: v.Time})
	}
	return res
}

type t5Run struct {
	known     Known
	observer  []observerEvent
	faultLine string
	summary   string
}

// runT5Scenario: observer up, then two daemons exchange messages both ways
// and a 1 MiB blob, then everything stops. The window covers all of it.
func runT5Scenario(t *testing.T, fault bool) *t5Run {
	t.Helper()
	dir := t.TempDir()
	obsAddr, stopObs := startObserver(t, dir)
	start := time.Now()
	opts := PairOptions{ListenA: true, ListenB: true, AttachRoot: dir}
	if fault {
		opts.EnvA = []string{"A2A_FAULT_THIRD_PARTY=1", "A2A_FAULT_THIRD_PARTY_ADDR=" + obsAddr}
	}
	b := NewLocalBench(t, opts)
	b.WaitReady()

	so, se, code := b.A.Run("send", "--to", "b", "--text", "T5 A to B")
	if code != 0 {
		t.Fatalf("send A->B: %s", se)
	}
	ab := strings.TrimSpace(so)
	b.A.WaitState(ab, 10*time.Second, "ACCEPTED")
	so, se, code = b.B.Run("send", "--to", "a", "--text", "T5 B to A")
	if code != 0 {
		t.Fatalf("send B->A: %s", se)
	}
	ba := strings.TrimSpace(so)
	b.B.WaitState(ba, 40*time.Second, "ACCEPTED")
	for _, s := range [][]string{{"complete", ab, "--outcome", "done"}} {
		if _, se, code := b.B.Run(s...); code != 0 {
			t.Fatalf("B %v: %s", s, se)
		}
	}
	for _, s := range [][]string{{"complete", ba, "--outcome", "done"}} {
		if _, se, code := b.A.Run(s...); code != 0 {
			t.Fatalf("A %v: %s", s, se)
		}
	}
	b.A.WaitState(ab, 40*time.Second, "DONE")
	b.B.WaitState(ba, 40*time.Second, "DONE")
	src := filepath.Join(dir, "t5-1MiB.bin")
	makeFile(t, src, mib)
	fid := sendFile(t, b.A, src)
	for end := time.Now().Add(60 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if m, ok := findMsg(t, b.B, fid, false); ok && m.State == "AVAILABLE" {
			break
		}
		if time.Now().After(end) {
			t.Fatal("T5 blob not AVAILABLE in 60 s")
		}
	}
	r := &t5Run{}
	if fault {
		for end := time.Now().Add(40 * time.Second); r.faultLine == ""; time.Sleep(100 * time.Millisecond) {
			if l := b.A.LogLines(`"msg":"FAULT: third-party connection"`); len(l) > 0 {
				r.faultLine = l[0]
			} else if time.Now().After(end) {
				t.Fatal("fault armed but A never opened the third-party connection")
			}
		}
	}
	time.Sleep(time.Second)
	b.A.KillDaemon()
	b.B.KillDaemon()
	r.observer = stopObs()
	end := time.Now()

	clients := append(recordedClients(t, b.A), recordedClients(t, b.B)...)
	r.known = Known{
		Loopback:    netip.MustParseAddr("127.0.0.1"),
		Listen:      map[uint16]string{port16(t, b.A.Listen): "a", port16(t, b.B.Listen): "b"},
		API:         map[uint16]string{port16(t, b.A.API): "a", port16(t, b.B.API): "b"},
		Observer:    port16(t, obsAddr),
		Control:     map[uint16]string{},
		Clients:     clients,
		WindowStart: start,
		WindowEnd:   end,
	}
	r.summary = fmt.Sprintf("window %s..%s (%.1fs); listeners a=%s b=%s; local API a=%s b=%s; observer %s; "+
		"daemon-recorded outbound connections: %d; messages A->B %s, B->A %s (both DONE), 1 MiB blob %s (AVAILABLE)",
		start.UTC().Format("15:04:05.000"), end.UTC().Format("15:04:05.000"), end.Sub(start).Seconds(),
		b.A.Listen, b.B.Listen, b.A.API, b.B.API, obsAddr, len(clients), ab, ba, fid)
	return r
}

func observerAccepts(evs []observerEvent) []observerEvent {
	var res []observerEvent
	for _, e := range evs {
		if e.Event == "accepted" {
			res = append(res, e)
		}
	}
	return res
}

// T5 No third party: every A2A packet in the capture has endpoints {A, B}.
func TestT5NoThirdParty(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Fatal("T5 needs a tcpdump capture of loopback; there is no Windows procedure. Run T5 on macOS or Linux.")
	}
	pcap := os.Getenv("A2A_PCAP")
	fault := os.Getenv("A2A_FAULT_THIRD_PARTY") == "1"
	if pcap != "" {
		if _, _, err := ReadCapture(pcap); err != nil {
			t.Fatalf("A2A_PCAP=%s is not a readable capture (%v). Start tcpdump first:\n%s", pcap, err, t5Commands())
		}
	}
	run := runT5Scenario(t, fault)
	t.Logf("scenario: %s", run.summary)
	accepts := observerAccepts(run.observer)
	for _, e := range accepts {
		t.Logf("observer accepted a connection from %s at %s", e.Remote, e.Time)
	}
	if pcap == "" {
		t.Fatalf("T5 FAIL: no capture to analyse (A2A_PCAP is not set). The build user cannot capture packets on this "+
			"machine, so the operator captures as root and T5 analyses the file. The scenario above ran; "+
			"observer accepted %d connection(s). Run, ready to paste:\n%s", len(accepts), t5Commands())
	}
	time.Sleep(2 * time.Second) // tcpdump -U writes each packet; give the last ones time to land
	pkts, desc, err := ReadCapture(pcap)
	if err != nil {
		t.Fatalf("read %s: %v", pcap, err)
	}
	run.known.Strict = os.Getenv("A2A_T5_STRICT") == "1"
	flows, problems := Analyze(pkts, run.known)
	for _, e := range accepts {
		problems = append(problems, fmt.Sprintf("observer accepted a connection from %s at %s", e.Remote, e.Time))
	}
	a2a, unrelated := 0, 0
	for _, f := range flows {
		switch f.Class {
		case "A2A":
			a2a++
		case "unrelated":
			unrelated++
		}
	}
	mode := "scoped (default: flows touching no daemon endpoint are 'unrelated', listed, not failed)"
	if run.known.Strict {
		mode = "strict (A2A_T5_STRICT=1: every unexplained flow fails)"
	}
	t.Logf("capture %s: %s; %d packets, %d distinct 4-tuples, %d A2A, %d unrelated; mode %s",
		pcap, desc, len(pkts), len(flows), a2a, unrelated, mode)
	t.Logf("every 4-tuple in the capture:\n%s", FlowTable(flows))
	if fault {
		t.Logf("A2A_FAULT_THIRD_PARTY=1: %s", run.faultLine)
	}
	if len(problems) > 0 {
		t.Fatalf("T5 FAIL: %d problem(s):\n  %s", len(problems), strings.Join(problems, "\n  "))
	}
	t.Logf("T5 PASS: %d A2A 4-tuples, each between one daemon's listener and the other daemon's recorded client port "+
		"on 127.0.0.1; every daemon-recorded connection found in the capture; no daemon endpoint reached a third address "+
		"or DNS; observer never an endpoint; %d unrelated flow(s) listed, mode %s", a2a, unrelated, mode)
}

// The negative control's mechanism, without a capture: with the fault armed,
// daemon A really connects to the third party inside the window, the far end
// (the observer) records it, and A's own connection records do not show it.
func TestFaultThirdPartyConnects(t *testing.T) {
	t.Parallel()
	run := runT5Scenario(t, true)
	acc := observerAccepts(run.observer)
	if len(acc) != 1 {
		t.Fatalf("observer accepted %d connections, want exactly 1: %+v", len(acc), run.observer)
	}
	var fl struct {
		Local, Remote string
	}
	json.Unmarshal([]byte(run.faultLine), &fl)
	if acc[0].Remote != fl.Local || port16(t, fl.Remote) != run.known.Observer {
		t.Fatalf("observer saw %s, A logged %s -> %s", acc[0].Remote, fl.Local, fl.Remote)
	}
	for _, c := range run.known.Clients {
		if c.LocalPort == port16(t, fl.Local) {
			t.Fatal("the fault connection went through the connection tracker; it must bypass it")
		}
	}
	at, _ := time.Parse(time.RFC3339Nano, acc[0].Time)
	if at.Before(run.known.WindowStart) || at.After(run.known.WindowEnd) {
		t.Fatalf("fault connection at %s is outside the window", at)
	}
	t.Logf("FAULT CONTROL PASS: A opened a real TCP connection %s -> %s inside the window; the observer accepted it from %s at %s; "+
		"A's tracked connections do not include it (only a capture or the far end can see it)", fl.Local, fl.Remote, acc[0].Remote, acc[0].Time)
}

// ---- Capture analysis on hand-built captures (no privileges needed) ----

type synthPkt struct {
	at       time.Duration // after window start
	src, dst string
	syn, ack bool
	udp      bool
}

func ipv4Frame(p synthPkt) []byte {
	s, d := netip.MustParseAddrPort(p.src), netip.MustParseAddrPort(p.dst)
	var l4 []byte
	proto := byte(6)
	if p.udp {
		proto = 17
		l4 = make([]byte, 8)
		binary.BigEndian.PutUint16(l4[4:6], 8)
	} else {
		l4 = make([]byte, 20)
		l4[12] = 5 << 4
		if p.syn {
			l4[13] |= 0x02
		}
		if p.ack {
			l4[13] |= 0x10
		}
	}
	binary.BigEndian.PutUint16(l4[0:2], s.Port())
	binary.BigEndian.PutUint16(l4[2:4], d.Port())
	ip := make([]byte, 20)
	ip[0], ip[8], ip[9] = 0x45, 64, proto
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(l4)))
	sa, da := s.Addr().As4(), d.Addr().As4()
	copy(ip[12:16], sa[:])
	copy(ip[16:20], da[:])
	return append(ip, l4...)
}

func linkFrame(link int, ip []byte) []byte {
	switch link {
	case linkEthernet:
		h := make([]byte, 14)
		binary.BigEndian.PutUint16(h[12:14], 0x0800)
		return append(h, ip...)
	case linkNull:
		h := make([]byte, 4)
		binary.LittleEndian.PutUint32(h, 2)
		return append(h, ip...)
	}
	panic("link")
}

func writePcap(t *testing.T, path string, link int, bo binary.AppendByteOrder, nano bool, base time.Time, pkts []synthPkt) {
	t.Helper()
	var b []byte
	magic := uint32(0xa1b2c3d4)
	if nano {
		magic = 0xa1b23c4d
	}
	b = bo.AppendUint32(b, magic)
	b = bo.AppendUint16(b, 2)
	b = bo.AppendUint16(b, 4)
	b = bo.AppendUint32(b, 0)
	b = bo.AppendUint32(b, 0)
	b = bo.AppendUint32(b, 262144)
	b = bo.AppendUint32(b, uint32(link))
	for _, p := range pkts {
		ts := base.Add(p.at)
		fr := linkFrame(link, ipv4Frame(p))
		frac := uint32(ts.Nanosecond() / 1000)
		if nano {
			frac = uint32(ts.Nanosecond())
		}
		b = bo.AppendUint32(b, uint32(ts.Unix()))
		b = bo.AppendUint32(b, frac)
		b = bo.AppendUint32(b, uint32(len(fr)))
		b = bo.AppendUint32(b, uint32(len(fr)))
		b = append(b, fr...)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writePcapng(t *testing.T, path string, link int, base time.Time, pkts []synthPkt) {
	t.Helper()
	le := binary.LittleEndian
	block := func(typ uint32, body []byte) []byte {
		for len(body)%4 != 0 {
			body = append(body, 0)
		}
		n := uint32(12 + len(body))
		out := le.AppendUint32(nil, typ)
		out = le.AppendUint32(out, n)
		out = append(out, body...)
		return le.AppendUint32(out, n)
	}
	shb := le.AppendUint32(nil, 0x1a2b3c4d)
	shb = le.AppendUint16(shb, 1)
	shb = le.AppendUint16(shb, 0)
	shb = le.AppendUint64(shb, ^uint64(0))
	b := block(0x0a0d0d0a, shb)
	idb := le.AppendUint16(nil, uint16(link))
	idb = le.AppendUint16(idb, 0)
	idb = le.AppendUint32(idb, 262144)
	idb = le.AppendUint16(idb, 9) // if_tsresol = 10^-9
	idb = le.AppendUint16(idb, 1)
	idb = append(idb, 9, 0, 0, 0)
	idb = le.AppendUint32(idb, 0) // opt_endofopt
	b = append(b, block(1, idb)...)
	b = append(b, block(0x80000001, []byte("vendor block to skip"))...)
	for _, p := range pkts {
		ts := uint64(base.Add(p.at).UnixNano())
		fr := linkFrame(link, ipv4Frame(p))
		epb := le.AppendUint32(nil, 0)
		epb = le.AppendUint32(epb, uint32(ts>>32))
		epb = le.AppendUint32(epb, uint32(ts))
		epb = le.AppendUint32(epb, uint32(len(fr)))
		epb = le.AppendUint32(epb, uint32(len(fr)))
		epb = append(epb, fr...)
		b = append(b, block(6, epb)...)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func synthKnown(base time.Time) Known {
	return Known{
		Loopback: netip.MustParseAddr("127.0.0.1"),
		Listen:   map[uint16]string{21001: "a", 21002: "b"},
		API:      map[uint16]string{21011: "a", 21012: "b"},
		Observer: 21099,
		Control:  map[uint16]string{},
		Clients: []ClientConn{
			{Node: "b", LocalPort: 40001, RemotePort: 21001, Opened: base.Add(2 * time.Second)},
			{Node: "a", LocalPort: 40002, RemotePort: 21002, Opened: base.Add(3 * time.Second)},
		},
		WindowStart: base,
		WindowEnd:   base.Add(60 * time.Second),
	}
}

func cleanSynth() []synthPkt {
	return []synthPkt{
		{at: -10 * time.Second, src: "127.0.0.1:50000", dst: "127.0.0.1:631", syn: true},
		{at: 1 * time.Second, src: "127.0.0.1:45000", dst: "127.0.0.1:21011", syn: true},
		{at: 1100 * time.Millisecond, src: "127.0.0.1:21011", dst: "127.0.0.1:45000", syn: true, ack: true},
		{at: 2 * time.Second, src: "127.0.0.1:40001", dst: "127.0.0.1:21001", syn: true},
		{at: 2100 * time.Millisecond, src: "127.0.0.1:21001", dst: "127.0.0.1:40001", syn: true, ack: true},
		{at: 2200 * time.Millisecond, src: "127.0.0.1:40001", dst: "127.0.0.1:21001", ack: true},
		{at: 3 * time.Second, src: "127.0.0.1:40002", dst: "127.0.0.1:21002", syn: true},
		{at: 3100 * time.Millisecond, src: "127.0.0.1:21002", dst: "127.0.0.1:40002", syn: true, ack: true},
	}
}

func analyzeFile(t *testing.T, path string, k Known) ([]*Flow, []string, string) {
	t.Helper()
	pkts, desc, err := ReadCapture(path)
	if err != nil {
		t.Fatalf("ReadCapture: %v", err)
	}
	flows, problems := Analyze(pkts, k)
	return flows, problems, desc
}

// The same clean traffic in four file formats must classify identically.
func TestCaptureAnalysisFormatsClean(t *testing.T) {
	base := time.Now().Truncate(time.Second)
	dir := t.TempDir()
	files := map[string]func(string){
		"pcap-le-usec-ethernet": func(p string) { writePcap(t, p, linkEthernet, binary.LittleEndian, false, base, cleanSynth()) },
		"pcap-be-nsec-ethernet": func(p string) { writePcap(t, p, linkEthernet, binary.BigEndian, true, base, cleanSynth()) },
		"pcap-le-usec-null":     func(p string) { writePcap(t, p, linkNull, binary.LittleEndian, false, base, cleanSynth()) },
		"pcapng-nsec-null":      func(p string) { writePcapng(t, p, linkNull, base, cleanSynth()) },
	}
	var ref string
	for name, write := range files {
		p := filepath.Join(dir, name)
		write(p)
		flows, problems, desc := analyzeFile(t, p, synthKnown(base))
		if len(problems) != 0 {
			t.Fatalf("%s (%s): clean capture reported problems: %v", name, desc, problems)
		}
		table := FlowTable(flows)
		if ref == "" {
			ref = table
			t.Logf("clean synthetic capture, every 4-tuple:\n%s", table)
		} else if table != ref {
			t.Fatalf("%s classified differently:\n%s\nvs\n%s", name, table, ref)
		}
	}
}

// Each fault must be reported, naming the offending 4-tuple.
func TestCaptureAnalysisCatches(t *testing.T) {
	base := time.Now().Truncate(time.Second)
	strict := func(k Known) Known { k.Strict = true; return k }
	observerHit := func(p []synthPkt) []synthPkt {
		// The fault dial bypasses the tracker: its client port is unrecorded.
		return append(p, synthPkt{at: 5 * time.Second, src: "127.0.0.1:40050", dst: "127.0.0.1:21099", syn: true})
	}
	cases := []struct {
		name  string
		edit  func([]synthPkt) []synthPkt
		known func(Known) Known
		want  string
	}{
		{"third-party connection to the observer (scoped)", observerHit, nil,
			"tcp 127.0.0.1:40050 -> 127.0.0.1:21099: the observer (port 21099, a third process running no A2A code) is an endpoint"},
		{"third-party connection to the observer (strict)", observerHit, strict,
			"tcp 127.0.0.1:40050 -> 127.0.0.1:21099: the observer (port 21099, a third process running no A2A code) is an endpoint"},
		{"unrelated loopback flow (strict only)", func(p []synthPkt) []synthPkt {
			return append(p, synthPkt{at: 5 * time.Second, src: "127.0.0.1:40051", dst: "127.0.0.1:23456", syn: true})
		}, strict, "tcp 127.0.0.1:40051 -> 127.0.0.1:23456: strict (A2A_T5_STRICT=1): unclassified"},
		{"unrelated DNS to a third address (strict only)", func(p []synthPkt) []synthPkt {
			return append(p, synthPkt{at: 5 * time.Second, src: "127.0.0.1:53000", dst: "127.0.0.53:53", udp: true})
		}, strict, "udp 127.0.0.1:53000 <> 127.0.0.53:53: strict (A2A_T5_STRICT=1): third address: only 127.0.0.1 may appear; DNS (port 53)"},
		{"daemon client port doing DNS to a third address", func(p []synthPkt) []synthPkt {
			return append(p, synthPkt{at: 5 * time.Second, src: "127.0.0.1:40002", dst: "127.0.0.53:53", udp: true})
		}, nil, "udp 127.0.0.1:40002 <> 127.0.0.53:53: third address: only 127.0.0.1 may appear; DNS (port 53)"},
		{"daemon listener talking to a non-loopback address", func(p []synthPkt) []synthPkt {
			return append(p, synthPkt{at: 5 * time.Second, src: "192.0.2.7:41000", dst: "127.0.0.1:21001", syn: true})
		}, nil, "tcp 192.0.2.7:41000 -> 127.0.0.1:21001: third address"},
		{"listener reached by its own daemon", func(p []synthPkt) []synthPkt {
			return append(p, synthPkt{at: 5 * time.Second, src: "127.0.0.1:40003", dst: "127.0.0.1:21001", syn: true})
		}, func(k Known) Known {
			k.Clients = append(k.Clients, ClientConn{Node: "a", LocalPort: 40003, RemotePort: 21001, Opened: base.Add(5 * time.Second)})
			return k
		}, "daemon a dialled its own listener"},
		{"listener reached by an unrecorded client", func(p []synthPkt) []synthPkt {
			return append(p, synthPkt{at: 5 * time.Second, src: "127.0.0.1:41234", dst: "127.0.0.1:21001", syn: true})
		}, nil, "tcp 127.0.0.1:41234 -> 127.0.0.1:21001: listener of a reached from client port 41234 that no daemon recorded"},
		// The same port number can belong to two sockets: the peer connection
		// closes and the kernel hands the port to a control dial. When the
		// capture shows both flows and they do not overlap, it is a port
		// number and not peer traffic. While they overlap it cannot be, so
		// the same shape must still fail.
		{"recorded client port reaching a local API while the peer connection is open", func(p []synthPkt) []synthPkt {
			return append(p, synthPkt{at: 3050 * time.Millisecond, src: "127.0.0.1:40002", dst: "127.0.0.1:21011", syn: true})
		}, nil, "tcp 127.0.0.1:40002 -> 127.0.0.1:21011: daemon a's peer client port reached local API of a"},
		{"capture missed a recorded A2A connection", func(p []synthPkt) []synthPkt {
			var out []synthPkt
			for _, x := range p {
				if !strings.Contains(x.src+x.dst, "40002") {
					out = append(out, x)
				}
			}
			return out
		}, nil, "daemon a recorded connection 127.0.0.1:40002 -> 127.0.0.1:21002"},
		{"empty capture", func([]synthPkt) []synthPkt { return nil }, nil, "has no A2A flow"},
	}
	dir := t.TempDir()
	for i, c := range cases {
		p := filepath.Join(dir, fmt.Sprintf("case%d.pcap", i))
		writePcap(t, p, linkEthernet, binary.LittleEndian, false, base, c.edit(cleanSynth()))
		k := synthKnown(base)
		if c.known != nil {
			k = c.known(k)
		}
		flows, problems, _ := analyzeFile(t, p, k)
		joined := strings.Join(problems, "\n")
		if !strings.Contains(joined, c.want) {
			t.Fatalf("%s: problems do not name it.\nwant substring: %s\ngot:\n%s\n%s", c.name, c.want, joined, FlowTable(flows))
		}
		if i == 0 {
			t.Logf("injected synthetic capture, every 4-tuple:\n%s", FlowTable(flows))
		}
		t.Logf("caught %-45s -> %s", c.name, problems[0])
	}
}

// Host chatter that touches no daemon endpoint is listed as "unrelated" and
// does not fail the default (scoped) T5; A2A_T5_STRICT fails on it.
func TestCaptureAnalysisScopedChatter(t *testing.T) {
	base := time.Now().Truncate(time.Second)
	chatter := append(cleanSynth(),
		synthPkt{at: 4 * time.Second, src: "127.0.0.1:5353", dst: "127.0.0.1:5353", udp: true},
		synthPkt{at: 4 * time.Second, src: "127.0.0.1:52001", dst: "127.0.0.53:53", udp: true},
		synthPkt{at: 4 * time.Second, src: "127.0.0.1:52002", dst: "127.0.0.1:8080", syn: true},
	)
	p := filepath.Join(t.TempDir(), "chatter.pcap")
	writePcap(t, p, linkEthernet, binary.LittleEndian, false, base, chatter)
	k := synthKnown(base)
	flows, problems, _ := analyzeFile(t, p, k)
	unrelated := 0
	for _, f := range flows {
		if f.Class == "unrelated" {
			unrelated++
		}
	}
	if len(problems) != 0 || unrelated != 3 {
		t.Fatalf("scoped: problems %v, unrelated %d (want none, 3):\n%s", problems, unrelated, FlowTable(flows))
	}
	t.Logf("scoped mode, host chatter listed and not failed:\n%s", FlowTable(flows))
	k.Strict = true
	_, problems, _ = analyzeFile(t, p, k)
	if len(problems) != 3 {
		t.Fatalf("strict: want 3 problems, got %v", problems)
	}
	for _, pr := range problems {
		t.Logf("strict mode fails: %s", pr)
	}
}

// A recorded peer client port can be reused by a control dial once the peer
// connection has closed: one port number, two sockets. The capture shows the
// two flows apart in time, so it must be listed as excluded, not failed - and
// the same shape overlapping in time must still fail (see
// TestCaptureAnalysisCatches).
func TestCaptureAnalysisPortReuse(t *testing.T) {
	base := time.Now().Truncate(time.Second)
	p := filepath.Join(t.TempDir(), "reuse.pcap")
	writePcap(t, p, linkEthernet, binary.LittleEndian, false, base, append(cleanSynth(),
		synthPkt{at: 20 * time.Second, src: "127.0.0.1:40002", dst: "127.0.0.1:21011", syn: true},
		synthPkt{at: 20100 * time.Millisecond, src: "127.0.0.1:21011", dst: "127.0.0.1:40002", syn: true, ack: true},
	))
	flows, problems, _ := analyzeFile(t, p, synthKnown(base))
	if len(problems) != 0 {
		t.Fatalf("a reused client port was reported as a problem: %v\n%s", problems, FlowTable(flows))
	}
	var reuse *Flow
	for _, f := range flows {
		if f.Client.Port() == 40002 && f.Server.Port() == 21011 {
			reuse = f
		}
	}
	if reuse == nil || reuse.Class != "excluded" || !strings.Contains(reuse.Reason, "reused") {
		t.Fatalf("the API flow on the reused port is %+v, want excluded as a reuse\n%s", reuse, FlowTable(flows))
	}
	t.Logf("reuse listed and not failed: %s -> %s", reuse.tuple(), reuse.Reason)
}

// A flow that shares a recorded client port but is not the recorded 4-tuple
// must not be charged to the daemon, not even to a listener or to the
// daemon's own listener: the port number may have been handed to another
// socket. Both shapes used to fail; both are listed and not failed now. A dial
// to its own listener is proved by the daemon's own record (see
// TestCaptureAnalysisCatches), not inferred from a port number.
func TestCaptureAnalysisDoesNotChargeAReusedPort(t *testing.T) {
	base := time.Now().Truncate(time.Second)
	for _, dst := range []string{"127.0.0.1:22222", "127.0.0.1:21001"} {
		p := filepath.Join(t.TempDir(), "reused.pcap")
		writePcap(t, p, linkEthernet, binary.LittleEndian, false, base, append(cleanSynth(),
			synthPkt{at: 5 * time.Second, src: "127.0.0.1:40002", dst: dst, syn: true}))
		flows, problems, _ := analyzeFile(t, p, synthKnown(base))
		if len(problems) != 0 {
			t.Fatalf("a flow to %s on a reused client port was charged to the daemon: %v\n%s", dst, problems, FlowTable(flows))
		}
		var f *Flow
		for _, x := range flows {
			if x.Client.Port() == 40002 && x.Server.String() == dst {
				f = x
			}
		}
		if f == nil || f.Class != "unrelated" || !strings.Contains(f.Reason, "recorded to port 21002") {
			t.Fatalf("the flow to %s is %+v, want unrelated with the reason it is not the peer connection\n%s", dst, f, FlowTable(flows))
		}
		t.Logf("not charged to the daemon: %s -> %s", f.tuple(), f.Reason)

		// Strict mode still fails an unexplained flow, but the reason still
		// says it is not the daemon's connection.
		k := synthKnown(base)
		k.Strict = true
		_, problems, _ = analyzeFile(t, p, k)
		if len(problems) != 1 || !strings.Contains(problems[0], "strict (A2A_T5_STRICT=1): not attributed to a") {
			t.Fatalf("strict mode: want one unexplained-flow problem naming why it is not the daemon's, got %v", problems)
		}
	}
}

// The false positive that T5 produced in a parallel run: another test's
// connection used an ephemeral port, its socket closed, the kernel handed the
// port number to daemon a's next connection, and the analysis attributed the
// earlier flow to a. The earlier flow shares only a port number with the
// record: its destination is not the recorded one (and it started before the
// capture window opened), so it is not that connection and must not fail the
// test that exists to prove we never talk to a third party.
//
// Expected to fail on the code before the fix: any flow whose client port was
// a recorded one was charged to that daemon ("daemon a's client port 40002
// reached port 26900, which is not a peer listener").
func TestCaptureAnalysisPortReuseIsNotAttributedToTheDaemon(t *testing.T) {
	base := time.Now().Truncate(time.Second)
	pkts := append([]synthPkt{
		// Another test's connection, open before T5's window and still sending
		// inside it: port 40002, destination not a listener of ours.
		{at: -4 * time.Second, src: "127.0.0.1:40002", dst: "127.0.0.1:26900", syn: true},
		{at: 1 * time.Second, src: "127.0.0.1:40002", dst: "127.0.0.1:26900", ack: true},
	}, cleanSynth()...)
	p := filepath.Join(t.TempDir(), "reuse-across-tests.pcap")
	writePcap(t, p, linkEthernet, binary.LittleEndian, false, base, pkts)
	flows, problems, _ := analyzeFile(t, p, synthKnown(base))
	if len(problems) != 0 {
		t.Fatalf("the port number another test used was attributed to daemon a: %v\n%s", problems, FlowTable(flows))
	}
	var reused *Flow
	for _, f := range flows {
		if f.Client.Port() == 40002 && f.Server.Port() == 26900 {
			reused = f
		}
	}
	if reused == nil || reused.Class != "unrelated" || !strings.Contains(reused.Reason, "recorded to port 21002") {
		t.Fatalf("the flow on the reused port is %+v, want it listed as unrelated and saying why it is not the peer connection\n%s",
			reused, FlowTable(flows))
	}
	t.Logf("not attributed, and still listed: %s -> %s", reused.tuple(), reused.Reason)
}

// Each of the three conditions that make a flow the recorded peer connection
// is necessary on its own. Without the first, any flow on a reused port is
// ours; without the second, a connection to a third party on the recorded
// port is ours; without the third, a socket that existed before the run is
// ours.
func TestPeerConnectionAttributionNeedsAllThree(t *testing.T) {
	base := time.Now().Truncate(time.Second)
	k := synthKnown(base)
	c := ClientConn{Node: "b", LocalPort: 40010, RemotePort: 21001, Opened: base.Add(time.Second)}
	flow := func(client, server string, at time.Duration) *Flow {
		return &Flow{Proto: "tcp", Client: netip.MustParseAddrPort(client), Server: netip.MustParseAddrPort(server),
			DirKnown: true, First: base.Add(at), Last: base.Add(at + time.Second), InWindow: 1}
	}
	noListener := k
	noListener.Listen = map[uint16]string{21002: "b"}
	cases := []struct {
		name string
		k    Known
		f    *Flow
		want bool
	}{
		{"the recorded 4-tuple, to the peer's listener, inside the window", k,
			flow("127.0.0.1:40010", "127.0.0.1:21001", time.Second), true},
		{"the same client port to another destination", k,
			flow("127.0.0.1:40010", "127.0.0.1:26900", time.Second), false},
		{"another client port to the peer's listener", k,
			flow("127.0.0.1:40011", "127.0.0.1:21001", time.Second), false},
		{"a destination outside the 4-tuple's loopback peer", noListener,
			flow("127.0.0.1:40010", "127.0.0.1:21001", time.Second), false},
		{"a flow first seen before the window opened", k,
			flow("127.0.0.1:40010", "127.0.0.1:21001", -2*time.Second), false},
	}
	for _, cse := range cases {
		if got := isPeerConnection(cse.f, cse.k, c); got != cse.want {
			t.Errorf("%s: isPeerConnection = %v, want %v", cse.name, got, cse.want)
		}
	}
}

// A capture file that tcpdump is still writing ends mid-record; the reader
// must return the complete packets and no error.
func TestCaptureReaderTruncatedTail(t *testing.T) {
	base := time.Now().Truncate(time.Second)
	p := filepath.Join(t.TempDir(), "partial.pcap")
	writePcap(t, p, linkEthernet, binary.LittleEndian, false, base, cleanSynth())
	b, _ := os.ReadFile(p)
	os.WriteFile(p, b[:len(b)-10], 0o600)
	pkts, _, err := ReadCapture(p)
	if err != nil || len(pkts) != len(cleanSynth())-1 {
		t.Fatalf("truncated tail: %d packets, err %v", len(pkts), err)
	}
	os.WriteFile(p, []byte("not a capture at all"), 0o600)
	if _, _, err := ReadCapture(p); err == nil {
		t.Fatal("garbage accepted as a capture")
	}
}
