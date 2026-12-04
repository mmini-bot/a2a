package readiness

import (
	"strings"
	"testing"
	"time"
)

// The bound must cover the spec's start-up timing: jitter, then a probe
// interval, then a sync interval. A bound below that sum would flake by design.
func TestBoundCoversJitterProbeAndSync(t *testing.T) {
	if Jitter != 30*time.Second || Probe != 60*time.Second || Sync != 30*time.Second {
		t.Fatalf("the spec constants changed (jitter %s, probe %s, sync %s); re-derive the bound", Jitter, Probe, Sync)
	}
	if min := Jitter + Probe + Sync; Bound < min {
		t.Errorf("the bound %s is below jitter + probe + sync = %s", Bound, min)
	}
	if Bound != Jitter+Probe+Sync+Slack {
		t.Errorf("the bound %s is not the sum of its parts", Bound)
	}
	if Bound > 5*time.Minute {
		t.Errorf("the bound %s is so long that a real fault would take minutes to show", Bound)
	}
	if Poll >= LogEvery || LogEvery >= Bound {
		t.Errorf("poll %s, log interval %s and bound %s are not in order", Poll, LogEvery, Bound)
	}
}

func peer(mode, dialOK string) Peer {
	return Peer{Peer: "x", Mode: mode, LastDialOK: dialOK}
}

// The predicate asserts what the bench always asserted.
func TestReadyPredicate(t *testing.T) {
	ok := Side{Name: "a", Alive: true, Peers: []Peer{peer("DUPLEX", "2026-01-01T00:00:00Z")}}
	cases := []struct {
		name        string
		side        Side
		peerListens bool
		want        bool
	}{
		{"peer listens and was dialled", ok, true, true},
		{"peer listens and was never dialled", Side{Peers: []Peer{peer("I_DIAL", "")}}, true, false},
		{"peer does not listen, nothing to dial", Side{Peers: []Peer{peer("THEY_DIAL", "")}}, false, true},
		{"no peers listed", Side{}, false, false},
		{"two peers listed", Side{Peers: []Peer{peer("DUPLEX", "t"), peer("DUPLEX", "t")}}, true, false},
		{"peers answer failed", Side{PeersErr: "exit 1"}, false, false},
	}
	for _, c := range cases {
		if got := SideReady(c.side, c.peerListens); got != c.want {
			t.Errorf("%s: SideReady = %v, want %v", c.name, got, c.want)
		}
	}
	a := Side{Name: "a", Peers: []Peer{peer("DUPLEX", "t")}}
	b := Side{Name: "b", Peers: []Peer{peer("DUPLEX", "")}}
	if Ready(a, b, true, true) {
		t.Error("the bench is ready although b has never dialled a, and a listens")
	}
	if !Ready(a, b, false, true) {
		t.Error("the bench is not ready although a does not listen and a has dialled b")
	}
}

// On timeout the message must let a reader tell load from a fault: each side's
// mode, the dial evidence, the last error, the roster seq, whether the process
// is alive and its last log lines.
func TestTimeoutDiagnosticNamesEachSide(t *testing.T) {
	a := Side{Name: "a", Alive: true, RosterSeq: "7", LogTail: "a log:\n  line one of a\n  line two of a",
		Peers: []Peer{{Peer: "b", Mode: "THEY_DIAL", Reason: "my dials fail; the peer dials me",
			LastDialFail: "2026-01-01T00:00:10Z", LastError: "connection refused", LastErrorKind: "cannot_reach"}}}
	b := Side{Name: "b", Alive: false, RosterSeq: "6", LogTail: "b log:\n  b died here",
		Peers: []Peer{{Peer: "a", Mode: "NO_PATH_MEASURED", FirstContact: true, PeerRosterSeq: 7}}}
	msg := Timeout(151*time.Second, a, b)
	for _, want := range []string{
		"bench not ready after 2m31s", "bound 2m30s",
		"THEY_DIAL", "NO_PATH_MEASURED",
		"my dials fail; the peer dials me",
		"a: process alive", "b: process NOT RUNNING",
		"roster seq 7", "roster seq 6",
		"last dial fail: 2026-01-01T00:00:10Z", "last dial ok: never",
		"connection refused", "cannot_reach",
		"line two of a", "b died here",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("the timeout message does not contain %q:\n%s", want, msg)
		}
	}
}

// A side whose peers answer failed still gets a line, and the progress line
// carries the elapsed time and each side's mode.
func TestProgressShowsElapsedTimeAndModes(t *testing.T) {
	a := Side{Name: "a", Peers: []Peer{{Mode: "I_DIAL", Reason: "my dials succeed", LastDialOK: "t0"}}}
	b := Side{Name: "b", PeersErr: "a2a peers exited 1"}
	line := Progress(10*time.Second, a, b)
	for _, want := range []string{"10s", "2m30s", "a: mode=I_DIAL", `evidence="my dials succeed"`, "b: no peers answer", "a2a peers exited 1"} {
		if !strings.Contains(line, want) {
			t.Errorf("the progress line does not contain %q: %s", want, line)
		}
	}
}
