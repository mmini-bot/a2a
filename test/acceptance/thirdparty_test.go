package acceptance

import (
	"testing"
	"time"
)

// TestNoThirdPartyConnections asserts that a node only ever opens peer
// connections to nodes the roster names.
//
// This is the automatic half of T5. T5 watches the wire with tcpdump, which
// needs root and therefore runs only when an operator drives it; nobody would
// notice a regression between two manual runs. This test reads the daemon's own
// connection record - GET /local/v1/conns, which the daemon fills for every
// connection it dials or accepts - and asserts that no outbound connection goes
// anywhere except a peer's listener.
//
// It is weaker than T5 in one direction: it sees what the daemon knows about,
// not every packet the host emits. It is stronger in the one that matters for
// regressions: it runs on every push.
func TestNoThirdPartyConnections(t *testing.T) {
	b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true})
	defer b.A.KillDaemon()
	defer b.B.KillDaemon()
	b.WaitReady()

	// Drive real traffic. The first sync also makes each side dial the other, so
	// the connection record has something in it even when probes have not run.
	so, se, code := b.A.Run("send", "--to", "b", "--text", "third-party check")
	if code != 0 {
		t.Fatalf("send: exit %d\n%s\n%s", code, so, se)
	}
	if _, _, code := b.B.Run("send", "--to", "a", "--text", "third-party check, other way"); code != 0 {
		t.Fatalf("reverse send: exit %d", code)
	}

	// Give both sides a moment to finish their exchanges and close them.
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if bothIdle(t, b) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}

	// The only addresses a peer connection may name are the two listeners. The
	// local API ports are not in this set on purpose: the daemon never dials one.
	allowed := map[string]string{
		b.A.Listen: "node a's listener",
		b.B.Listen: "node b's listener",
	}

	for _, h := range []*Host{b.A, b.B} {
		conns, err := h.Conns()
		if err != nil {
			t.Fatalf("%s: read connection record: %v", h.Name, err)
		}
		outbound := 0
		for _, c := range conns {
			if c.Dir != "outbound" {
				continue
			}
			outbound++
			if why, ok := allowed[c.Remote]; !ok {
				t.Errorf("%s dialled %s (%s), which is not a peer listener in the roster: "+
					"allowed are %v. A node that reaches anything else has a relay or a "+
					"callback in it", h.Name, c.Remote, c.Dir, allowed)
				_ = why
				continue
			}
			// A connection to the right address still has to be the right kind of
			// traffic: a peer connection carries bytes in both directions.
			if c.BytesIn == 0 && c.BytesOut == 0 && c.Open {
				t.Logf("%s: open connection to %s has moved no bytes yet (opened %s)",
					h.Name, c.Remote, c.Opened)
			}
		}
		if outbound == 0 {
			t.Errorf("%s recorded no outbound peer connection at all: this test proves nothing "+
				"if the traffic never happened", h.Name)
		}
	}
}

// bothIdle reports whether neither side has an exchange in flight: every sent
// message has reached a terminal-or-accepted state on the sender's side.
func bothIdle(t *testing.T, b *Bench) bool {
	t.Helper()
	for _, h := range []*Host{b.A, b.B} {
		var rows []struct {
			State string `json:"state"`
		}
		if err := h.LocalGET("/local/v1/status", &rows); err != nil {
			return false
		}
		for _, r := range rows {
			switch r.State {
			case "QUEUED", "WAITING_PATH", "IN_FLIGHT":
				return false
			}
		}
	}
	return true
}
