package pairmode

import "testing"

func TestDecide(t *testing.T) {
	cases := []struct {
		name string
		ev   Evidence
		want Mode
	}{
		{"neither side listens", Evidence{
			PeerListens: false, SelfListens: false, LastDialOKAgeS: -1, LastDialFailAgeS: -1,
			LastContactAgeS: -1, LastRefusedAgeS: -1, LastRxAgeS: -1,
		}, NoPathDeclared},
		{"both directions work", Evidence{
			PeerListens: true, SelfListens: true, LastDialOKAgeS: 5, LastDialFailAgeS: -1,
			LastContactAgeS: 10, LastRefusedAgeS: -1, LastRxAgeS: -1,
		}, Duplex},
		{"never dialled by peer", Evidence{
			PeerListens: true, SelfListens: true, LastDialOKAgeS: 5, LastDialFailAgeS: -1,
			LastContactAgeS: -1, LastRefusedAgeS: -1, LastRxAgeS: -1,
		}, IDial},
		{"contact too old", Evidence{
			PeerListens: true, SelfListens: true, LastDialOKAgeS: 5, LastDialFailAgeS: -1,
			LastContactAgeS: 400, LastRefusedAgeS: -1, LastRxAgeS: -1,
		}, IDial},
		{"optimistic before evidence", Evidence{
			PeerListens: true, SelfListens: false, LastDialOKAgeS: -1, LastDialFailAgeS: -1,
			LastContactAgeS: -1, LastRefusedAgeS: -1, LastRxAgeS: -1,
		}, IDial},
		{"peer has no listener", Evidence{
			PeerListens: false, SelfListens: true, LastDialOKAgeS: -1, LastDialFailAgeS: -1,
			LastContactAgeS: -1, LastRefusedAgeS: -1, LastRxAgeS: -1,
		}, TheyDial},
		{"my probes fail, peer dials me", Evidence{
			PeerListens: true, SelfListens: true, LastDialOKAgeS: 90, LastDialFailAgeS: 3,
			LastContactAgeS: 20, LastRefusedAgeS: -1, LastRxAgeS: -1,
		}, TheyDial},
		{"only failures, nobody dials", Evidence{
			PeerListens: true, SelfListens: true, LastDialOKAgeS: -1, LastDialFailAgeS: 3,
			LastContactAgeS: -1, LastRefusedAgeS: -1, LastRxAgeS: -1,
		}, NoPathMeasured},
		{"old success then failure", Evidence{
			PeerListens: true, SelfListens: false, LastDialOKAgeS: 100, LastDialFailAgeS: 4,
			LastContactAgeS: -1, LastRefusedAgeS: -1, LastRxAgeS: -1,
		}, NoPathMeasured},

		// Reached-but-refused evidence is separate from cannot-reach evidence.
		{"fresh success then a refusal keeps the dial", Evidence{
			PeerListens: true, SelfListens: true, LastDialOKAgeS: 30, LastDialFailAgeS: -1,
			LastContactAgeS: 10, LastRefusedAgeS: 5, LastRxAgeS: -1,
		}, Duplex},
		{"refusal alone is not a working dial", Evidence{
			PeerListens: true, SelfListens: true, LastDialOKAgeS: -1, LastDialFailAgeS: -1,
			LastContactAgeS: 10, LastRefusedAgeS: 5, LastRxAgeS: -1,
		}, TheyDial},
		{"refusal alone and nobody dials me", Evidence{
			PeerListens: true, SelfListens: true, LastDialOKAgeS: -1, LastDialFailAgeS: -1,
			LastContactAgeS: -1, LastRefusedAgeS: 5, LastRxAgeS: -1,
		}, NoPathMeasured},
		{"old success then refusals stop counting", Evidence{
			PeerListens: true, SelfListens: true, LastDialOKAgeS: 400, LastDialFailAgeS: -1,
			LastContactAgeS: 10, LastRefusedAgeS: 5, LastRxAgeS: -1,
		}, TheyDial},
		{"success after refusal", Evidence{
			PeerListens: true, SelfListens: true, LastDialOKAgeS: 2, LastDialFailAgeS: -1,
			LastContactAgeS: 10, LastRefusedAgeS: 50, LastRxAgeS: -1,
		}, Duplex},
		{"dial failure newer than success still wins", Evidence{
			PeerListens: true, SelfListens: true, LastDialOKAgeS: 30, LastDialFailAgeS: 5,
			LastContactAgeS: 10, LastRefusedAgeS: 40, LastRxAgeS: -1,
		}, TheyDial},
	}
	for _, c := range cases {
		if got, why := Decide(c.ev); got != c.want {
			t.Errorf("%s: Decide(%+v) = %s (%s), want %s", c.name, c.ev, got, why, c.want)
		}
	}
}

func TestDecideMailReasons(t *testing.T) {
	cases := []struct {
		name   string
		ev     Evidence
		mode   Mode
		reason string
	}{
		{"no mail", Evidence{
			PeerListens: true, SelfListens: true, LastDialOKAgeS: 5, LastDialFailAgeS: -1,
			LastContactAgeS: -1, LastRefusedAgeS: -1, LastRxAgeS: -1,
		}, IDial,
			"my dials succeed; no contact from the peer for ever"},
		{"no mail without a listener", Evidence{
			PeerListens: true, SelfListens: false, LastDialOKAgeS: -1, LastDialFailAgeS: -1,
			LastContactAgeS: -1, LastRefusedAgeS: -1, LastRxAgeS: -1,
		}, IDial,
			"my dials succeed; I have no listener"},
		{"restored push without dial history", Evidence{
			PeerListens: true, SelfListens: true, LastDialOKAgeS: -1, LastDialFailAgeS: -1,
			LastContactAgeS: -1, LastRefusedAgeS: -1, LastRxAgeS: 30,
		}, IDial,
			"I last received mail from the peer 30s ago. No inbound dial recorded"},
		{"restored pull without dial history", Evidence{
			PeerListens: true, SelfListens: true, LastDialOKAgeS: -1, LastDialFailAgeS: -1,
			LastContactAgeS: -1, LastRefusedAgeS: -1, LastRxAgeS: 30, LastRxPulled: true,
		}, IDial,
			"I receive mail from the peer on my dials (last received 30s ago). No inbound dial recorded"},
		{"just received a push", Evidence{
			PeerListens: true, SelfListens: true, LastDialOKAgeS: 0, LastDialFailAgeS: -1,
			LastContactAgeS: -1, LastRefusedAgeS: -1, LastRxAgeS: 0,
		}, IDial,
			"I last received mail from the peer 0s ago. No inbound dial recorded"},
		{"pulled mail without a listener", Evidence{
			PeerListens: true, SelfListens: false, LastDialOKAgeS: 5, LastDialFailAgeS: -1,
			LastContactAgeS: -1, LastRefusedAgeS: -1, LastRxAgeS: 400, LastRxPulled: true,
		}, IDial,
			"I receive mail from the peer on my dials (last received 400s ago). No inbound dial recorded"},
		{"stale inbound contact", Evidence{
			PeerListens: true, SelfListens: true, LastDialOKAgeS: 5, LastDialFailAgeS: -1,
			LastContactAgeS: 400, LastRefusedAgeS: -1, LastRxAgeS: 5, LastRxPulled: true,
		}, IDial,
			"my dials succeed; no contact from the peer for 400s"},
		{"failed dial without mail", Evidence{
			PeerListens: true, SelfListens: true, LastDialOKAgeS: -1, LastDialFailAgeS: 3,
			LastContactAgeS: -1, LastRefusedAgeS: -1, LastRxAgeS: -1,
		}, NoPathMeasured,
			"my dials fail (last failure 3s ago) and no contact from the peer for ever"},
		{"failed dial after mail", Evidence{
			PeerListens: true, SelfListens: true, LastDialOKAgeS: 30, LastDialFailAgeS: 3,
			LastContactAgeS: -1, LastRefusedAgeS: -1, LastRxAgeS: 30,
		}, NoPathMeasured,
			"my dials fail (last failure 3s ago). No inbound dial recorded. Last mail from the peer arrived 30s ago"},
		{"refusal only with pulled mail", Evidence{
			PeerListens: true, SelfListens: true, LastDialOKAgeS: -1, LastDialFailAgeS: -1,
			LastContactAgeS: -1, LastRefusedAgeS: 5, LastRxAgeS: 30, LastRxPulled: true,
		}, NoPathMeasured,
			"the peer answers but its service refused me (last refusal 5s ago). No inbound dial recorded. Last mail from the peer arrived 30s ago"},
		{"refusal after mail", Evidence{
			PeerListens: true, SelfListens: true, LastDialOKAgeS: 400, LastDialFailAgeS: -1,
			LastContactAgeS: -1, LastRefusedAgeS: 5, LastRxAgeS: 400,
		}, NoPathMeasured,
			"the peer answers but its service refused me (last refusal 5s ago). No inbound dial recorded. Last mail from the peer arrived 400s ago"},
	}
	for _, c := range cases {
		if mode, reason := Decide(c.ev); mode != c.mode || reason != c.reason {
			t.Errorf("%s: Decide(%+v) = %s, %q, want %s, %q", c.name, c.ev, mode, reason, c.mode, c.reason)
		}
	}
}
