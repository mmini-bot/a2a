package pairmode

import "testing"

func TestDecide(t *testing.T) {
	// Field order: PeerListens, SelfListens, LastDialOKAgeS, LastDialFailAgeS,
	// LastContactAgeS, LastRefusedAgeS.
	cases := []struct {
		name string
		ev   Evidence
		want Mode
	}{
		{"neither side listens", Evidence{false, false, -1, -1, -1, -1}, NoPathDeclared},
		{"both directions work", Evidence{true, true, 5, -1, 10, -1}, Duplex},
		{"never dialled by peer", Evidence{true, true, 5, -1, -1, -1}, IDial},
		{"contact too old", Evidence{true, true, 5, -1, 400, -1}, IDial},
		{"optimistic before evidence", Evidence{true, false, -1, -1, -1, -1}, IDial},
		{"peer has no listener", Evidence{false, true, -1, -1, -1, -1}, TheyDial},
		{"my probes fail, peer dials me", Evidence{true, true, 90, 3, 20, -1}, TheyDial},
		{"only failures, nobody dials", Evidence{true, true, -1, 3, -1, -1}, NoPathMeasured},
		{"old success then failure", Evidence{true, false, 100, 4, -1, -1}, NoPathMeasured},

		// Reached-but-refused evidence is separate from cannot-reach evidence.
		{"fresh success then a refusal keeps the dial", Evidence{true, true, 30, -1, 10, 5}, Duplex},
		{"refusal alone is not a working dial", Evidence{true, true, -1, -1, 10, 5}, TheyDial},
		{"refusal alone and nobody dials me", Evidence{true, true, -1, -1, -1, 5}, NoPathMeasured},
		{"old success then refusals stop counting", Evidence{true, true, 400, -1, 10, 5}, TheyDial},
		{"success after refusal", Evidence{true, true, 2, -1, 10, 50}, Duplex},
		{"dial failure newer than success still wins", Evidence{true, true, 30, 5, 10, 40}, TheyDial},
	}
	for _, c := range cases {
		if got, why := Decide(c.ev); got != c.want {
			t.Errorf("%s: Decide(%+v) = %s (%s), want %s", c.name, c.ev, got, why, c.want)
		}
	}
}
