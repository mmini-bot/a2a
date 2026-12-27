package delegationclock

import (
	"errors"
	"testing"
	"time"
)

func TestEvaluateOSClock(t *testing.T) {
	cases := []struct {
		name        string
		status      int
		maxError    time.Duration
		uncertainty time.Duration
		want        bool
	}{
		{"synchronized within uncertainty", 0, 200 * time.Millisecond, 2 * time.Second, true},
		{"exact boundary", 0, 2 * time.Second, 2 * time.Second, true},
		{"unsync flag clear with other flags", 0x6001 &^ STAUnsync, 10 * time.Millisecond, 2 * time.Second, true},
		{"STA_UNSYNC set", STAUnsync, 0, 2 * time.Second, false},
		{"STA_UNSYNC with other flags", STAUnsync | 0x1, 0, 2 * time.Second, false},
		{"maxerror above uncertainty", 0, 2*time.Second + time.Millisecond, 2 * time.Second, false},
		{"negative maxerror", 0, -time.Millisecond, 2 * time.Second, false},
		{"zero uncertainty", 0, 0, 0, false},
		{"uncertainty above maximum", 0, 0, MaxUncertainty + time.Millisecond, false},
	}
	for _, tc := range cases {
		if got := EvaluateOSClock(tc.status, tc.maxError, tc.uncertainty); got != tc.want {
			t.Errorf("%s: EvaluateOSClock(%#x, %v, %v) = %v, want %v", tc.name, tc.status, tc.maxError, tc.uncertainty, got, tc.want)
		}
	}
	if STAUnsync != 0x40 {
		t.Fatalf("STA_UNSYNC constant changed: %#x", STAUnsync)
	}
}

func TestReadOSClockSampleReaderFailureIsUnsynchronized(t *testing.T) {
	old := readOSClock
	readOSClock = func() (int, time.Duration, error) {
		return 0, 0, errors.New("reader unavailable")
	}
	t.Cleanup(func() { readOSClock = old })
	if ReadOSClockSample(2 * time.Second) {
		t.Fatal("reader failure reported synchronized")
	}
}

func TestReadOSClockSampleDecision(t *testing.T) {
	old := readOSClock
	t.Cleanup(func() { readOSClock = old })
	readOSClock = func() (int, time.Duration, error) {
		return 0, 300 * time.Millisecond, nil
	}
	if !ReadOSClockSample(2 * time.Second) {
		t.Fatal("synchronized sample not accepted")
	}
	if ReadOSClockSample(100 * time.Millisecond) {
		t.Fatal("maxerror above configured uncertainty accepted")
	}
	readOSClock = func() (int, time.Duration, error) {
		return STAUnsync, 0, nil
	}
	if ReadOSClockSample(2 * time.Second) {
		t.Fatal("STA_UNSYNC sample accepted")
	}
}
