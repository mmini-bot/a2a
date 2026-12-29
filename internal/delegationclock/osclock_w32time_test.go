package delegationclock

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const w32TimeEnglishSample = "Leap Indicator: 0(no warning)\r\n" +
	"Stratum: 1 (primary reference - syncd by radio)\r\n" +
	"Precision: -23 (119.209ns per tick)\r\n" +
	"Root Delay: 0.0000455s\r\n" +
	"Root Dispersion: 0.8330918s\r\n" +
	"ReferenceId: 0x4C4F434C (source: \"locl\")\r\n" +
	"Last Successful Sync Time: 10/15/2025 8:34:12 AM\r\n" +
	"Source: Local CMOS Clock\r\n" +
	"Poll Interval: 6 (64s)\r\n"

func TestParseW32TimeStatusAccepted(t *testing.T) {
	const wantError = time.Duration(0.8330918 * float64(time.Second))
	status, maxError, err := parseW32TimeStatus([]byte(w32TimeEnglishSample))
	if err != nil {
		t.Fatalf("parseW32TimeStatus() error = %v", err)
	}
	if status != 0 {
		t.Errorf("status = %#x, want 0", status)
	}
	if maxError != wantError {
		t.Errorf("maxError = %v, want %v", maxError, wantError)
	}

	// Field order and LF-only line endings are accepted too.
	reordered := "Root Dispersion: 0.25s\nLeap Indicator: 2(last minute has 59 seconds)\n"
	status, maxError, err = parseW32TimeStatus([]byte(reordered))
	if err != nil || status != 0 || maxError != 250*time.Millisecond {
		t.Fatalf("reordered parse = %#x, %v, %v; want 0, 250ms", status, maxError, err)
	}
}

func TestParseW32TimeStatusLeapIndicator(t *testing.T) {
	cases := []struct {
		leap   string
		status int
	}{
		{"0(no warning)", 0},
		{"1(last minute has 61 seconds)", 0},
		{"2(last minute has 59 seconds)", 0},
		{"3(unsynchronized)", STAUnsync},
	}
	for _, tc := range cases {
		out := "Leap Indicator: " + tc.leap + "\nRoot Dispersion: 0.1s\n"
		status, maxError, err := parseW32TimeStatus([]byte(out))
		if err != nil {
			t.Errorf("leap %q: error = %v", tc.leap, err)
			continue
		}
		if status != tc.status {
			t.Errorf("leap %q: status = %#x, want %#x", tc.leap, status, tc.status)
		}
		if maxError != 100*time.Millisecond {
			t.Errorf("leap %q: maxError = %v, want 100ms", tc.leap, maxError)
		}
	}
}

func TestParseW32TimeStatusRejectsMalformedOutput(t *testing.T) {
	cases := []struct {
		name string
		out  string
	}{
		{"empty", ""},
		{"missing leap", "Root Dispersion: 0.1s\n"},
		{"missing dispersion", "Leap Indicator: 0(no warning)\n"},
		{"missing both", "Stratum: 1\nSource: Local CMOS Clock\n"},
		{"unknown locale", "Indicador de salto: 0(sin aviso)\nDispersion raiz: 0.1s\n"},
		{"duplicate leap", "Leap Indicator: 0(no warning)\nLeap Indicator: 0(no warning)\nRoot Dispersion: 0.1s\n"},
		{"duplicate dispersion", "Leap Indicator: 0(no warning)\nRoot Dispersion: 0.1s\nRoot Dispersion: 0.2s\n"},
		{"empty leap", "Leap Indicator:\nRoot Dispersion: 0.1s\n"},
		{"nonnumeric leap", "Leap Indicator: x(no warning)\nRoot Dispersion: 0.1s\n"},
		{"negative leap", "Leap Indicator: -1(no warning)\nRoot Dispersion: 0.1s\n"},
		{"large leap", "Leap Indicator: 4(no warning)\nRoot Dispersion: 0.1s\n"},
		{"malformed leap note", "Leap Indicator: 0(no warning\nRoot Dispersion: 0.1s\n"},
		{"empty leap note", "Leap Indicator: 0()\nRoot Dispersion: 0.1s\n"},
		{"empty dispersion", "Leap Indicator: 0(no warning)\nRoot Dispersion:\n"},
		{"missing seconds suffix", "Leap Indicator: 0(no warning)\nRoot Dispersion: 0.1\n"},
		{"nonnumeric dispersion", "Leap Indicator: 0(no warning)\nRoot Dispersion: abc\n"},
		{"nan dispersion", "Leap Indicator: 0(no warning)\nRoot Dispersion: NaNs\n"},
		{"inf dispersion", "Leap Indicator: 0(no warning)\nRoot Dispersion: Infs\n"},
		{"negative infinity dispersion", "Leap Indicator: 0(no warning)\nRoot Dispersion: -Infs\n"},
		{"negative dispersion", "Leap Indicator: 0(no warning)\nRoot Dispersion: -0.5s\n"},
		{"negative zero dispersion", "Leap Indicator: 0(no warning)\nRoot Dispersion: -0s\n"},
		{"overflow dispersion", "Leap Indicator: 0(no warning)\nRoot Dispersion: 1e20s\n"},
		{"huge float dispersion", "Leap Indicator: 0(no warning)\nRoot Dispersion: 1e309s\n"},
	}
	for _, tc := range cases {
		if status, maxError, err := parseW32TimeStatus([]byte(tc.out)); err == nil {
			t.Errorf("%s: accepted output as status %#x, maxError %v", tc.name, status, maxError)
		}
	}
}

func TestW32TimeCommandFailureAndReaderMapping(t *testing.T) {
	oldRunner := w32TimeStatusRunner
	t.Cleanup(func() { w32TimeStatusRunner = oldRunner })
	if _, _, err := parseW32TimeStatus([]byte(strings.ToUpper(w32TimeEnglishSample))); err == nil {
		t.Fatal("unrecognized labels accepted")
	}

	restore := SetOSClockReaderForTest(readW32TimeStatus)
	defer restore()

	// A failing command (for example, w32time service not started) fails closed.
	w32TimeStatusRunner = func() ([]byte, error) { return nil, errors.New("exit status 1") }
	if _, _, err := readW32TimeStatus(); err == nil || !strings.Contains(err.Error(), "w32tm") {
		t.Fatalf("readW32TimeStatus() error = %v, want wrapped command failure", err)
	}
	got, err := ReadOSClockUncertainty(2 * time.Second)
	if got != 0 || !errors.Is(err, ErrUnsynchronized) || !errors.Is(err, ErrClockReader) {
		t.Fatalf("ReadOSClockUncertainty() on command failure = %v, %v; want 0, ErrUnsynchronized+ErrClockReader", got, err)
	}
	if EvaluateOSClock(0, 0, 2*time.Second) != true {
		t.Fatal("sanity check failed")
	}

	// A synchronized English sample maps Root Dispersion to the actual bound.
	w32TimeStatusRunner = func() ([]byte, error) { return []byte(w32TimeEnglishSample), nil }
	const wantError = time.Duration(0.8330918 * float64(time.Second))
	status, maxError, err := readW32TimeStatus()
	if err != nil || status != 0 || maxError != wantError {
		t.Fatalf("readW32TimeStatus() = %#x, %v, %v; want 0, %v, nil", status, maxError, err, wantError)
	}
	if !EvaluateOSClock(status, maxError, 2*time.Second) {
		t.Fatal("synchronized in-limit sample rejected by EvaluateOSClock")
	}
	got, err = ReadOSClockUncertainty(2 * time.Second)
	if err != nil || got != wantError {
		t.Fatalf("ReadOSClockUncertainty() = %v, %v; want %v, nil", got, err, wantError)
	}
	got, err = ReadOSClockUncertainty(500 * time.Millisecond)
	if got != 0 || !errors.Is(err, ErrUnsynchronized) {
		t.Fatalf("ReadOSClockUncertainty() over limit = %v, %v; want 0, ErrUnsynchronized", got, err)
	}

	// Leap indicator 3 maps to STAUnsync and is refused.
	unsync := "Leap Indicator: 3(unsynchronized)\nRoot Dispersion: 0.05s\n"
	w32TimeStatusRunner = func() ([]byte, error) { return []byte(unsync), nil }
	status, maxError, err = readW32TimeStatus()
	if err != nil || status != STAUnsync || maxError != 50*time.Millisecond {
		t.Fatalf("unsync readW32TimeStatus() = %#x, %v, %v; want STAUnsync, 50ms, nil", status, maxError, err)
	}
	if EvaluateOSClock(status, maxError, 2*time.Second) {
		t.Fatal("unsynchronized sample accepted by EvaluateOSClock")
	}
	got, err = ReadOSClockUncertainty(2 * time.Second)
	if got != 0 || !errors.Is(err, ErrUnsynchronized) || errors.Is(err, ErrClockReader) {
		t.Fatalf("ReadOSClockUncertainty() unsync = %v, %v; want 0, ErrUnsynchronized", got, err)
	}

	// Unparseable output fails closed as a reader error, not as synchronized.
	w32TimeStatusRunner = func() ([]byte, error) { return []byte("garbage\n"), nil }
	got, err = ReadOSClockUncertainty(2 * time.Second)
	if got != 0 || !errors.Is(err, ErrUnsynchronized) || !errors.Is(err, ErrClockReader) {
		t.Fatalf("ReadOSClockUncertainty() on parse failure = %v, %v; want 0, ErrUnsynchronized+ErrClockReader", got, err)
	}
}
