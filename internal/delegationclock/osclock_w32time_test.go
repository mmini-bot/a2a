package delegationclock

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

const w32TimeSynchronizedSample = "Leap Indicator: 0(no warning)\r\n" +
	"Stratum: 2 (secondary reference - syncd by (S)NTP)\r\n" +
	"Precision: -23 (119.209ns per tick)\r\n" +
	"Root Delay: 0.0250230s\r\n" +
	"Root Dispersion: 0.0100000s\r\n" +
	"ReferenceId: 0x5E9D05B1 (source: \"time.windows.com,0x9\")\r\n" +
	"Last Successful Sync Time: 10/15/2025 8:34:12 AM\r\n" +
	"Source: time.windows.com,0x9\r\n" +
	"Poll Interval: 6 (64s)\r\n"

// w32TimeSynchronizedSample has 10 ms dispersion and 25.023 ms root delay, so
// its RFC 5905 synchronization distance is 10 ms + 25.023 ms / 2 = 22.5115 ms.
const w32TimeSynchronizedBound = 22511500 * time.Nanosecond

const w32TimeLocalCMOSSample = "Leap Indicator: 0(no warning)\r\n" +
	"Stratum: 1 (primary reference - syncd by radio)\r\n" +
	"Precision: -23 (119.209ns per tick)\r\n" +
	"Root Delay: 0.0000455s\r\n" +
	"Root Dispersion: 0.8330918s\r\n" +
	"ReferenceId: 0x4C4F434C (source: \"locl\")\r\n" +
	"Last Successful Sync Time: 10/15/2025 8:34:12 AM\r\n" +
	"Source: Local CMOS Clock\r\n" +
	"Poll Interval: 6 (64s)\r\n"

const w32TimeDisconnectedSample = "Leap Indicator: 3(unsynchronized)\r\n" +
	"Stratum: 16 (unsynchronized)\r\n" +
	"Precision: -23 (119.209ns per tick)\r\n" +
	"Root Delay: 0.0000000s\r\n" +
	"Root Dispersion: 0.0000000s\r\n" +
	"ReferenceId: 0x00000000 (unsynchronized)\r\n" +
	"Last Successful Sync Time: 10/15/2025 8:34:12 AM\r\n" +
	"Source: Local CMOS Clock\r\n" +
	"Poll Interval: 6 (64s)\r\n"

func minimalW32TimeStatus(leap, stratum, delay, dispersion, source string) string {
	return "Leap Indicator: " + leap + "\n" +
		"Stratum: " + stratum + "\n" +
		"Root Delay: " + delay + "\n" +
		"Root Dispersion: " + dispersion + "\n" +
		"Source: " + source + "\n"
}

func TestParseW32TimeStatusAccepted(t *testing.T) {
	status, maxError, err := parseW32TimeStatus([]byte(w32TimeSynchronizedSample))
	if err != nil {
		t.Fatalf("parseW32TimeStatus() error = %v", err)
	}
	if status != 0 {
		t.Errorf("status = %#x, want 0", status)
	}
	if maxError != w32TimeSynchronizedBound {
		t.Errorf("maxError = %v, want %v", maxError, w32TimeSynchronizedBound)
	}

	// Field order, LF-only line endings and a missing final newline are accepted.
	reordered := "Root Dispersion: 0.25s\n" +
		"Root Delay: 0.01s\n" +
		"Source: pool.ntp.org\n" +
		"Stratum: 1\n" +
		"Leap Indicator: 2(last minute has 59 seconds)"
	status, maxError, err = parseW32TimeStatus([]byte(reordered))
	if err != nil || status != 0 || maxError != 255*time.Millisecond {
		t.Fatalf("reordered parse = %#x, %v, %v; want 0, 255ms", status, maxError, err)
	}

	for _, source := range []string{
		"time.windows.com,0x9",
		"pool.ntp.org",
		"ntp.example.com,0x8",
		"10.0.0.1",
		"dc01.corp.local,0x1",
		"dc01.corp.local",
		"cmos01.corp.local,0x1",
		"cmos01.corp.local",
	} {
		out := minimalW32TimeStatus("0(no warning)", "2 (secondary reference - syncd by (S)NTP)", "0.001s", "0.1s", source)
		if status, maxError, err := parseW32TimeStatus([]byte(out)); err != nil || status != 0 || maxError != 100500*time.Microsecond {
			t.Errorf("source %q: parse = %#x, %v, %v; want 0, 100.5ms, nil", source, status, maxError, err)
		}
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
		{"3(clock not synchronized)", STAUnsync},
		{"0", 0},
		{"3", STAUnsync},
	}
	for _, tc := range cases {
		out := minimalW32TimeStatus(tc.leap, "2", "0s", "0.1s", "time.windows.com,0x9")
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

func TestParseW32TimeStatusStratum(t *testing.T) {
	for _, stratum := range []string{
		"1 (primary reference - syncd by radio)",
		"2 (secondary reference - syncd by (S)NTP)",
		"15",
	} {
		out := minimalW32TimeStatus("0(no warning)", stratum, "0s", "0.1s", "pool.ntp.org")
		if status, maxError, err := parseW32TimeStatus([]byte(out)); err != nil || status != 0 || maxError != 100*time.Millisecond {
			t.Errorf("stratum %q: parse = %#x, %v, %v; want 0, 100ms, nil", stratum, status, maxError, err)
		}
	}
	for _, stratum := range []string{
		"", "0", "0 (unspecified)", "16", "16 (unsynchronized)", "17", "-1",
		"+1", "1.5", "1e0", "1e1", "0x1", "primary", "1 (primary", "1 ()",
		"1( )", "01x",
	} {
		out := minimalW32TimeStatus("0(no warning)", stratum, "0s", "0.1s", "pool.ntp.org")
		if status, maxError, err := parseW32TimeStatus([]byte(out)); err == nil {
			t.Errorf("stratum %q accepted as status %#x, maxError %v", stratum, status, maxError)
		}
	}
}

func TestParseW32TimeStatusSource(t *testing.T) {
	for _, source := range []string{
		"", "   ", "Local CMOS Clock", "  local cmos clock  ", "LOCAL CMOS CLOCK",
		"Local Clock", "Free-running System Clock", "free-running system clock",
		"FREE RUNNING SYSTEM CLOCK", "Free-running System Clock ",
		"System Clock", "CMOS", "localhost", "127.0.0.1", "127.0.0.1,0x9",
		"127.0.1.1", "::1", "::1,0x9", "0.0.0.0", "[::1]", "localhost.", "localhost.,0x9",
	} {
		out := minimalW32TimeStatus("0(no warning)", "1", "0s", "0.1s", source)
		if status, maxError, err := parseW32TimeStatus([]byte(out)); err == nil {
			t.Errorf("source %q accepted as status %#x, maxError %v", source, status, maxError)
		}
	}
}

func TestParseW32TimeStatusUncertaintySynchronizationDistance(t *testing.T) {
	// RFC 5905 synchronization distance is root dispersion + root delay / 2.
	out := minimalW32TimeStatus("0(no warning)", "2", "0.4s", "1.9s", "time.windows.com,0x9")
	status, maxError, err := parseW32TimeStatus([]byte(out))
	if err != nil || status != 0 || maxError != 2100*time.Millisecond {
		t.Fatalf("parse = %#x, %v, %v; want 0, 2100ms, nil", status, maxError, err)
	}
	restore := SetOSClockReaderForTest(readW32TimeStatus)
	defer restore()
	oldRunner := w32TimeStatusRunner
	t.Cleanup(func() { w32TimeStatusRunner = oldRunner })
	w32TimeStatusRunner = func() ([]byte, error) { return []byte(out), nil }
	if got, err := ReadOSClockUncertainty(2 * time.Second); got != 0 || !errors.Is(err, ErrUnsynchronized) {
		t.Fatalf("ReadOSClockUncertainty(2s) = %v, %v; want 0, ErrUnsynchronized", got, err)
	}
	if EvaluateOSClock(status, maxError, 2*time.Second) {
		t.Fatal("2.1s synchronization distance accepted under 2s limit")
	}

	// Exact boundary: 1.9 s + 0.2 s / 2 = 2.0 s is within a 2 s limit.
	out = minimalW32TimeStatus("0(no warning)", "2", "0.2s", "1.9s", "time.windows.com,0x9")
	if status, maxError, err := parseW32TimeStatus([]byte(out)); err != nil || status != 0 || maxError != 2*time.Second {
		t.Fatalf("boundary parse = %#x, %v, %v; want 0, 2s, nil", status, maxError, err)
	}
	w32TimeStatusRunner = func() ([]byte, error) { return []byte(out), nil }
	if got, err := ReadOSClockUncertainty(2 * time.Second); err != nil || got != 2*time.Second {
		t.Fatalf("ReadOSClockUncertainty(2s) boundary = %v, %v; want 2s, nil", got, err)
	}

	// A just-over-limit fraction rounds up to 2 s + 1 ns and is refused rather
	// than truncating down to 2 s.
	out = minimalW32TimeStatus("0(no warning)", "2", "0s", "2.0000000001s", "time.windows.com,0x9")
	status, maxError, err = parseW32TimeStatus([]byte(out))
	if err != nil || status != 0 || maxError != 2*time.Second+time.Nanosecond {
		t.Fatalf("fraction parse = %#x, %v, %v; want 0, 2s+1ns, nil", status, maxError, err)
	}
	w32TimeStatusRunner = func() ([]byte, error) { return []byte(out), nil }
	if got, err := ReadOSClockUncertainty(2 * time.Second); got != 0 || !errors.Is(err, ErrUnsynchronized) {
		t.Fatalf("ReadOSClockUncertainty(2s) fraction = %v, %v; want 0, ErrUnsynchronized", got, err)
	}

	// Half of an odd nanosecond delay rounds up too.
	out = minimalW32TimeStatus("0(no warning)", "2", "0.000000003s", "1.999999999s", "time.windows.com,0x9")
	status, maxError, err = parseW32TimeStatus([]byte(out))
	if err != nil || status != 0 || maxError != 2*time.Second+time.Nanosecond {
		t.Fatalf("odd delay parse = %#x, %v, %v; want 0, 2s+1ns, nil", status, maxError, err)
	}
}

func TestParseW32TimeSecondsConservativeRounding(t *testing.T) {
	cases := []struct {
		value string
		want  time.Duration
	}{
		{"0s", 0},
		{"1s", time.Second},
		{"0.1s", 100 * time.Millisecond},
		{"0.0000000001s", time.Nanosecond},
		{"0.0000000009s", time.Nanosecond},
		{"0.0000000010s", time.Nanosecond},
		{"1.0000000001s", time.Second + time.Nanosecond},
		{"1.9999999990s", 1999999999 * time.Nanosecond},
		{"1.9999999999s", 2 * time.Second},
		{"9223372036.854775807s", time.Duration(math.MaxInt64)},
	}
	for _, tc := range cases {
		got, err := parseW32TimeSeconds(tc.value)
		if err != nil {
			t.Errorf("parseW32TimeSeconds(%q) error = %v", tc.value, err)
			continue
		}
		if got != tc.want {
			t.Errorf("parseW32TimeSeconds(%q) = %v, want %v", tc.value, got, tc.want)
		}
	}
	for _, value := range []string{
		"", "s", ".5s", "1.s", "1.2.3s", "-0.5s", "-0s", "+0.5s",
		"0x10s", "1e0s", "1E3s", "0X1s", "NaNs", "Infs", "-Infs",
		"9223372036.854775808s", "9223372037s", "999999999999999999999999s",
		" 1s", "1 s", "1S", "1s ",
	} {
		if got, err := parseW32TimeSeconds(value); err == nil {
			t.Errorf("parseW32TimeSeconds(%q) accepted as %v", value, got)
		}
	}
}

func TestParseW32TimeStatusRejectsMalformedOutput(t *testing.T) {
	valid := minimalW32TimeStatus("0(no warning)", "2", "0.01s", "0.1s", "time.windows.com,0x9")
	mixedLocale := w32TimeSynchronizedSample + "Precisión: -23 (119.209ns por tick)\r\n"
	blankMiddle := "Leap Indicator: 0(no warning)\n\nStratum: 2\nRoot Delay: 0.01s\nRoot Dispersion: 0.1s\nSource: pool.ntp.org\n"
	cases := []struct {
		name string
		out  string
	}{
		{"empty", ""},
		{"blank only", "\n"},
		{"leading blank line", "\n" + valid},
		{"middle blank line", blankMiddle},
		{"double trailing newline", valid + "\n"},
		{"trailing carriage return garbage", valid + "\r\r\n"},
		{"missing leap", "Stratum: 2\nRoot Delay: 0.01s\nRoot Dispersion: 0.1s\nSource: pool.ntp.org\n"},
		{"missing stratum", "Leap Indicator: 0(no warning)\nRoot Delay: 0.01s\nRoot Dispersion: 0.1s\nSource: pool.ntp.org\n"},
		{"missing delay", "Leap Indicator: 0(no warning)\nStratum: 2\nRoot Dispersion: 0.1s\nSource: pool.ntp.org\n"},
		{"missing dispersion", "Leap Indicator: 0(no warning)\nStratum: 2\nRoot Delay: 0.01s\nSource: pool.ntp.org\n"},
		{"missing source", "Leap Indicator: 0(no warning)\nStratum: 2\nRoot Delay: 0.01s\nRoot Dispersion: 0.1s\n"},
		{"mixed locale extra line", mixedLocale},
		{"unknown label", valid + "Foo: bar\n"},
		{"unknown label before fields", "Stratum de reloj: 2\n" + valid},
		{"malformed line", valid + "garbage\n"},
		{"duplicate leap", valid + "Leap Indicator: 0(no warning)\n"},
		{"duplicate stratum", valid + "Stratum: 2\n"},
		{"duplicate delay", valid + "Root Delay: 0.01s\n"},
		{"duplicate dispersion", valid + "Root Dispersion: 0.1s\n"},
		{"duplicate source", valid + "Source: pool.ntp.org\n"},
		{"duplicate precision", w32TimeSynchronizedSample + "Precision: -23 (119.209ns per tick)\r\n"},
		{"empty leap", minimalW32TimeStatus("", "2", "0.01s", "0.1s", "pool.ntp.org")},
		{"nonnumeric leap", minimalW32TimeStatus("x(no warning)", "2", "0.01s", "0.1s", "pool.ntp.org")},
		{"negative leap", minimalW32TimeStatus("-1(no warning)", "2", "0.01s", "0.1s", "pool.ntp.org")},
		{"signed positive leap", minimalW32TimeStatus("+0(no warning)", "2", "0.01s", "0.1s", "pool.ntp.org")},
		{"signed zero leap", minimalW32TimeStatus("-0(no warning)", "2", "0.01s", "0.1s", "pool.ntp.org")},
		{"large leap", minimalW32TimeStatus("4(no warning)", "2", "0.01s", "0.1s", "pool.ntp.org")},
		{"double digit leap", minimalW32TimeStatus("00(no warning)", "2", "0.01s", "0.1s", "pool.ntp.org")},
		{"space before leap note", minimalW32TimeStatus("0 (no warning)", "2", "0.01s", "0.1s", "pool.ntp.org")},
		{"malformed leap note", minimalW32TimeStatus("0(no warning", "2", "0.01s", "0.1s", "pool.ntp.org")},
		{"empty leap note", minimalW32TimeStatus("0()", "2", "0.01s", "0.1s", "pool.ntp.org")},
		{"nested leap note", minimalW32TimeStatus("0(no (warning))", "2", "0.01s", "0.1s", "pool.ntp.org")},
		{"extra leap text", minimalW32TimeStatus("0(no warning)x", "2", "0.01s", "0.1s", "pool.ntp.org")},
		{"hex delay", minimalW32TimeStatus("0(no warning)", "2", "0x10s", "0.1s", "pool.ntp.org")},
		{"exponent delay", minimalW32TimeStatus("0(no warning)", "2", "1e0s", "0.1s", "pool.ntp.org")},
		{"negative delay", minimalW32TimeStatus("0(no warning)", "2", "-0.5s", "0.1s", "pool.ntp.org")},
		{"negative zero delay", minimalW32TimeStatus("0(no warning)", "2", "-0s", "0.1s", "pool.ntp.org")},
		{"hex dispersion", minimalW32TimeStatus("0(no warning)", "2", "0.01s", "0x10s", "pool.ntp.org")},
		{"exponent dispersion", minimalW32TimeStatus("0(no warning)", "2", "0.01s", "1e0s", "pool.ntp.org")},
		{"huge exponent dispersion", minimalW32TimeStatus("0(no warning)", "2", "0.01s", "1e20s", "pool.ntp.org")},
		{"negative dispersion", minimalW32TimeStatus("0(no warning)", "2", "0.01s", "-0.5s", "pool.ntp.org")},
		{"negative zero dispersion", minimalW32TimeStatus("0(no warning)", "2", "0.01s", "-0s", "pool.ntp.org")},
		{"nan dispersion", minimalW32TimeStatus("0(no warning)", "2", "0.01s", "NaNs", "pool.ntp.org")},
		{"inf dispersion", minimalW32TimeStatus("0(no warning)", "2", "0.01s", "Infs", "pool.ntp.org")},
		{"missing seconds suffix", minimalW32TimeStatus("0(no warning)", "2", "0.01", "0.1s", "pool.ntp.org")},
		{"overflow delay", minimalW32TimeStatus("0(no warning)", "2", "999999999999999999999s", "0.1s", "pool.ntp.org")},
		{"overflow dispersion", minimalW32TimeStatus("0(no warning)", "2", "0.01s", "999999999999999999999s", "pool.ntp.org")},
		{"empty precision", "Leap Indicator: 0(no warning)\nStratum: 2\nPrecision:\nRoot Delay: 0.01s\nRoot Dispersion: 0.1s\nSource: pool.ntp.org\n"},
		{"invalid precision", "Leap Indicator: 0(no warning)\nStratum: 2\nPrecision: abc (x)\nRoot Delay: 0.01s\nRoot Dispersion: 0.1s\nSource: pool.ntp.org\n"},
		{"invalid reference id", "Leap Indicator: 0(no warning)\nStratum: 2\nReferenceId: garbage\nRoot Delay: 0.01s\nRoot Dispersion: 0.1s\nSource: pool.ntp.org\n"},
		{"empty sync time", "Leap Indicator: 0(no warning)\nStratum: 2\nLast Successful Sync Time:\nRoot Delay: 0.01s\nRoot Dispersion: 0.1s\nSource: pool.ntp.org\n"},
		{"invalid poll interval", "Leap Indicator: 0(no warning)\nStratum: 2\nPoll Interval: six (64s)\nRoot Delay: 0.01s\nRoot Dispersion: 0.1s\nSource: pool.ntp.org\n"},
		{"last sync garbage", "Leap Indicator: 0(no warning)\nStratum: 2\nLast Successful Sync Time: garbage\nRoot Delay: 0.01s\nRoot Dispersion: 0.1s\nSource: pool.ntp.org\n"},
		{"last sync out of range", "Leap Indicator: 0(no warning)\nStratum: 2\nLast Successful Sync Time: 99/99/2026 99:99:99 PM\nRoot Delay: 0.01s\nRoot Dispersion: 0.1s\nSource: pool.ntp.org\n"},
		{"last sync impossible day", "Leap Indicator: 0(no warning)\nStratum: 2\nLast Successful Sync Time: 2/30/2026 1:00:00 AM\nRoot Delay: 0.01s\nRoot Dispersion: 0.1s\nSource: pool.ntp.org\n"},
		{"last sync hour 0", "Leap Indicator: 0(no warning)\nStratum: 2\nLast Successful Sync Time: 1/1/2026 0:00:00 AM\nRoot Delay: 0.01s\nRoot Dispersion: 0.1s\nSource: pool.ntp.org\n"},
		{"last sync hour 13", "Leap Indicator: 0(no warning)\nStratum: 2\nLast Successful Sync Time: 1/1/2026 13:00:00 PM\nRoot Delay: 0.01s\nRoot Dispersion: 0.1s\nSource: pool.ntp.org\n"},
		{"leap note contradiction", minimalW32TimeStatus("0(not synchronized)", "2", "0.01s", "0.1s", "pool.ntp.org")},
		{"poll nested note", "Leap Indicator: 0(no warning)\nStratum: 2\nPoll Interval: 6 (x)(y)\nRoot Delay: 0.01s\nRoot Dispersion: 0.1s\nSource: pool.ntp.org\n"},
		{"precision nested note", "Leap Indicator: 0(no warning)\nStratum: 2\nPrecision: -23 (x)(y)\nRoot Delay: 0.01s\nRoot Dispersion: 0.1s\nSource: pool.ntp.org\n"},
		{"stratum nested note", minimalW32TimeStatus("0(no warning)", "2 (x)(y)", "0.01s", "0.1s", "pool.ntp.org")},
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
	if _, _, err := parseW32TimeStatus([]byte(strings.ToUpper(w32TimeSynchronizedSample))); err == nil {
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

	// A synchronized English NTP sample maps synchronization distance to the
	// actual bound.
	w32TimeStatusRunner = func() ([]byte, error) { return []byte(w32TimeSynchronizedSample), nil }
	status, maxError, err := readW32TimeStatus()
	if err != nil || status != 0 || maxError != w32TimeSynchronizedBound {
		t.Fatalf("readW32TimeStatus() = %#x, %v, %v; want 0, %v, nil", status, maxError, err, w32TimeSynchronizedBound)
	}
	if !EvaluateOSClock(status, maxError, 2*time.Second) {
		t.Fatal("synchronized in-limit sample rejected by EvaluateOSClock")
	}
	got, err = ReadOSClockUncertainty(2 * time.Second)
	if err != nil || got != w32TimeSynchronizedBound {
		t.Fatalf("ReadOSClockUncertainty() = %v, %v; want %v, nil", got, err, w32TimeSynchronizedBound)
	}
	got, err = ReadOSClockUncertainty(10 * time.Millisecond)
	if got != 0 || !errors.Is(err, ErrUnsynchronized) {
		t.Fatalf("ReadOSClockUncertainty() over limit = %v, %v; want 0, ErrUnsynchronized", got, err)
	}

	// Leap indicator 3 maps to STAUnsync and is refused without a reader error.
	unsync := minimalW32TimeStatus("3(unsynchronized)", "2", "0.01s", "0.05s", "time.windows.com,0x9")
	w32TimeStatusRunner = func() ([]byte, error) { return []byte(unsync), nil }
	status, maxError, err = readW32TimeStatus()
	if err != nil || status != STAUnsync || maxError != 55*time.Millisecond {
		t.Fatalf("unsync readW32TimeStatus() = %#x, %v, %v; want STAUnsync, 55ms, nil", status, maxError, err)
	}
	if EvaluateOSClock(status, maxError, 2*time.Second) {
		t.Fatal("unsynchronized sample accepted by EvaluateOSClock")
	}
	got, err = ReadOSClockUncertainty(2 * time.Second)
	if got != 0 || !errors.Is(err, ErrUnsynchronized) || errors.Is(err, ErrClockReader) {
		t.Fatalf("ReadOSClockUncertainty() unsync = %v, %v; want 0, ErrUnsynchronized", got, err)
	}

	// A local clock source refuses even with leap indicator 0 and a low bound.
	w32TimeStatusRunner = func() ([]byte, error) { return []byte(w32TimeLocalCMOSSample), nil }
	if _, _, err := readW32TimeStatus(); err == nil {
		t.Fatal("Local CMOS Clock source accepted")
	}
	got, err = ReadOSClockUncertainty(2 * time.Second)
	if got != 0 || !errors.Is(err, ErrUnsynchronized) || !errors.Is(err, ErrClockReader) {
		t.Fatalf("ReadOSClockUncertainty() local source = %v, %v; want 0, ErrUnsynchronized+ErrClockReader", got, err)
	}

	// A disconnected/unsynchronized sample (leap 3, stratum 16) refuses.
	w32TimeStatusRunner = func() ([]byte, error) { return []byte(w32TimeDisconnectedSample), nil }
	if _, _, err := readW32TimeStatus(); err == nil {
		t.Fatal("disconnected stratum 16 sample accepted")
	}
	got, err = ReadOSClockUncertainty(2 * time.Second)
	if got != 0 || !errors.Is(err, ErrUnsynchronized) {
		t.Fatalf("ReadOSClockUncertainty() disconnected = %v, %v; want 0, ErrUnsynchronized", got, err)
	}

	// Unparseable output fails closed as a reader error, not as synchronized.
	w32TimeStatusRunner = func() ([]byte, error) { return []byte("garbage\n"), nil }
	got, err = ReadOSClockUncertainty(2 * time.Second)
	if got != 0 || !errors.Is(err, ErrUnsynchronized) || !errors.Is(err, ErrClockReader) {
		t.Fatalf("ReadOSClockUncertainty() on parse failure = %v, %v; want 0, ErrUnsynchronized+ErrClockReader", got, err)
	}
}

func TestW32TimeQueryTimeoutRefusal(t *testing.T) {
	if w32TimeQueryDefaultTimeout != 5*time.Second {
		t.Fatalf("default timeout = %v, want 5s", w32TimeQueryDefaultTimeout)
	}
	oldRunner := w32TimeStatusRunner
	oldCommand := w32TimeCommandRunner
	oldTimeout := w32TimeQueryTimeout
	t.Cleanup(func() {
		w32TimeStatusRunner = oldRunner
		w32TimeCommandRunner = oldCommand
		w32TimeQueryTimeout = oldTimeout
	})
	restore := SetOSClockReaderForTest(readW32TimeStatus)
	defer restore()

	w32TimeQueryTimeout = 20 * time.Millisecond
	var gotName string
	var gotArgs []string
	w32TimeCommandRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		gotName = name
		gotArgs = append([]string(nil), args...)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	start := time.Now()
	got, err := ReadOSClockUncertainty(2 * time.Second)
	if got != 0 || !errors.Is(err, ErrUnsynchronized) || !errors.Is(err, ErrClockReader) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ReadOSClockUncertainty() on timeout = %v, %v; want 0, ErrUnsynchronized+ErrClockReader+DeadlineExceeded", got, err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("timeout refusal took %v", elapsed)
	}
	if gotName != "w32tm.exe" {
		t.Errorf("command = %q, want w32tm.exe", gotName)
	}
	if len(gotArgs) != 2 || gotArgs[0] != "/query" || gotArgs[1] != "/status" {
		t.Errorf("args = %v, want [/query /status]", gotArgs)
	}
}
