//go:build darwin

package delegationclock

import (
	"errors"
	"math"
	"testing"
	"time"
	"unsafe"
)

func TestDarwinTimexLayout(t *testing.T) {
	var tx darwinTimex
	offsets := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"modes", unsafe.Offsetof(tx.modes), 0},
		{"offset", unsafe.Offsetof(tx.offset), 8},
		{"freq", unsafe.Offsetof(tx.freq), 16},
		{"maxerror", unsafe.Offsetof(tx.maxerror), darwinTimexMaxerrorOffset},
		{"esterror", unsafe.Offsetof(tx.esterror), 32},
		{"status", unsafe.Offsetof(tx.status), darwinTimexStatusOffset},
		{"constant", unsafe.Offsetof(tx.constant), 48},
		{"precision", unsafe.Offsetof(tx.precision), 56},
		{"tolerance", unsafe.Offsetof(tx.tolerance), 64},
		{"ppsfreq", unsafe.Offsetof(tx.ppsfreq), 72},
		{"jitter", unsafe.Offsetof(tx.jitter), 80},
		{"shift", unsafe.Offsetof(tx.shift), 88},
		{"stabil", unsafe.Offsetof(tx.stabil), 96},
		{"jitcnt", unsafe.Offsetof(tx.jitcnt), 104},
		{"calcnt", unsafe.Offsetof(tx.calcnt), 112},
		{"errcnt", unsafe.Offsetof(tx.errcnt), 120},
		{"stbcnt", unsafe.Offsetof(tx.stbcnt), 128},
	}
	for _, tc := range offsets {
		if tc.got != tc.want {
			t.Errorf("darwinTimex.%s offset = %d, want %d", tc.name, tc.got, tc.want)
		}
	}
	if size := unsafe.Sizeof(darwinTimex{}); size != darwinTimexSize {
		t.Errorf("unsafe.Sizeof(darwinTimex{}) = %d, want %d", size, darwinTimexSize)
	}
	if darwinTimexSize != 136 {
		t.Fatalf("darwinTimexSize = %d, want 136", darwinTimexSize)
	}
	if darwinSYSntpAdjtime != 527 {
		t.Fatalf("darwinSYSntpAdjtime = %d, want 527", darwinSYSntpAdjtime)
	}
}

func TestDarwinTimexSampleMapsThroughReader(t *testing.T) {
	if err := checkOSClockReaderPlatform(); err != nil {
		t.Fatalf("checkOSClockReaderPlatform() = %v, want nil", err)
	}
	if err := CheckOSClockReader(); err != nil {
		t.Fatalf("CheckOSClockReader() = %v, want nil", err)
	}

	var tx darwinTimex
	tx.status = 0
	tx.maxerror = 750 // microseconds
	status, maxError, serr := darwinTimexSample(&tx)
	if serr != nil || status != 0 || maxError != 750*time.Microsecond {
		t.Fatalf("darwinTimexSample = %d, %v, %v; want 0, 750us", status, maxError, serr)
	}

	restore := SetOSClockReaderForTest(func() (int, time.Duration, error) {
		return darwinTimexSample(&tx)
	})
	defer restore()

	if got, err := ReadOSClockUncertainty(2 * time.Second); err != nil || got != 750*time.Microsecond {
		t.Fatalf("ReadOSClockUncertainty = %v, %v; want 750us", got, err)
	}
	if !EvaluateOSClock(status, maxError, 2*time.Second) {
		t.Fatal("synchronized in-limit sample rejected")
	}

	tx.status = STAUnsync
	if got, err := ReadOSClockUncertainty(2 * time.Second); !errors.Is(err, ErrUnsynchronized) || got != 0 {
		t.Fatalf("STA_UNSYNC sample = %v, %v; want ErrUnsynchronized", got, err)
	}
	status, maxError, _ = darwinTimexSample(&tx)
	if EvaluateOSClock(status, maxError, 2*time.Second) {
		t.Fatal("STA_UNSYNC sample accepted by EvaluateOSClock")
	}

	tx.status = 0
	tx.maxerror = 2500000 // microseconds
	if got, err := ReadOSClockUncertainty(2 * time.Second); !errors.Is(err, ErrUnsynchronized) || got != 0 {
		t.Fatalf("over-limit sample = %v, %v; want ErrUnsynchronized", got, err)
	}
	status, maxError, _ = darwinTimexSample(&tx)
	if EvaluateOSClock(status, maxError, 2*time.Second) {
		t.Fatal("over-limit sample accepted by EvaluateOSClock")
	}
}

func TestDarwinTimexSampleRejectsBadMaxerror(t *testing.T) {
	for _, bad := range []int64{-1, math.MaxInt64/int64(time.Microsecond) + 1, math.MaxInt64} {
		tx := darwinTimex{maxerror: bad}
		if _, _, err := darwinTimexSample(&tx); err == nil {
			t.Errorf("maxerror %d accepted", bad)
		}
	}
	for _, good := range []int64{0, math.MaxInt64 / int64(time.Microsecond)} {
		tx := darwinTimex{maxerror: good}
		if _, got, err := darwinTimexSample(&tx); err != nil || got != time.Duration(good)*time.Microsecond {
			t.Errorf("maxerror %d = %v, %v", good, got, err)
		}
	}
}
