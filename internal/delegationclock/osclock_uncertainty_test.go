package delegationclock

import (
	"errors"
	"testing"
	"time"
)

func TestReadOSClockUncertaintyReportsActualMaxError(t *testing.T) {
	restore := SetOSClockReaderForTest(func() (int, time.Duration, error) { return 0, 40 * time.Millisecond, nil })
	t.Cleanup(restore)
	got, err := ReadOSClockUncertainty(2 * time.Second)
	if err != nil || got != 40*time.Millisecond {
		t.Fatalf("ReadOSClockUncertainty = %v, %v; want 40ms", got, err)
	}
	restore()
	restore = SetOSClockReaderForTest(func() (int, time.Duration, error) { return 0, 0, nil })
	t.Cleanup(restore)
	got, err = ReadOSClockUncertainty(2 * time.Second)
	if err != nil || got != time.Millisecond {
		t.Fatalf("ReadOSClockUncertainty(0 maxerror) = %v, %v; want 1ms floor", got, err)
	}
}

func TestReadOSClockUncertaintyRejectsUncertainOrOverLimitSample(t *testing.T) {
	restore := SetOSClockReaderForTest(func() (int, time.Duration, error) { return STAUnsync, 0, nil })
	got, err := ReadOSClockUncertainty(2 * time.Second)
	restore()
	if !errors.Is(err, ErrUnsynchronized) || got != 0 {
		t.Fatalf("unsynchronized = %v, %v; want ErrUnsynchronized", got, err)
	}
	restore = SetOSClockReaderForTest(func() (int, time.Duration, error) { return 0, 900 * time.Millisecond, nil })
	got, err = ReadOSClockUncertainty(800 * time.Millisecond)
	restore()
	if !errors.Is(err, ErrUnsynchronized) || got != 0 {
		t.Fatalf("over-limit = %v, %v; want ErrUnsynchronized", got, err)
	}
	restore = SetOSClockReaderForTest(func() (int, time.Duration, error) { return 0, 0, errors.New("reader broke") })
	got, err = ReadOSClockUncertainty(2 * time.Second)
	restore()
	if !errors.Is(err, ErrClockReader) || !errors.Is(err, ErrUnsynchronized) || got != 0 {
		t.Fatalf("reader failure = %v, %v; want ErrClockReader+ErrUnsynchronized", got, err)
	}
}
