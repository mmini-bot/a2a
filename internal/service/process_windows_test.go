//go:build windows

package service

// The Windows process reader, on Windows. It cannot run on the build host -
// the report says so - but it is the assertion a Windows node will run: the
// same three-fact check the run record depends on (batch twenty-five) works
// here, so a record written on Windows is evidence of a live process and not a
// fallback to the static registration.

import (
	"os"
	"testing"
	"time"
)

func TestProcessStartReadsThisProcess(t *testing.T) {
	start, err := ProcessStart(os.Getpid())
	if err != nil {
		t.Fatalf("ProcessStart(%d): %v", os.Getpid(), err)
	}
	if d := time.Since(start); d < 0 || d > time.Hour {
		t.Fatalf("this process started %s ago; the creation time is not this process's", d)
	}
	if err := inspectProcess0(); err != nil {
		t.Fatal(err)
	}
}

func inspectProcess0() error {
	info := inspectProcess(os.Getpid())
	if info.Err != "" {
		return &procErr{info.Err}
	}
	if info.Binary == "" {
		return &procErr{"the process's executable was not read"}
	}
	return nil
}

type procErr struct{ msg string }

func (e *procErr) Error() string { return e.msg }

func TestProcessStartOfAGoneProcessIsNoSuchProcess(t *testing.T) {
	// A pid that cannot exist: a killed child's pid is the honest case, but a
	// number above the system's pid range is stable and cheap.
	_, err := ProcessStart(0x7ffffff0)
	if err == nil {
		t.Fatal("ProcessStart of an impossible pid succeeded")
	}
}
