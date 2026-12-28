//go:build windows

package config

import (
	"errors"
	"fmt"
	"testing"

	"golang.org/x/sys/windows"
)

func TestSharingViolationIsDistinctFromOtherOpenErrors(t *testing.T) {
	if !isSharingViolation(windows.ERROR_SHARING_VIOLATION) {
		t.Fatal("sharing violation was not classified as contention")
	}
	if !isSharingViolation(fmt.Errorf("open lock: %w", windows.ERROR_SHARING_VIOLATION)) {
		t.Fatal("wrapped sharing violation was not classified as contention")
	}
	for _, err := range []error{
		windows.ERROR_ACCESS_DENIED,
		windows.ERROR_FILE_NOT_FOUND,
		errors.New("disk I/O error"),
	} {
		if isSharingViolation(err) {
			t.Fatalf("%v was misclassified as lock contention", err)
		}
	}
}
