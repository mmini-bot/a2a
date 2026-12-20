package config

import (
	"testing"
	"time"
)

func TestBackoffCapDefaultsAndOverride(t *testing.T) {
	if got := (&Config{}).BackoffCap(); got != 300*time.Second {
		t.Fatalf("default BackoffCap = %s, want 300s", got)
	}
	if got := (&Config{BackoffCapSec: 45}).BackoffCap(); got != 45*time.Second {
		t.Fatalf("configured BackoffCap = %s, want 45s", got)
	}
	if got := (&Config{BackoffCapSec: 999}).BackoffCap(); got != 300*time.Second {
		t.Fatalf("invalid BackoffCap = %s, want 300s fallback", got)
	}
}

func TestDefaultDataDirPerOS(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		if DefaultDataDir(goos) == "" {
			t.Errorf("no data dir for %s", goos)
		}
	}
}
