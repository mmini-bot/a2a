package config

import (
	"bytes"
	"encoding/json"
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

func TestProtectionEnabledJSON(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		raw, err := json.Marshal(Config{ProtectionEnabled: enabled})
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(`"protection_enabled"`)) != enabled {
			t.Fatalf("unexpected protection field: %s", raw)
		}
		var got Config
		if err := json.Unmarshal(raw, &got); err != nil || got.ProtectionEnabled != enabled {
			t.Fatalf("round trip: %v, %v", got.ProtectionEnabled, err)
		}
	}
}
