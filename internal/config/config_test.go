package config

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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

func TestConfigDelegationPolicy(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		enabled bool
		key     string
		valid   bool
	}{
		{false, "", true}, {false, "bad", true}, {true, "", false}, {true, "bad", false},
		{true, "ed25519:" + strings.Repeat("AB", 32), false}, {true, "ed25519:" + strings.Repeat("ab", 32), true},
	} {
		raw, err := json.Marshal(map[string]any{"delegation_policy_enabled": tc.enabled, "delegation_policy_key": tc.key})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, configFile), raw, 0600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(dir)
		if (err == nil) != tc.valid || err == nil && (c.DelegationPolicyEnabled != tc.enabled || c.DelegationPolicyKey != tc.key) {
			t.Errorf("%+v: config=%v err=%v", tc, c, err)
		}
	}
}

func TestConfigDelegationStatus(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		raw            string
		valid, enabled bool
	}{
		{`{}`, true, false},
		{`{"delegation_status_rule_id":"bad id"}`, true, false},
		{`{"delegation_status_enabled":true,"delegation_status_rule_id":"text"}`, true, true},
		{`{"delegation_status_enabled":true}`, false, false},
		{`{"delegation_status_enabled":"yes"}`, false, false},
		{`{"delegation_status_enabled":true,"delegation_status_rule_id":4}`, false, false},
		{`{"delegation_status_enabled":true,"delegation_status_rule_id":"a b"}`, false, false},
		{`{"delegation_status_enabled":true,"delegation_status_rule_id":"\u00ff"}`, false, false},
		{`{"delegation_status_enabled":true,"delegation_status_rule_id":"` + strings.Repeat("a", 129) + `"}`, false, false},
	} {
		if err := os.WriteFile(filepath.Join(dir, configFile), []byte(tc.raw), 0600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(dir)
		if (err == nil) != tc.valid || err == nil && (c.DelegationStatusEnabled != tc.enabled || tc.enabled && c.DelegationStatusRuleID != "text") {
			t.Errorf("%s: %v, %v", tc.raw, c, err)
		}
	}
}

func TestConfigDelegationClock(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		raw   string
		valid bool
	}{
		{`{}`, true},
		{`{"delegation_clock_enabled":true}`, false},
		{`{"delegation_clock_enabled":true,"delegation_clock_uncertainty_ms":0}`, false},
		{`{"delegation_clock_enabled":true,"delegation_clock_uncertainty_ms":-1}`, false},
		{`{"delegation_clock_enabled":true,"delegation_clock_uncertainty_ms":2001}`, false},
		{`{"delegation_clock_enabled":true,"delegation_clock_uncertainty_ms":1}`, true},
		{`{"delegation_clock_enabled":true,"delegation_clock_uncertainty_ms":2000}`, true},
	} {
		if err := os.WriteFile(filepath.Join(dir, configFile), []byte(tc.raw), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(dir)
		if (err == nil) != tc.valid {
			t.Errorf("%s: err=%v valid=%v", tc.raw, err, tc.valid)
		}
	}
}

func TestConfigDelegationReceiver(t *testing.T) {
	dir := t.TempDir()
	key := "ed25519:" + strings.Repeat("ab", 32)
	for _, tc := range []struct {
		raw   string
		valid bool
	}{
		{`{}`, true},
		{`{"delegation_receiver_enabled":true}`, false},
		{`{"delegation_receiver_enabled":true,"protection_enabled":true}`, false},
		{`{"delegation_receiver_enabled":true,"delegation_policy_enabled":true,"delegation_policy_key":"` + key + `"}`, false},
		{`{"delegation_receiver_enabled":true,"protection_enabled":true,"delegation_policy_enabled":true,"delegation_policy_key":"` + key + `"}`, true},
	} {
		if err := os.WriteFile(filepath.Join(dir, configFile), []byte(tc.raw), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(dir)
		if (err == nil) != tc.valid {
			t.Errorf("%s: err=%v valid=%v", tc.raw, err, tc.valid)
		}
	}
}
