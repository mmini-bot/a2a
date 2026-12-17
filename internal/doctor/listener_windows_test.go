//go:build windows

package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The portable fixtures are written by hand. This test runs the real query on a
// Windows host, so the serialization that Go decodes is PowerShell's own.
func TestWindowsFirewallRealPowerShellQuery(t *testing.T) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		t.Skipf("system directory unavailable: %v", err)
	}
	ps := filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	probe := "Get-Command Get-NetFirewallRule, Get-NetFirewallProfile, Get-NetConnectionProfile -ErrorAction Stop | Out-Null"
	if err := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-Command", probe).Run(); err != nil {
		t.Skipf("PowerShell or the NetSecurity module is unavailable: %v", err)
	}

	out, err := readFirewall()
	if err != nil {
		t.Fatalf("the firewall query failed on a host with NetSecurity: %v", err)
	}
	out = bytes.TrimPrefix(bytes.TrimSpace(out), []byte{0xEF, 0xBB, 0xBF})
	var policy firewallPolicy
	if err := json.Unmarshal(out, &policy); err != nil {
		t.Fatalf("real query output does not decode: %v\n%.500s", err, out)
	}
	if policy.Rules == nil {
		t.Fatalf("real query output has no Rules list: %.500s", out)
	}
	for _, name := range policy.Profiles {
		switch name {
		case "Domain", "DomainAuthenticated", "Private", "Public":
		default:
			t.Errorf("unexpected network profile %q", name)
		}
	}
	for name, settings := range policy.ProfilePolicy {
		for field, value := range map[string]string{"Enabled": settings.Enabled, "AllowInboundRules": settings.AllowInboundRules, "AllowLocalFirewallRules": settings.AllowLocalFirewallRules} {
			if value == "" {
				t.Errorf("profile %s has no %s", name, field)
			}
		}
	}
	for i, raw := range policy.Rules {
		var rule firewallRule
		if err := json.Unmarshal(raw, &rule); err != nil {
			t.Fatalf("rule %d does not decode: %v\n%.500s", i, err, raw)
		}
		if rule.Enabled == "" || rule.Direction == "" || rule.Action == "" || rule.Profile == "" || rule.PolicyStoreSourceType == "" {
			t.Errorf("rule %d lacks a base field: %+v", i, rule)
		}
		if rule.Enabled == "False" || rule.Direction == "Outbound" {
			continue // Short rows skip the per-rule filter lookups.
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatalf("rule %d is not a JSON object: %v\n%.500s", i, err, raw)
		}
		b, ok := fields["DynamicTarget"]
		if !ok || len(b) == 0 || b[0] != '"' {
			t.Errorf("rule %d has no string DynamicTarget property: %.200s", i, raw)
		}
		pkg, ok := fields["PackageFamilyName"]
		if !ok || len(pkg) == 0 || pkg[0] != '"' {
			t.Errorf("rule %d has no string PackageFamilyName property: %.200s", i, raw)
		}
		// DynamicTarget is deliberately not required: built-in rules such as
		// Network Discovery (Teredo) and Wi-Fi Direct have a null DynamicTarget,
		// which the query serializes as "". The classifier treats an empty or
		// unknown value as uncertain, so it is legitimate host output.
		for field, value := range map[string]string{
			"Authentication": rule.Authentication, "Encryption": rule.Encryption,
			"LocalUser": rule.LocalUser, "RemoteUser": rule.RemoteUser, "RemoteMachine": rule.RemoteMachine,
			"Protocol": rule.Protocol, "LocalPort": rule.LocalPort, "RemotePort": rule.RemotePort,
			"LocalAddress": rule.LocalAddress, "RemoteAddress": rule.RemoteAddress,
			"InterfaceAlias": rule.InterfaceAlias, "InterfaceType": rule.InterfaceType,
			"Program": rule.Program, "Package": rule.Package, "Service": rule.Service,
		} {
			if value == "" {
				t.Errorf("enabled inbound rule %d (%q) has an empty %s", i, rule.Action, field)
			}
		}
	}

	// The whole pipeline must accept the real output and reach a definite
	// verdict rather than an unreadable policy. Any of Pass, Fail or Unknown is
	// legitimate for the host's own configuration.
	for _, ctx := range []daemonContext{contextUnknown, contextForeground, contextService} {
		var rep Report
		checkWindowsListener(&rep, "192.0.2.11:9410", ctx, func() ([]byte, error) { return out, nil })
		if len(rep.Checks) != 2 {
			t.Fatalf("unexpected report: %+v", rep)
		}
		if c := rep.Checks[1]; strings.Contains(c.Detail, "unreadable policy") || strings.Contains(c.Detail, "unrecognised network profile") {
			t.Errorf("real output was not understood: %+v", c)
		}
	}
}
