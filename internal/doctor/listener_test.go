package doctor

import (
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/config"
)

// Model the fields emitted by NetSecurity independently of the Go decoder.
// Overrides can change any filter without preselecting matching rules.
func ruleFixture(overrides ...string) map[string]string {
	r := map[string]string{
		"Enabled": "True", "Direction": "Inbound", "Action": "Allow", "Profile": "Private",
		"PrimaryStatus": "OK", "EnforcementStatus": "Full", "PolicyStoreSourceType": "Local",
		"Authentication": "NotRequired", "Encryption": "NotRequired",
		"LocalUser": "Any", "RemoteUser": "Any", "RemoteMachine": "Any",
		"PackageFamilyName": "",
		"Protocol":          "TCP", "LocalPort": "9410", "RemotePort": "Any", "DynamicTarget": "Any",
		"Program": "Any", "Package": "Any", "Service": "Any",
		"LocalAddress": "Any", "RemoteAddress": "Any", "InterfaceAlias": "Any", "InterfaceType": "Any",
	}
	for i := 0; i < len(overrides); i += 2 {
		r[overrides[i]] = overrides[i+1]
	}
	return r
}

func policyFixture(t *testing.T, profiles string, rules ...map[string]string) string {
	t.Helper()
	settings := make(map[string]map[string]string)
	for _, p := range []string{"Domain", "Private", "Public"} {
		settings[p] = profileFixture()
	}
	return policyWithSettings(t, profiles, settings, rules...)
}

func profileFixture(overrides ...string) map[string]string {
	p := map[string]string{"Enabled": "True", "AllowInboundRules": "True", "AllowLocalFirewallRules": "True"}
	for i := 0; i < len(overrides); i += 2 {
		p[overrides[i]] = overrides[i+1]
	}
	return p
}

func policyWithSettings(t *testing.T, profiles string, settings map[string]map[string]string, rules ...map[string]string) string {
	t.Helper()
	if rules == nil {
		rules = []map[string]string{}
	}
	data, err := json.Marshal(map[string]any{"Profiles": strings.Split(profiles, ","), "ProfilePolicy": settings, "Rules": rules})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestWindowsFirewall(t *testing.T) {
	t.Setenv(trustedSubnetsEnv, "")
	const repair = "New-NetFirewallRule -DisplayName 'A2A TCP 9410' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 9410 -Profile Private -RemoteAddress '<cluster-subnet>'"
	for _, tc := range []struct {
		name, output, status, detail string
	}{
		{"missing", policyFixture(t, "Private"), Fail, "no inbound TCP allow rule for port 9410 on active profile(s) Private"},
		{"allowed", policyFixture(t, "Private", ruleFixture()), Pass, "port 9410 on all active profiles (Private)"},
		{"wrong profile", policyFixture(t, "Private", ruleFixture("Profile", "Public", "EnforcementStatus", "InactiveProfile")), Fail, "rules for port 9410 do not cover active profile(s) Private"},
		{"other port", policyFixture(t, "Private", ruleFixture("Profile", "Any", "LocalPort", "19410,9400-9409,9411-9500")), Fail, "no inbound TCP allow rule"},
		{"partial", policyFixture(t, "Public,Private,Public", ruleFixture("Profile", "Public"), ruleFixture("LocalPort", "9443")), Fail, "do not cover active profile(s) Private"},
		{"combined", policyFixture(t, "Public,Private,DomainAuthenticated,Private", ruleFixture("Profile", "Private, Public", "LocalPort", "443, 9410"), ruleFixture("Profile", "Domain", "LocalPort", "9400-9410")), Pass, "(Domain, Private, Public)"},
		{"any profile", policyFixture(t, "Public,DomainAuthenticated", ruleFixture("Profile", "Any", "LocalPort", "9410-9412")), Pass, "(Domain, Public)"},
		{"any port", policyFixture(t, "Private", ruleFixture("LocalPort", "Any")), Pass, "port 9410"},
		{"restricted allow on wildcard bind", policyFixture(t, "Private", ruleFixture("LocalAddress", "192.0.2.11")), Unknown, "LocalAddress"},
		{"restricted block on wildcard bind", policyFixture(t, "Private", ruleFixture(), ruleFixture("Action", "Block", "LocalAddress", "192.0.2.11")), Unknown, "LocalAddress"},
		{"offline", `{"Profiles":[],"Rules":[]}`, Unknown, "no active network profile"},
		{"unknown category", `{"Profiles":["unrecognised"],"Rules":[]}`, Unknown, "unrecognised network profile"},
		{"incomplete", `{"Profiles":["Private"]}`, Unknown, "unreadable policy"},
		{"incomplete rule", policyFixture(t, "Private", map[string]string{"Profile": "Private"}), Unknown, "incomplete or unrecognised rule"},
		{"wrong type", strings.Replace(policyFixture(t, "Private", ruleFixture()), `"LocalPort":"9410"`, `"LocalPort":9410`, 1), Unknown, "unreadable policy"},
		{"null rule", policyFixture(t, "Private", nil), Unknown, "incomplete or unrecognised rule"},
		{"not JSON", "Access is denied", Unknown, "unreadable policy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rep Report
			checkWindowsListener(&rep, "[::]:9410", contextForeground, func() ([]byte, error) {
				return []byte(tc.output + "\r\n"), nil
			})
			if len(rep.Checks) != 2 || rep.Checks[0].Name != "listen_address" || rep.Checks[0].Status != Pass {
				t.Fatalf("unexpected listener report: %+v", rep)
			}
			c := rep.Checks[1]
			if c.Name != "windows_firewall" || c.Status != tc.status || !strings.Contains(c.Detail, tc.detail) {
				t.Fatalf("got %+v, want %s containing %q", c, tc.status, tc.detail)
			}
			if tc.status == Fail {
				if rep.Fail != 1 || !strings.HasSuffix(c.Detail, repair) || !strings.Contains(c.Detail, firewallDoc) {
					t.Errorf("want one failure with scoped repair and documentation: %+v", rep)
				}
			} else if rep.Fail != 0 || strings.Contains(c.Detail, "New-NetFirewallRule") {
				t.Errorf("unexpected failure or repair: %+v", rep)
			}
		})
	}
}

func TestWindowsFirewallFilters(t *testing.T) {
	t.Setenv(trustedSubnetsEnv, "")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, status string
		rule         map[string]string
	}{
		{"disabled", Fail, map[string]string{"Enabled": "False", "Direction": "Inbound"}},
		{"outbound", Fail, map[string]string{"Enabled": "True", "Direction": "Outbound"}},
		{"UDP", Fail, ruleFixture("Protocol", "UDP")},
		{"numeric UDP", Fail, ruleFixture("Protocol", "17")},
		{"ICMP", Fail, ruleFixture("Protocol", "ICMPv6")},
		{"named port", Fail, ruleFixture("LocalPort", "RPC-EPMap")},
		{"another executable", Fail, ruleFixture("Program", `C:\Apps\other.exe`)},
		{"packaged app", Fail, ruleFixture("Package", "S-1-15-2-1")},
		{"another service", Fail, ruleFixture("Service", "other")},
		{"service scoped daemon", Fail, ruleFixture("Program", strings.ToUpper(exe), "Service", "A2A")},
		{"foreground daemon", Pass, ruleFixture("Program", strings.ToUpper(exe))},
		{"fixed peer source port", Unknown, ruleFixture("RemotePort", "443")},
		{"peer port range", Unknown, ruleFixture("RemotePort", "49152-65535")},
		{"all peer ports", Pass, ruleFixture("RemotePort", "1-65535")},
		{"matching bind", Pass, ruleFixture("LocalAddress", "192.0.2.11")},
		{"matching subnet", Pass, ruleFixture("LocalAddress", "198.51.100.1,192.0.2.0/24")},
		{"other bind", Fail, ruleFixture("LocalAddress", "192.0.2.12")},
		{"unresolved bind", Unknown, ruleFixture("LocalAddress", "LocalSubnet")},
		{"restricted peers", Unknown, ruleFixture("RemoteAddress", "192.0.2.0/24")},
		{"restricted adapter", Unknown, ruleFixture("InterfaceAlias", "Ethernet")},
		{"restricted interface type", Unknown, ruleFixture("InterfaceType", "Wireless")},
		{"missing peer port", Unknown, ruleFixture("RemotePort", "")},
		{"dynamic proximity target", Unknown, ruleFixture("DynamicTarget", "ProximitySharing")},
		{"dynamic Wi-Fi Direct target", Unknown, ruleFixture("DynamicTarget", "WifiDirectDevices")},
		{"unrecognised dynamic target", Unknown, ruleFixture("DynamicTarget", "Mesh")},
		{"unconfigured dynamic target", Unknown, ruleFixture("DynamicTarget", "NotConfigured")},
		{"missing dynamic target", Unknown, ruleFixture("DynamicTarget", "")},
		{"missing local address", Unknown, ruleFixture("LocalAddress", "")},
		{"missing remote address", Unknown, ruleFixture("RemoteAddress", "")},
		{"missing adapter", Unknown, ruleFixture("InterfaceAlias", "")},
		{"missing interface type", Unknown, ruleFixture("InterfaceType", "")},
		{"numeric TCP", Pass, ruleFixture("Protocol", "6")},
		{"unrestricted", Pass, ruleFixture("Protocol", "Any", "LocalPort", "Any")},
		{"invalid enabled", Unknown, ruleFixture("Enabled", "maybe")},
		{"invalid direction", Unknown, ruleFixture("Direction", "Both")},
		{"invalid action", Unknown, ruleFixture("Action", "Audit")},
		{"invalid protocol", Unknown, ruleFixture("Protocol", "TC")},
		{"protocol out of range", Unknown, ruleFixture("Protocol", "999")},
		{"unrestricted with fixed port", Unknown, ruleFixture("Protocol", "Any")},
		{"missing program", Unknown, ruleFixture("Program", "")},
		{"malformed program", Unknown, ruleFixture("Program", "Any ")},
		{"missing service", Unknown, ruleFixture("Service", " ")},
		{"missing package", Unknown, ruleFixture("Package", "")},
		{"unknown profile", Unknown, ruleFixture("Profile", "Work")},
		{"bad profile after match", Unknown, ruleFixture("Profile", "Private, Work")},
		{"duplicate profile", Unknown, ruleFixture("Profile", "Private, Private")},
		{"empty profile item", Unknown, ruleFixture("Profile", "Private,")},
		{"mixed profile wildcard", Unknown, ruleFixture("Profile", "Any,Private")},
		{"missing port", Unknown, ruleFixture("LocalPort", "")},
		{"unknown port", Unknown, ruleFixture("LocalPort", "bad")},
		{"reversed range", Unknown, ruleFixture("LocalPort", "9500-9400")},
		{"overflow", Unknown, ruleFixture("LocalPort", "65536")},
		{"truncated range", Unknown, ruleFixture("LocalPort", "9400-")},
		{"bad port after match", Unknown, ruleFixture("LocalPort", "9410,bad")},
		{"empty port item", Unknown, ruleFixture("LocalPort", "443,,9410")},
		{"mixed port wildcard", Unknown, ruleFixture("LocalPort", "Any,9410")},
		{"degraded", Unknown, ruleFixture("PrimaryStatus", "Degraded")},
		{"error", Unknown, ruleFixture("PrimaryStatus", "Error")},
		{"missing status", Unknown, ruleFixture("PrimaryStatus", "")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rep Report
			checkWindowsListener(&rep, "192.0.2.11:9410", contextForeground, func() ([]byte, error) {
				return []byte(policyFixture(t, "Private", tc.rule)), nil
			})
			c := rep.Checks[1]
			if c.Status != tc.status || strings.Contains(c.Detail, "New-NetFirewallRule") != (tc.status == Fail) {
				t.Fatalf("got %+v, want %s and repair only for missing coverage", c, tc.status)
			}
		})
	}
}

func TestWindowsFirewallPackagedAppRuleIgnored(t *testing.T) {
	var rep Report
	rule := ruleFixture("Profile", "Any", "PackageFamilyName", "SomeApp_1234567890abc")
	checkWindowsListener(&rep, "192.0.2.11:9410", contextForeground, func() ([]byte, error) {
		return []byte(policyFixture(t, "Private", rule)), nil
	})
	c := rep.Checks[1]
	if c.Status != Fail || !strings.Contains(c.Detail, "New-NetFirewallRule") {
		t.Fatalf("packaged-app allow must not cover the daemon: %+v", c)
	}
}

func TestWindowsFirewallEnforcementAccepted(t *testing.T) {
	for _, status := range []string{"Full", "Enforced", "ProfileInactive,Enforced"} {
		t.Run(status, func(t *testing.T) {
			var rep Report
			checkWindowsListener(&rep, "192.0.2.11:9410", contextForeground, func() ([]byte, error) {
				return []byte(policyFixture(t, "Private", ruleFixture("EnforcementStatus", status))), nil
			})
			if c := rep.Checks[1]; c.Status != Pass {
				t.Fatalf("effective rule must pass: %+v", c)
			}
		})
	}
}

func TestWindowsFirewallEnforcement(t *testing.T) {
	for _, status := range []string{"LocalFirewallRulesDisallowed", "NotTargetPlatform", "InterfaceResolutionEmpty", "LocalAddressResolutionEmpty", "Full,OptimizedOut", "Unrecognised", "", "ProfileInactive", "Enforced,NotTargetPlatform", "Full,LocalFirewallRulesDisallowed", "Enforced,ProfileInactive,Unexpected"} {
		t.Run(status, func(t *testing.T) {
			var rep Report
			checkWindowsListener(&rep, "192.0.2.11:9410", contextForeground, func() ([]byte, error) {
				return []byte(policyFixture(t, "Private", ruleFixture("EnforcementStatus", status))), nil
			})
			c := rep.Checks[1]
			if c.Status != Unknown || rep.Fail != 0 || !strings.Contains(c.Detail, "EnforcementStatus") || !strings.Contains(c.Detail, status) || strings.Contains(c.Detail, "New-NetFirewallRule") {
				t.Fatalf("uncertain rule must not pass or suggest a repair: %+v", rep)
			}
		})
	}
}

func TestWindowsFirewallBlockPrecedence(t *testing.T) {
	t.Setenv(trustedSubnetsEnv, "")
	allow := ruleFixture("Profile", "Any")
	block := ruleFixture("Action", "Block", "LocalPort", "9400-9410")
	uncertain := ruleFixture("RemoteAddress", "192.0.2.0/24")
	degraded := ruleFixture("EnforcementStatus", "NotTargetPlatform")
	malformed := ruleFixture("LocalPort", "9410,bad")
	repairs := map[string]string{}
	for _, name := range []string{"block alone", "restricted allow first", "restricted allow last", "uncertain enforcement first",
		"uncertain enforcement last", "malformed allow first", "malformed allow last"} {
		repairs[name] = "Public"
	}
	for _, tc := range []struct {
		name, status, detail string
		rules                []map[string]string
	}{
		{"allow first", Fail, "active profile(s) Private.", []map[string]string{allow, block}},
		{"block first", Fail, "active profile(s) Private.", []map[string]string{block, allow}},
		{"block alone", Fail, "active profile(s) Private.", []map[string]string{block}},
		{"restricted allow first", Fail, "active profile(s) Private.", []map[string]string{uncertain, block}},
		{"restricted allow last", Fail, "active profile(s) Private.", []map[string]string{block, uncertain}},
		{"uncertain enforcement first", Fail, "active profile(s) Private.", []map[string]string{degraded, block}},
		{"uncertain enforcement last", Fail, "active profile(s) Private.", []map[string]string{block, degraded}},
		{"malformed allow first", Fail, "active profile(s) Private.", []map[string]string{malformed, block}},
		{"malformed allow last", Fail, "active profile(s) Private.", []map[string]string{block, malformed}},
		{"unrelated local address", Pass, "all active profiles", []map[string]string{allow, ruleFixture("Action", "Block", "LocalAddress", "192.0.2.12")}},
		{"unrelated subnet", Pass, "all active profiles", []map[string]string{allow, ruleFixture("Action", "Block", "LocalAddress", "198.51.100.0/24", "RemotePort", "80")}},
		{"matching local address", Fail, "active profile(s) Private.", []map[string]string{allow, ruleFixture("Action", "Block", "LocalAddress", "192.0.2.11")}},
		{"restricted block port", Unknown, "RemotePort", []map[string]string{allow, ruleFixture("Action", "Block", "RemotePort", "443")}},
		{"restricted block peers", Unknown, "RemoteAddress", []map[string]string{allow, ruleFixture("Action", "Block", "RemoteAddress", "LocalSubnet")}},
		{"restricted block interface", Unknown, "InterfaceAlias", []map[string]string{allow, ruleFixture("Action", "Block", "InterfaceAlias", "Ethernet")}},
		{"restricted block type", Unknown, "InterfaceType", []map[string]string{allow, ruleFixture("Action", "Block", "InterfaceType", "Wireless")}},
		{"unrestricted block", Fail, "active profile(s) Private, Public.", []map[string]string{allow, ruleFixture("Action", "Block", "Profile", "Any", "Protocol", "Any", "LocalPort", "Any")}},
		{"uncertain block", Unknown, "NotTargetPlatform", []map[string]string{allow, ruleFixture("Action", "Block", "EnforcementStatus", "NotTargetPlatform")}},
		{"malformed block", Unknown, "invalid local port", []map[string]string{allow, ruleFixture("Action", "Block", "LocalPort", "9410,bad")}},
		{"irrelevant blocks", Pass, "all active profiles", []map[string]string{
			allow, ruleFixture("Action", "Block", "Profile", "Domain", "EnforcementStatus", "InactiveProfile"),
			ruleFixture("Action", "Block", "Direction", "Outbound"), ruleFixture("Action", "Block", "Enabled", "False"),
			ruleFixture("Action", "Block", "LocalPort", "9411", "EnforcementStatus", "NotTargetPlatform"),
			ruleFixture("Action", "Block", "Protocol", "UDP"), ruleFixture("Action", "Block", "Service", "other"),
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rep Report
			checkWindowsListener(&rep, "192.0.2.11:9410", contextForeground, func() ([]byte, error) {
				return []byte(policyFixture(t, "Public,Private", tc.rules...)), nil
			})
			c := rep.Checks[1]
			// Public has no allow in these cases, so it keeps its own repair
			// even though Private is blocked. Private is never repaired.
			repair := repairs[tc.name]
			if c.Status != tc.status || !strings.Contains(c.Detail, tc.detail) ||
				strings.Contains(c.Detail, "New-NetFirewallRule") != (repair != "") ||
				(repair != "" && !strings.HasSuffix(c.Detail, "-Profile "+repair+" -RemoteAddress '<cluster-subnet>'")) {
				t.Fatalf("got %+v, want %s containing %q with repair profiles %q", c, tc.status, tc.detail, repair)
			}
			if tc.status == Fail && (rep.Fail != 1 || !strings.Contains(c.Detail, "explicit inbound block") || !strings.Contains(c.Detail, firewallDoc)) {
				t.Fatalf("want one failure explaining the block: %+v", rep)
			}
		})
	}
}

func TestWindowsFirewallRepairUsesBindPortAndMissingProfiles(t *testing.T) {
	var rep Report
	checkWindowsListener(&rep, ":8443", contextForeground, func() ([]byte, error) {
		return []byte(policyFixture(t, "Public,DomainAuthenticated,Private,Public", ruleFixture("LocalPort", "8443"))), nil
	})
	c := rep.Checks[len(rep.Checks)-1]
	if rep.Fail != 1 || c.Status != Fail || !strings.HasSuffix(c.Detail, "-LocalPort 8443 -Profile Domain,Public -RemoteAddress '<cluster-subnet>'") {
		t.Fatalf("repair should cover only the missing profiles on the configured port: %+v", rep)
	}
}

func checkFirewallFixture(t *testing.T, policy, status, detail, repairProfiles string) {
	t.Helper()
	var rep Report
	checkWindowsListener(&rep, "192.0.2.11:9410", contextForeground, func() ([]byte, error) { return []byte(policy), nil })
	if len(rep.Checks) != 2 || rep.Checks[1].Name != "windows_firewall" {
		t.Fatalf("unexpected listener report: %+v", rep)
	}
	c := rep.Checks[1]
	if c.Status != status || !strings.Contains(c.Detail, detail) || (rep.Fail == 1) != (status == Fail) {
		t.Fatalf("got %+v, want %s containing %q", rep, status, detail)
	}
	if repairProfiles == "" {
		if strings.Contains(c.Detail, "New-NetFirewallRule") {
			t.Fatalf("unexpected repair: %+v", c)
		}
	} else if !strings.HasSuffix(c.Detail, "-LocalPort 9410 -Profile "+repairProfiles+" -RemoteAddress '<cluster-subnet>'") {
		t.Fatalf("expected scoped repair for %s: %+v", repairProfiles, c)
	}
}

func TestWindowsFirewallSecurity(t *testing.T) {
	t.Setenv(trustedSubnetsEnv, "192.0.2.0/24")
	for _, tc := range []struct{ field, value string }{
		{"Authentication", "Required"}, {"Authentication", "NoEncap"},
		{"Encryption", "Required"}, {"Encryption", "Dynamic"},
		{"RemoteUser", "D:(A;;CC;;;AU)"}, {"RemoteMachine", "D:(A;;CC;;;DC)"},
		{"LocalUser", "D:(A;;CC;;;BA)"}, {"RemoteMachine", ""}, {"Authentication", ""},
	} {
		t.Run(tc.field+"="+tc.value, func(t *testing.T) {
			rule := ruleFixture("RemoteAddress", "192.0.2.0/24", tc.field, tc.value)
			checkFirewallFixture(t, policyFixture(t, "Private", rule), Unknown, tc.field, "")
			rule["Action"] = "Block"
			checkFirewallFixture(t, policyFixture(t, "Private", ruleFixture(), rule), Unknown, tc.field, "")
		})
	}
}

func TestWindowsFirewallProfileUncertainty(t *testing.T) {
	t.Setenv(trustedSubnetsEnv, "")
	scoped := ruleFixture("RemoteAddress", "192.0.2.0/24")
	for _, rule := range []map[string]string{
		scoped, ruleFixture("Authentication", "Required"), ruleFixture("EnforcementStatus", "OptimizedOut"),
		ruleFixture("LocalPort", "9410,bad"),
	} {
		checkFirewallFixture(t, policyFixture(t, "Private,Public", rule), Fail, "active profile(s) Public", "Public")
	}
	// An allow is confirmed missing wherever the only rule is an uncertain
	// block, so Private is repairable too (see TestWindowsFirewallUncertaintyByAction).
	checkFirewallFixture(t, policyFixture(t, "Private,Public", ruleFixture("Action", "Block", "RemotePort", "443")), Fail, "active profile(s) Private, Public", "Private,Public")
	checkFirewallFixture(t, policyFixture(t, "Private,Public", scoped, ruleFixture("Profile", "Public")), Unknown, "Private", "")
	checkFirewallFixture(t, policyFixture(t, "Public,Private", ruleFixture("Profile", "Any", "Authentication", "Required")), Unknown, "Authentication", "")
	checkFirewallFixture(t, policyFixture(t, "Public", scoped), Fail, "active profile(s) Public", "Public")
	checkFirewallFixture(t, policyFixture(t, "Private,Public,DomainAuthenticated", scoped), Fail, "active profile(s) Domain, Public", "Domain,Public")
	t.Setenv(trustedSubnetsEnv, "192.0.2.0/24")
	checkFirewallFixture(t, policyFixture(t, "Private,Public", scoped, ruleFixture("Profile", "Public", "RemoteAddress", "192.0.2.0/24")), Pass, "(Private, Public)", "")
	checkFirewallFixture(t, policyFixture(t, "Private,Public", scoped, ruleFixture("Profile", "Public", "RemoteAddress", "192.0.2.0/25")), Fail, "active profile(s) Public", "Public")
}

func TestWindowsFirewallTrustedSubnets(t *testing.T) {
	const cluster = "192.0.2.0/24"
	allow := func(scope string) map[string]string { return ruleFixture("RemoteAddress", scope) }
	block := func(scope string) map[string]string { return ruleFixture("Action", "Block", "RemoteAddress", scope) }
	for _, tc := range []struct {
		name, trusted, status, detail string
		rules                         []map[string]string
	}{
		{"no trust list", "", Unknown, trustedSubnetsEnv, []map[string]string{allow(cluster)}},
		{"matching repair", cluster, Pass, "all active profiles", []map[string]string{allow(cluster)}},
		{"host", "192.0.2.2/32", Pass, "all active profiles", []map[string]string{allow("192.0.2.2")}},
		{"dotted mask", cluster, Pass, "all active profiles", []map[string]string{allow("192.0.2.0/255.255.255.0")}},
		{"contained", "192.0.2.128/25", Pass, "all active profiles", []map[string]string{allow(cluster)}},
		{"combined", cluster + ", 2001:db8::/64", Pass, "all active profiles", []map[string]string{allow("2001:db8::/64, " + cluster)}},
		{"separate rules", cluster + ",198.51.100.0/24", Pass, "all active profiles", []map[string]string{allow(cluster), allow("198.51.100.0/24")}},
		{"adjacent networks", cluster, Pass, "all active profiles", []map[string]string{allow("192.0.2.128/25"), allow("192.0.2.0/25")}},
		{"gap", cluster, Fail, "do not cover", []map[string]string{allow("192.0.2.0/25,192.0.2.192/26")}},
		{"one peer only", cluster, Fail, "do not cover", []map[string]string{allow("192.0.2.2")}},
		{"other network", cluster, Fail, "do not cover", []map[string]string{allow("198.51.100.0/24")}},
		{"missing second network", cluster + ",198.51.100.0/24", Fail, "do not cover", []map[string]string{allow(cluster)}},
		{"malformed trust", cluster + ",bad", Unknown, trustedSubnetsEnv, []map[string]string{allow(cluster)}},
		{"empty entry", cluster + ",", Unknown, trustedSubnetsEnv, []map[string]string{allow(cluster)}},
		{"host bits", "192.0.2.2/24", Unknown, trustedSubnetsEnv, []map[string]string{allow(cluster)}},
		{"unknown keyword", cluster, Unknown, "RemoteAddress", []map[string]string{allow("LocalSubnet")}},
		{"invalid trailing scope", cluster, Unknown, "RemoteAddress", []map[string]string{allow(cluster + ",bad")}},
		{"malformed mask", cluster, Unknown, "RemoteAddress", []map[string]string{allow("192.0.2.0/255.0.255.0")}},
		{"disjoint restricted rule", cluster, Pass, "all active profiles", []map[string]string{allow(cluster), ruleFixture("RemoteAddress", "198.51.100.0/24", "Authentication", "Required")}},
		{"unrelated block", cluster, Pass, "all active profiles", []map[string]string{allow(cluster), block("198.51.100.0/24")}},
		{"overlapping block", cluster, Fail, "explicit inbound block", []map[string]string{allow(cluster), block("192.0.2.7")}},
		{"confirmed block wins", "bad", Fail, "explicit inbound block", []map[string]string{allow(cluster), block("Any")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(trustedSubnetsEnv, tc.trusted)
			repair := ""
			if tc.status == Fail && tc.detail == "do not cover" {
				repair = "Private"
			}
			checkFirewallFixture(t, policyFixture(t, "Private", tc.rules...), tc.status, tc.detail, repair)
		})
	}
}

func TestWindowsFirewallEffectivePolicy(t *testing.T) {
	t.Setenv(trustedSubnetsEnv, "")
	noMerge := profileFixture("AllowLocalFirewallRules", "False")
	noInbound := profileFixture("AllowInboundRules", "False")
	for _, tc := range []struct {
		name, status, detail string
		settings, rule       map[string]string
	}{
		{"shields up", Fail, "AllowInboundRules=False", noInbound, nil},
		{"ignores allow", Fail, "AllowInboundRules=False", noInbound, ruleFixture()},
		{"merging disabled", Fail, "AllowLocalFirewallRules=False", noMerge, nil},
		{"local allow ignored", Fail, "AllowLocalFirewallRules=False", noMerge, ruleFixture()},
		{"GPO allow enforced", Pass, "all active profiles", noMerge, ruleFixture("PolicyStoreSourceType", "GroupPolicy")},
		{"GPO allow uncertain", Unknown, "AllowLocalFirewallRules=False", noMerge, ruleFixture("PolicyStoreSourceType", "GroupPolicy", "RemoteAddress", "LocalSubnet")},
		{"unknown source", Unknown, "AllowLocalFirewallRules=False", noMerge, ruleFixture("PolicyStoreSourceType", "")},
		{"firewall disabled", Unknown, "Enabled", profileFixture("Enabled", "False"), ruleFixture()},
		{"unknown inbound policy", Unknown, "AllowInboundRules", profileFixture("AllowInboundRules", ""), ruleFixture()},
		{"unknown merge with local rule", Unknown, "AllowLocalFirewallRules", profileFixture("AllowLocalFirewallRules", ""), ruleFixture()},
		{"unknown merge policy", Unknown, "AllowLocalFirewallRules", profileFixture("AllowLocalFirewallRules", "NotConfigured"), nil},
		{"missing profile policy", Unknown, "Enabled", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rules []map[string]string
			if tc.rule != nil {
				rules = append(rules, tc.rule)
			}
			settings := map[string]map[string]string{"Private": tc.settings, "Public": noInbound}
			checkFirewallFixture(t, policyWithSettings(t, "Private", settings, rules...), tc.status, tc.detail, "")
		})
	}
	settings := map[string]map[string]string{"Public": profileFixture()}
	checkFirewallFixture(t, policyWithSettings(t, "Private,Public", settings), Fail, "active profile(s) Public", "Public")
	settings["Private"] = noMerge
	checkFirewallFixture(t, policyWithSettings(t, "Private,Public", settings), Fail, "AllowLocalFirewallRules=False", "Public")
}

func TestWindowsFirewallQueryFailed(t *testing.T) {
	var rep Report
	checkWindowsListener(&rep, "192.0.2.11:8443", contextForeground, func() ([]byte, error) {
		return nil, errors.New("access denied")
	})
	c := rep.Checks[len(rep.Checks)-1]
	if c.Name != "windows_firewall" || c.Status != Unknown || rep.Fail != 0 || !strings.Contains(c.Detail, "access denied") {
		t.Fatalf("an unreadable policy is not a missing rule: %+v", rep)
	}
}

func TestWindowsLoopbackListener(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:9410", "127.1.2.3:0", "[::1]:9410", "[::ffff:127.0.0.1]:9410", "localhost:9410", "LOCALHOST.:9410"} {
		var rep Report
		checkWindowsListener(&rep, addr, contextForeground, func() ([]byte, error) {
			t.Fatal("a loopback bind cannot be repaired by opening a port")
			return nil, nil
		})
		if len(rep.Checks) != 1 || rep.Fail != 0 || rep.Checks[0].Name != "listen_address" || rep.Checks[0].Status != Warn {
			t.Fatalf("%s: want a warning without failing the ceremony: %+v", addr, rep)
		}
		for _, want := range []string{addr, "loopback-only", "config.json", "restart", firewallDoc} {
			if !strings.Contains(rep.Checks[0].Detail, want) {
				t.Errorf("missing %q in %s", want, rep.Checks[0].Detail)
			}
		}
	}
}

func TestListenerPlatformDispatch(t *testing.T) {
	// No roster or daemon, so Run has no endpoints to dial. Never run
	// PowerShell, even on a Windows builder.
	for _, listen := range []string{"", "127.0.0.1:9410", ":9410"} {
		if runtime.GOOS == "windows" && listen == ":9410" {
			continue
		}
		dir := t.TempDir()
		if err := config.Init(dir, &config.Config{NodeID: "a", Listen: listen, APIAddr: "127.0.0.1:0"}); err != nil {
			t.Fatal(err)
		}
		rep := Run(dir, "test")
		var warned bool
		for _, c := range rep.Checks {
			switch c.Name {
			case "windows_firewall":
				t.Fatalf("unexpected firewall check for %q: %+v", listen, c)
			case "listen_address":
				if c.Status != Warn {
					t.Fatalf("unexpected listener check for %q: %+v", listen, c)
				}
				warned = true
			}
		}
		if warned != (runtime.GOOS == "windows" && listen != "") {
			t.Errorf("unexpected listener warning state for %q on %s: %t", listen, runtime.GOOS, warned)
		}
	}
}
