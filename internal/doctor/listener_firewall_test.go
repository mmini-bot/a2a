package doctor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// anyRepair skips the repair-command assertion when only the status matters.
const anyRepair = "*"

func checkFirewallContext(t *testing.T, ctx daemonContext, policy, status, detail, repairProfiles string) Check {
	t.Helper()
	var rep Report
	checkWindowsListener(&rep, "192.0.2.11:9410", ctx, func() ([]byte, error) { return []byte(policy), nil })
	if len(rep.Checks) != 2 || rep.Checks[1].Name != "windows_firewall" {
		t.Fatalf("unexpected listener report: %+v", rep)
	}
	c := rep.Checks[1]
	if c.Status != status || !strings.Contains(c.Detail, detail) || (rep.Fail == 1) != (status == Fail) {
		t.Fatalf("got %+v, want %s containing %q", rep, status, detail)
	}
	hasRepair := strings.Contains(c.Detail, "New-NetFirewallRule")
	switch {
	case repairProfiles == anyRepair:
	case repairProfiles == "" && hasRepair:
		t.Fatalf("unexpected repair: %+v", c)
	case repairProfiles != "" && !strings.HasSuffix(c.Detail, "-LocalPort 9410 -Profile "+repairProfiles+" -RemoteAddress '<cluster-subnet>'"):
		t.Fatalf("expected scoped repair for %s: %+v", repairProfiles, c)
	}
	if strings.Contains(c.Detail, "-RemoteAddress 'Any'") || strings.Contains(c.Detail, "-RemoteAddress Any") {
		t.Fatalf("repair must never be unscoped: %+v", c)
	}
	return c
}

// Finding 1: a rule for this daemon's service counts only when doctor knows
// the daemon is that service.
func TestWindowsFirewallServiceContext(t *testing.T) {
	t.Setenv(trustedSubnetsEnv, "")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	svcAllow := ruleFixture("Service", "a2a")
	svcBlock := ruleFixture("Action", "Block", "Service", "A2A")
	general := ruleFixture()
	for _, tc := range []struct {
		name   string
		rules  []map[string]string
		status map[daemonContext]string
	}{
		{"service allow", []map[string]string{svcAllow}, map[daemonContext]string{contextService: Pass, contextForeground: Fail, contextUnknown: Unknown}},
		{"service allow for this program", []map[string]string{ruleFixture("Service", "A2A", "Program", exe)}, map[daemonContext]string{contextService: Pass, contextForeground: Fail, contextUnknown: Unknown}},
		{"service allow for another program", []map[string]string{ruleFixture("Service", "a2a", "Program", `C:\Apps\other.exe`)}, map[daemonContext]string{contextService: Fail, contextForeground: Fail, contextUnknown: Fail}},
		{"another service allow", []map[string]string{ruleFixture("Service", "other")}, map[daemonContext]string{contextService: Fail, contextForeground: Fail, contextUnknown: Fail}},
		{"service block over general allow", []map[string]string{general, svcBlock}, map[daemonContext]string{contextService: Fail, contextForeground: Pass, contextUnknown: Unknown}},
		{"another service block", []map[string]string{general, ruleFixture("Action", "Block", "Service", "other")}, map[daemonContext]string{contextService: Pass, contextForeground: Pass, contextUnknown: Pass}},
		{"uncertain service allow beside general allow", []map[string]string{general, svcAllow}, map[daemonContext]string{contextService: Pass, contextForeground: Pass, contextUnknown: Pass}},
		{"service block alone", []map[string]string{svcBlock}, map[daemonContext]string{contextService: Fail, contextForeground: Fail, contextUnknown: Fail}},
	} {
		for ctx, want := range tc.status {
			t.Run(tc.name+"/"+map[daemonContext]string{contextService: "service", contextForeground: "foreground", contextUnknown: "unknown"}[ctx], func(t *testing.T) {
				checkFirewallContext(t, ctx, policyFixture(t, "Private", tc.rules...), want, "", anyRepair)
			})
		}
	}
}

// The first two rows of the service table Fail or Unknown without repair
// checks above because the detail differs. Pin the details that matter.
func TestWindowsFirewallServiceContextDetails(t *testing.T) {
	t.Setenv(trustedSubnetsEnv, "")
	block := policyFixture(t, "Private", ruleFixture(), ruleFixture("Action", "Block", "Service", "a2a"))
	checkFirewallContext(t, contextService, block, Fail, "explicit inbound block", "")
	c := checkFirewallContext(t, contextUnknown, block, Unknown, "service a2a", "")
	if strings.Contains(c.Detail, "explicit inbound block") {
		t.Fatalf("an unconfirmed service block must not be reported as confirmed: %+v", c)
	}
	allow := policyFixture(t, "Private", ruleFixture("Service", "a2a"))
	checkFirewallContext(t, contextUnknown, allow, Unknown, "service a2a", "")
	checkFirewallContext(t, contextForeground, allow, Fail, "no inbound TCP allow rule", "Private")
	// With no allow at all, the allow is confirmed missing whichever form runs.
	checkFirewallContext(t, contextUnknown, policyFixture(t, "Private", ruleFixture("Action", "Block", "Service", "a2a")), Fail, "no inbound TCP allow rule", "Private")
}

// Finding 2.
func TestWindowsFirewallDynamicTarget(t *testing.T) {
	t.Setenv(trustedSubnetsEnv, "")
	general := ruleFixture()
	for _, target := range []string{"ProximityApps", "ProximitySharing", "WifiDirectPrinting", "WifiDirectDisplay", "WifiDirectDevices", "NotConfigured", "Mesh", ""} {
		dyn := ruleFixture("DynamicTarget", target)
		dynBlock := ruleFixture("Action", "Block", "DynamicTarget", target)
		t.Run(target, func(t *testing.T) {
			// Never ordinary coverage, and not proof that coverage is missing.
			checkFirewallFixture(t, policyFixture(t, "Private", dyn), Unknown, "DynamicTarget", "")
			// An ordinary allow stands on its own.
			checkFirewallFixture(t, policyFixture(t, "Private", general, dyn), Pass, "all active profiles", "")
			// A restricted block beside an allow cannot be ruled in or out.
			checkFirewallFixture(t, policyFixture(t, "Private", general, dynBlock), Unknown, "DynamicTarget", "")
			// With no allow the missing allow is confirmed.
			checkFirewallFixture(t, policyFixture(t, "Private", dynBlock), Fail, "no inbound TCP allow rule", "Private")
			// A dynamic-only allow plus a dynamic block: still not a pass.
			checkFirewallFixture(t, policyFixture(t, "Private", dyn, dynBlock), Unknown, "DynamicTarget", "")
		})
	}
	// An unrestricted block is confirmed whatever other rules say.
	checkFirewallFixture(t, policyFixture(t, "Private", ruleFixture("DynamicTarget", "ProximityApps"), ruleFixture("Action", "Block")), Fail, "explicit inbound block", "")
}

// Finding 3: uncertainty about allows and about blocks must not mix.
func TestWindowsFirewallUncertaintyByAction(t *testing.T) {
	t.Setenv(trustedSubnetsEnv, "")
	uncertainBlock := ruleFixture("Action", "Block", "RemotePort", "443")
	uncertainAllow := ruleFixture("RemotePort", "443")
	general := ruleFixture()

	// No allow plus one restricted block is a confirmed failure.
	c := checkFirewallFixtureDetail(t, policyFixture(t, "Private", uncertainBlock), Fail, "no inbound TCP allow rule for port 9410 on active profile(s) Private", "Private")
	if !strings.Contains(c, "could not be evaluated") || !strings.Contains(c, "RemotePort") {
		t.Errorf("the repair should mention the unevaluated block: %s", c)
	}
	// A confirmed allow plus an uncertain extra allow stays a pass.
	checkFirewallFixture(t, policyFixture(t, "Private", general, uncertainAllow), Pass, "all active profiles", "")
	checkFirewallFixture(t, policyFixture(t, "Private", uncertainAllow, general), Pass, "all active profiles", "")
	// A confirmed allow plus an uncertain block cannot be a pass.
	checkFirewallFixture(t, policyFixture(t, "Private", general, uncertainBlock), Unknown, "RemotePort", "")
	// An uncertain allow alone could supply the coverage.
	checkFirewallFixture(t, policyFixture(t, "Private", uncertainAllow), Unknown, "RemotePort", "")
	// Both kinds, no confirmed allow: the allow might exist, so unknown.
	checkFirewallFixture(t, policyFixture(t, "Private", uncertainAllow, uncertainBlock), Unknown, "RemotePort", "")
	// A row that does not name a readable action is both kinds.
	checkFirewallFixture(t, policyFixture(t, "Private", general, ruleFixture("Action", "Audit")), Unknown, "unrecognised", "")
	checkFirewallFixture(t, policyFixture(t, "Private", ruleFixture("Action", "Audit")), Unknown, "unrecognised", "")
	// A confirmed block still wins over both.
	checkFirewallFixture(t, policyFixture(t, "Private", uncertainAllow, uncertainBlock, ruleFixture("Action", "Block")), Fail, "explicit inbound block", "")
	// Uncertainty is per profile.
	checkFirewallFixture(t, policyFixture(t, "Private,Public", ruleFixture("Profile", "Any"), ruleFixture("Profile", "Private", "Action", "Block", "RemotePort", "443")), Unknown, "Private", "")
}

// Evaluate a definite protocol or port mismatch before service-context
// uncertainty, so a mismatched service rule cannot hide a missing profile.
func TestWindowsFirewallServiceUncertaintyAfterPortMatch(t *testing.T) {
	t.Setenv(trustedSubnetsEnv, "")
	privateBlock := ruleFixture("Action", "Block", "Profile", "Private")
	publicOtherPort := ruleFixture("Profile", "Public", "Service", "a2a", "LocalPort", "9443")
	// Reported repro: Public is definitely missing 9410 even though doctor
	// cannot tell how the daemon runs.
	checkFirewallContext(t, contextUnknown, policyFixture(t, "Private,Public", privateBlock, publicOtherPort), Fail, "no inbound TCP allow rule for port 9410 on active profile(s) Public", "Public")
	checkFirewallContext(t, contextUnknown, policyFixture(t, "Private,Public", privateBlock, publicOtherPort), Fail, "explicit inbound block", "Public")
	for _, tc := range []struct{ name, field, value string }{
		{"udp", "Protocol", "UDP"}, {"other numeric protocol", "Protocol", "17"}, {"port range", "LocalPort", "9000-9409"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := ruleFixture("Service", "a2a", tc.field, tc.value)
			checkFirewallContext(t, contextUnknown, policyFixture(t, "Private", rule), Fail, "no inbound TCP allow rule", "Private")
			block := ruleFixture("Action", "Block", "Service", "a2a", tc.field, tc.value)
			checkFirewallContext(t, contextUnknown, policyFixture(t, "Private", ruleFixture(), block), Pass, "all active profiles", "")
		})
	}
	// A matching service rule is still uncertain when the context is unknown.
	checkFirewallContext(t, contextUnknown, policyFixture(t, "Private", ruleFixture("Service", "a2a")), Unknown, "service a2a", "")
}

// An action that reads fine stays attributed to its own direction even when
// another field of the row fails to decode.
func TestWindowsFirewallMalformedRowKeepsAction(t *testing.T) {
	t.Setenv(trustedSubnetsEnv, "")
	policy := func(rows ...string) string {
		settings := `{"Enabled":"True","AllowInboundRules":"True","AllowLocalFirewallRules":"True"}`
		return `{"Profiles":["Private"],"ProfilePolicy":{"Private":` + settings + `},"Rules":[` + strings.Join(rows, ",") + `]}`
	}
	good, _ := json.Marshal(ruleFixture())
	badAllow := `{"Enabled":"True","Direction":"Inbound","Action":"Allow","Profile":"Private","LocalPort":9410}`
	badBlock := `{"Enabled":"True","Direction":"Inbound","Action":"Block","Profile":"Private","LocalPort":9410}`
	// (a) A confirmed allow plus a malformed allow is still a pass.
	checkFirewallFixture(t, policy(string(good), badAllow), Pass, "all active profiles", "")
	checkFirewallFixture(t, policy(badAllow, string(good)), Pass, "all active profiles", "")
	// (b) A malformed block alone leaves the allow confirmed missing.
	c := checkFirewallFixtureDetail(t, policy(badBlock), Fail, "no inbound TCP allow rule for port 9410", "Private")
	if !strings.Contains(c, "unreadable policy row") {
		t.Errorf("the repair should mention the unreadable block: %s", c)
	}
	// A malformed block beside a confirmed allow cannot be a pass.
	checkFirewallFixture(t, policy(string(good), badBlock), Unknown, "unreadable policy row", "")
	// A malformed allow alone might supply the coverage.
	checkFirewallFixture(t, policy(badAllow), Unknown, "unreadable policy row", "")
	// An unreadable action, or a row that is not an object, is both kinds.
	checkFirewallFixture(t, policy(string(good), `{"Action":9,"LocalPort":9410}`), Unknown, "unreadable policy row", "")
	checkFirewallFixture(t, policy(string(good), `"junk"`), Unknown, "unreadable policy row", "")
	// A confirmed block still wins.
	block, _ := json.Marshal(ruleFixture("Action", "Block"))
	checkFirewallFixture(t, policy(badAllow, badBlock, string(block)), Fail, "explicit inbound block", "")
}

func checkFirewallFixtureDetail(t *testing.T, policy, status, detail, repairProfiles string) string {
	t.Helper()
	return checkFirewallContext(t, contextForeground, policy, status, detail, repairProfiles).Detail
}

// Finding 4: a block on one profile must not hide the repair for another.
func TestWindowsFirewallBlockAndMissingProfiles(t *testing.T) {
	t.Setenv(trustedSubnetsEnv, "")
	block := ruleFixture("Action", "Block", "Profile", "Private")
	blockedAllow := ruleFixture("Profile", "Private")

	c := checkFirewallFixtureDetail(t, policyFixture(t, "Private,Public", block), Fail, "explicit inbound block rule for TCP port 9410 on active profile(s) Private", "Public")
	if !strings.Contains(c, "no inbound TCP allow rule for port 9410 on active profile(s) Public") || strings.Contains(c, "Private,") {
		t.Errorf("want both conditions and a Public-only repair: %s", c)
	}
	// Other profiles already allowed: only the block is reported.
	checkFirewallFixture(t, policyFixture(t, "Private,Public", block, ruleFixture("Profile", "Public")), Fail, "explicit inbound block", "")
	// An allow that does not cover Public changes the wording, not the repair.
	c = checkFirewallFixtureDetail(t, policyFixture(t, "Private,Public", blockedAllow, block, ruleFixture("Profile", "Public", "LocalPort", "9443")), Fail, "explicit inbound block", "Public")
	if !strings.Contains(c, "do not cover active profile(s) Public") {
		t.Errorf("unexpected detail: %s", c)
	}
	// Several profiles, in any order; the blocked one is never repaired.
	c = checkFirewallFixtureDetail(t, policyFixture(t, "Public,Domain,Private", ruleFixture("Action", "Block", "Profile", "Domain")), Fail, "active profile(s) Domain.", "Private,Public")
	if !strings.Contains(c, "on active profile(s) Private, Public") {
		t.Errorf("unexpected detail: %s", c)
	}
	// Managed policy on a third profile is reported too.
	settings := map[string]map[string]string{"Domain": profileFixture(), "Private": profileFixture("AllowInboundRules", "False"), "Public": profileFixture()}
	c = checkFirewallFixtureDetail(t, policyWithSettings(t, "Domain,Private,Public", settings, ruleFixture("Action", "Block", "Profile", "Domain")), Fail, "Private disables inbound rules", "Public")
	if !strings.Contains(c, "active profile(s) Domain") {
		t.Errorf("want the block, the policy failure and the repair: %s", c)
	}
	// The unrepairable profile alone gets no command.
	checkFirewallFixture(t, policyFixture(t, "Private", block), Fail, "explicit inbound block", "")
}

// Finding 5, part one: every field the decoder validates must be emitted by
// the real query, so a field added to one side cannot be missed in the other.
func TestFirewallQueryEmitsEveryDecodedField(t *testing.T) {
	assigned := func(field string) bool {
		return regexp.MustCompile(`(?m)(\$row\.` + field + ` =|^\s+` + field + ` = )`).MatchString(firewallQuery)
	}
	for _, typ := range []reflect.Type{reflect.TypeOf(firewallRule{}), reflect.TypeOf(firewallProfile{})} {
		for i := 0; i < typ.NumField(); i++ {
			if f := typ.Field(i).Name; !assigned(f) {
				t.Errorf("%s.%s is decoded but the PowerShell query never sets it", typ.Name(), f)
			}
		}
	}
	for _, want := range []string{
		"$row.DynamicTarget = [string]$port[0].DynamicTarget",
		"$ProgressPreference = 'SilentlyContinue'",
		"@(Get-FilterFor $portMap $id)", "@(Get-FilterFor $serviceMap $id)",
		"New-FilterMap (Get-NetFirewallPortFilter -PolicyStore ActiveStore)",
		"New-FilterMap (Get-NetFirewallServiceFilter -PolicyStore ActiveStore)",
		"throw 'Unexpected firewall filter count'",
		"-PolicyStore ActiveStore", "ConvertTo-Json -Depth 4 -Compress",
		"Profiles = $profiles; ProfilePolicy = $profilePolicy; Rules = $rules",
	} {
		if !strings.Contains(firewallQuery, want) {
			t.Errorf("query lost %q", want)
		}
	}
	if strings.Contains(firewallQuery, "$rule | Get-NetFirewall") {
		t.Error("query must not run per-rule filter cmdlets")
	}
	// The three lists reach ConvertTo-Json as properties of an object, which
	// keeps one-element arrays as arrays; each is built with @( ).
	for _, want := range []string{"$profiles = @(", "$rules = @("} {
		if !strings.Contains(firewallQuery, want) {
			t.Errorf("query must wrap %s in an array", want)
		}
	}
}

// Finding 5, part two: Windows PowerShell 5.1 ConvertTo-Json -Compress
// representations, loaded as bytes. The files are written to match that
// format (unordered keys, \u0027 style escapes, one-element arrays, short
// rows for disabled or outbound rules). They were not captured from a host.
func TestWindowsFirewallPowerShellOutput(t *testing.T) {
	t.Setenv(trustedSubnetsEnv, "")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	quoted, _ := json.Marshal(exe)
	load := func(t *testing.T, name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(b), `"{{EXE}}"`, string(quoted))
	}
	crlf := func(s string) string { return strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\r\n") + "\r\n" }
	for _, tc := range []struct {
		file, status, detail string
		repair               string
	}{
		{"firewall_ps51_singleton_allow.json", Pass, "(Private)", ""},
		{"firewall_ps51_scalar_collapse.json", Pass, "(Private)", ""},
		{"firewall_ps51_dynamic_allow.json", Unknown, "DynamicTarget", ""},
		{"firewall_ps51_dynamic_block.json", Unknown, "DynamicTarget", ""},
		{"firewall_ps51_mixed_rows.json", Pass, "(Domain, Private)", ""},
	} {
		for _, form := range []string{"plain", "crlf", "bom"} {
			t.Run(tc.file+"/"+form, func(t *testing.T) {
				out := load(t, tc.file)
				switch form {
				case "crlf":
					out = crlf(out)
				case "bom":
					out = "\xef\xbb\xbf" + crlf(out)
				}
				checkFirewallContext(t, contextForeground, out, tc.status, tc.detail, tc.repair)
				// None of these rules names a service, so the answer cannot
				// depend on how the daemon runs.
				checkFirewallContext(t, contextService, out, tc.status, tc.detail, tc.repair)
			})
		}
	}
	// The singleton array decodes to exactly one profile and one rule.
	var policy firewallPolicy
	if err := json.Unmarshal([]byte(load(t, "firewall_ps51_singleton_allow.json")), &policy); err != nil || len(policy.Profiles) != 1 || len(policy.Rules) != 1 {
		t.Fatalf("singleton arrays: %v %+v", err, policy)
	}
	// An empty list stays an empty list, and is not an unreadable policy.
	checkFirewallFixture(t, `{"Profiles":["Private"],"ProfilePolicy":{"Private":{"AllowLocalFirewallRules":"True","Enabled":"True","AllowInboundRules":"True"}},"Rules":[]}`+"\r\n", Fail, "no inbound TCP allow rule", "Private")
	checkFirewallFixture(t, `{"Profiles":[],"ProfilePolicy":{},"Rules":[]}`, Unknown, "no active network profile", "")
	checkFirewallFixture(t, `{"Profiles":"Private","ProfilePolicy":{},"Rules":null}`, Unknown, "unreadable policy", "")
}
