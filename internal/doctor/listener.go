package doctor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/mmini-bot/a2a/internal/service"
)

const firewallDoc = "docs/operations.md#windows-firewall"

// The daemon binds one TCP address (config.listen). Roster URLs can name
// forwarded ports, and the local API must stay on loopback.
func checkWindowsListener(rep *Report, listen string, ctx daemonContext, query func() ([]byte, error)) {
	host, rawPort, err := net.SplitHostPort(listen)
	if err != nil {
		rep.add("listen_address", Fail, "peer listener %q needs a host:port in config.json", listen)
		return
	}
	ip, _ := netip.ParseAddr(host)
	if ip.IsLoopback() || strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		// The ceremony runs doctor on its own loopback-only nodes. Opening
		// the firewall would not make such a listener reachable.
		rep.add("listen_address", Warn, "peer listener %s is loopback-only and peers on other hosts cannot dial it. "+
			"For remote peers, set listen in config.json to this host's cluster address, restart the daemon and check the roster address (see %s)", listen, firewallDoc)
		return
	}
	rep.add("listen_address", Pass, "peer listener %s is not set to a loopback IP or localhost", listen)
	checkWindowsFirewall(rep, ip, rawPort, ctx, query)
}

// How the daemon process that the rules must admit is run. A rule limited to
// the daemon's service applies to the service form only, so the answer decides
// whether such a rule counts, is irrelevant, or is uncertain.
type daemonContext int

const (
	contextUnknown daemonContext = iota // The process cannot tell (for example an offline CLI run).
	contextForeground
	contextService // Running as service.WindowsServiceName under the SCM.
)

// Strings preserve missing and unfamiliar NetSecurity values for validation.
// EnforcementStatus can contain multiple values, joined by commas in the query.
type firewallRule struct {
	Enabled, Direction, Action, Profile  string
	PrimaryStatus, EnforcementStatus     string
	PolicyStoreSourceType                string
	Authentication, Encryption           string
	LocalUser, RemoteUser, RemoteMachine string
	Protocol, LocalPort, RemotePort      string
	DynamicTarget, PackageFamilyName     string
	Program, Package, Service            string
	LocalAddress, RemoteAddress          string
	InterfaceAlias, InterfaceType        string
}

type firewallPolicy struct {
	Profiles      stringList
	ProfilePolicy map[string]firewallProfile
	Rules         rawRows
}

// PowerShell collapses a one-element array to a scalar when a value passes
// through the pipeline. Accept both forms for the two list fields. A missing
// or null value stays nil so it still reads as an incomplete policy.
type stringList []string

func (l *stringList) UnmarshalJSON(b []byte) error {
	if string(bytes.TrimSpace(b)) == "null" {
		return nil
	}
	var one string
	if json.Unmarshal(b, &one) == nil {
		*l = stringList{one}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(l))
}

type rawRows []json.RawMessage

func (r *rawRows) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	switch {
	case string(b) == "null":
		return nil
	case len(b) != 0 && b[0] == '{':
		*r = rawRows{append(json.RawMessage(nil), b...)}
		return nil
	}
	return json.Unmarshal(b, (*[]json.RawMessage)(r))
}

type firewallProfile struct {
	Enabled, AllowInboundRules, AllowLocalFirewallRules string
}

// Uncertainty is tracked by action. An allow that cannot be evaluated only
// matters when no confirmed allow covers the profile, and a block that cannot
// be evaluated only matters when nothing is confirmed blocked.
type profileCoverage struct {
	unrestricted, blocked          bool
	allowed                        []netip.Prefix
	allowUncertain, blockUncertain error
}

// A row of unreadable or unrecognised action could be either kind of rule.
func (c *profileCoverage) uncertainly(action string, err error) {
	if action != "Block" && c.allowUncertain == nil {
		c.allowUncertain = err
	}
	if action != "Allow" && c.blockUncertain == nil {
		c.blockUncertain = err
	}
}

// A failed query is not evidence that a rule is missing.
func checkWindowsFirewall(rep *Report, ip netip.Addr, rawPort string, ctx daemonContext, query func() ([]byte, error)) {
	const name = "windows_firewall"
	port, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || port == 0 {
		rep.add(name, Unknown, "listen port %q is not a fixed numeric TCP port", rawPort)
		return
	}
	out, err := query()
	if err != nil {
		rep.add(name, Unknown, "Windows Firewall policy could not be read: %v (see %s)", err, firewallDoc)
		return
	}
	var policy firewallPolicy
	// Windows PowerShell can still write a byte order mark.
	out = bytes.TrimPrefix(bytes.TrimSpace(out), []byte{0xEF, 0xBB, 0xBF})
	if err := json.Unmarshal(out, &policy); err != nil || policy.Rules == nil {
		rep.add(name, Unknown, "Windows Firewall returned an unreadable policy (see %s)", firewallDoc)
		return
	}

	// Get-NetConnectionProfile names a domain network DomainAuthenticated.
	// Only known firewall profile names may appear in a suggested command.
	var active []string
	for _, profile := range policy.Profiles {
		switch profile {
		case "DomainAuthenticated":
			profile = "Domain"
		case "Domain", "Private", "Public":
		default:
			rep.add(name, Unknown, "unrecognised network profile %q", profile)
			return
		}
		if !slices.Contains(active, profile) {
			active = append(active, profile)
		}
	}
	if len(active) == 0 {
		rep.add(name, Unknown, "Windows reported no active network profile")
		return
	}
	slices.Sort(active)
	exe, err := os.Executable()
	if err != nil {
		rep.add(name, Unknown, "cannot identify the executable for firewall rules: %v", err)
		return
	}
	trusted := trustedSubnets(os.Getenv(trustedSubnetsEnv))
	coverage, hasAllow := policy.evaluateRules(active, port, exe, ctx, ip, trusted)

	var missing, conflicts, policyFailures, uncertain, blockCaveats []string
	for _, p := range active {
		c, settings := coverage[p], policy.ProfilePolicy[p]
		switch {
		case settings.Enabled != "True":
			uncertain = append(uncertain, fmt.Sprintf("%s firewall Enabled=%q, cannot confirm enforcement", p, settings.Enabled))
		case settings.AllowInboundRules == "False":
			policyFailures = append(policyFailures, p+" disables inbound rules (AllowInboundRules=False)")
		case c.blocked:
			conflicts = append(conflicts, p)
		case settings.AllowInboundRules != "True":
			uncertain = append(uncertain, fmt.Sprintf("%s has unresolved AllowInboundRules=%q", p, settings.AllowInboundRules))
		case c.covers(trusted):
			// A fully enforced Group Policy rule works even without local merging.
			// Only a block that cannot be evaluated can still defeat this coverage.
			if c.blockUncertain != nil {
				uncertain = append(uncertain, fmt.Sprintf("%s: %v", p, c.blockUncertain))
			}
		case c.allowUncertain != nil:
			// An allow that cannot be evaluated might supply the missing coverage.
			reason := fmt.Sprintf("%s: %v", p, c.allowUncertain)
			if settings.AllowLocalFirewallRules == "False" {
				reason += " (local rule merging disabled, AllowLocalFirewallRules=False)"
			}
			uncertain = append(uncertain, reason)
		case settings.AllowLocalFirewallRules == "False":
			policyFailures = append(policyFailures, p+" lacks coverage and disables local rule merging (AllowLocalFirewallRules=False)")
		case settings.AllowLocalFirewallRules != "True":
			uncertain = append(uncertain, fmt.Sprintf("%s has unresolved AllowLocalFirewallRules=%q", p, settings.AllowLocalFirewallRules))
		default:
			// The allow is confirmed missing whatever an unreadable block says.
			missing = append(missing, p)
			if c.blockUncertain != nil {
				blockCaveats = append(blockCaveats, fmt.Sprintf("%s: %v", p, c.blockUncertain))
			}
		}
	}
	var policyNote string
	if len(policyFailures) != 0 {
		policyNote = " " + strings.Join(policyFailures, ". ") + ". A local allow rule cannot take effect there. Review managed firewall policy."
	}
	// A block on one profile does not stop a repair on another, so report both.
	var blockNote string
	if len(conflicts) != 0 {
		blockNote = fmt.Sprintf("explicit inbound block rule for TCP port %d on active profile(s) %s. Check its scope against the cluster subnet. An allow rule cannot override a matching block (see %s).%s",
			port, strings.Join(conflicts, ", "), firewallDoc, policyNote)
		if len(missing) == 0 {
			rep.add(name, Fail, "%s", blockNote)
			return
		}
		blockNote += " Also, "
		policyNote = ""
	}
	if len(missing) != 0 {
		reason := fmt.Sprintf("no inbound TCP allow rule for port %d on", port)
		if hasAllow {
			reason = fmt.Sprintf("inbound TCP allow rules for port %d do not cover", port)
		}
		var caveat string
		if len(blockCaveats) != 0 {
			caveat = " A block rule could not be evaluated, so the new allow may not be enough (" + strings.Join(blockCaveats, ". ") + ")."
		}
		rep.add(name, Fail, "%s%s active profile(s) %s (see %s).%s%s In elevated PowerShell, replace <cluster-subnet> with the cluster CIDR and run "+
			"New-NetFirewallRule -DisplayName 'A2A TCP %d' -Direction Inbound -Action Allow -Protocol TCP -LocalPort %d -Profile %s -RemoteAddress '<cluster-subnet>'",
			blockNote, reason, strings.Join(missing, ", "), firewallDoc, policyNote, caveat, port, port, strings.Join(missing, ","))
		return
	}
	if policyNote != "" {
		rep.add(name, Fail, "inbound TCP port %d (see %s).%s", port, firewallDoc, policyNote)
		return
	}
	if len(uncertain) != 0 {
		rep.add(name, Unknown, "cannot evaluate Windows Firewall for TCP port %d on %s (see %s)", port, strings.Join(uncertain, ". "), firewallDoc)
		return
	}
	rep.add(name, Pass, "inbound TCP allow rules cover port %d on all active profiles (%s)", port, strings.Join(active, ", "))
}

// Decode rules independently so an uncertain row cannot hide a confirmed
// block or cause a missing rule on another profile to go unreported.
func (policy firewallPolicy) evaluateRules(active []string, port uint64, exe string, ctx daemonContext, ip netip.Addr, trusted []netip.Prefix) (map[string]*profileCoverage, bool) {
	coverage := make(map[string]*profileCoverage)
	for _, p := range active {
		coverage[p] = &profileCoverage{}
	}
	hasAllow := false
	for _, raw := range policy.Rules {
		var rule firewallRule
		// A bad field can leave Profile readable. Only an unknown profile
		// scope makes the row uncertain on every active network.
		err := json.Unmarshal(raw, &rule)
		// A field that fails to decode must not hide an action that reads
		// fine, so the action is taken from the row on its own. Only an
		// unreadable or unrecognised action could be either kind of rule.
		var action string
		var head struct{ Action string }
		if json.Unmarshal(raw, &head) == nil && (head.Action == "Allow" || head.Action == "Block") {
			action = head.Action
		}
		if err != nil {
			err = fmt.Errorf("unreadable policy row: %w", err)
		} else {
			var matches bool
			matches, err = rule.matchesListener(port, exe, ctx)
			if err == nil && !matches {
				continue
			}
		}
		profiles, profileErr := rule.profiles(active)
		if profileErr != nil {
			profiles = active
			if err == nil {
				err = profileErr
			}
		}
		if err == nil && rule.Action == "Allow" {
			hasAllow = true
		}
		for _, p := range profiles {
			c := coverage[p]
			if c == nil {
				continue // An inactive rule may legitimately have InactiveProfile status.
			}
			if err != nil {
				c.uncertainly(action, err)
				continue
			}
			merge := policy.ProfilePolicy[p].AllowLocalFirewallRules
			if merge == "False" && rule.PolicyStoreSourceType == "Local" {
				continue
			}
			if merge != "True" && rule.PolicyStoreSourceType != "GroupPolicy" {
				c.uncertainly(action, fmt.Errorf("cannot confirm rule source %q with AllowLocalFirewallRules=%q", rule.PolicyStoreSourceType, merge))
				continue
			}
			if err := c.consider(rule, ip, trusted); err != nil {
				c.uncertainly(action, err)
			}
		}
	}

	return coverage, hasAllow
}

// An unrecognised filter could hide either an allow or a block.
func (r firewallRule) matchesListener(port uint64, exe string, ctx daemonContext) (bool, error) {
	if r.Enabled == "False" || r.Direction == "Outbound" {
		return false, nil
	}
	if r.PackageFamilyName != "" {
		// Packaged-app rules (Allow-ServerCapability) have Any/Any filters
		// but apply only inside an app container, never to this daemon.
		return false, nil
	}
	if r.Enabled != "True" || r.Direction != "Inbound" || (r.Action != "Allow" && r.Action != "Block") {
		return false, fmt.Errorf("incomplete or unrecognised rule (Enabled %q, Direction %q, Action %q)", r.Enabled, r.Direction, r.Action)
	}
	for _, value := range []string{r.Program, r.Package, r.Service} {
		if value == "" || value != strings.TrimSpace(value) {
			return false, fmt.Errorf("invalid application or service filter")
		}
	}
	if (!strings.EqualFold(r.Program, "Any") && !strings.EqualFold(r.Program, exe)) ||
		!strings.EqualFold(r.Package, "Any") {
		return false, nil
	}
	// A rule for this daemon's service covers (or blocks) only the service
	// form. A rule for any other service never applies to this process, and a
	// foreground daemon is outside this one. Both answers are definitive.
	serviceRule := !strings.EqualFold(r.Service, "Any")
	if serviceRule && (!strings.EqualFold(r.Service, service.WindowsServiceName) || ctx == contextForeground) {
		return false, nil
	}
	switch r.Protocol {
	case "TCP", "Any":
	case "UDP", "ICMPv4", "ICMPv6":
		return false, nil
	default:
		n, err := strconv.ParseUint(r.Protocol, 10, 8)
		if err != nil {
			return false, fmt.Errorf("unrecognised protocol %q", r.Protocol)
		}
		if n != 6 {
			return false, nil
		}
	}
	matches, err := includesPort(r.LocalPort, port, r.Protocol == "Any")
	if err != nil || !matches {
		return false, err
	}
	// Only a rule that matches this protocol and port can depend on how the
	// daemon runs. When doctor cannot tell, the rule might apply, so it is
	// uncertain. A definitive protocol or port mismatch is decided first so
	// it cannot hide a missing profile.
	if serviceRule && ctx == contextUnknown {
		return false, fmt.Errorf("cannot tell whether the daemon runs as service %s, which this %s rule names", service.WindowsServiceName, r.Action)
	}
	return true, nil
}

func (r firewallRule) profiles(active []string) ([]string, error) {
	if strings.TrimSpace(r.Profile) == "Any" {
		return active, nil
	}
	var profiles []string
	for _, p := range strings.Split(r.Profile, ",") {
		p = strings.TrimSpace(p)
		if (p != "Domain" && p != "Private" && p != "Public") || slices.Contains(profiles, p) {
			return nil, fmt.Errorf("invalid rule profile %q", r.Profile)
		}
		profiles = append(profiles, p)
	}
	return profiles, nil
}

// Coverage must work for ordinary peers without special credentials or IPsec.
func (r firewallRule) checkRestrictions() error {
	if r.Authentication != "NotRequired" || r.Encryption != "NotRequired" {
		return fmt.Errorf("cannot confirm IPsec requirements for %s rule (Authentication %q, Encryption %q)", r.Action, r.Authentication, r.Encryption)
	}
	// Identify the failed check without printing account identifiers.
	for _, identity := range []struct{ field, value string }{
		{"LocalUser", r.LocalUser}, {"RemoteUser", r.RemoteUser}, {"RemoteMachine", r.RemoteMachine},
	} {
		if identity.value != "Any" {
			return fmt.Errorf("cannot confirm identity for %s rule with restricted or missing %s", r.Action, identity.field)
		}
	}
	switch r.RemotePort {
	case "Any", "*", "0-65535", "1-65535":
	default:
		return fmt.Errorf("cannot confirm peer source port for %s rule with RemotePort %q", r.Action, r.RemotePort)
	}
	// A dynamic transport (for example Wi-Fi Direct or proximity sharing) is a
	// different path from an ordinary TCP connection to the listener. Only an
	// explicit "Any" is a general rule. A missing value is not.
	if r.DynamicTarget != "Any" {
		return fmt.Errorf("cannot confirm general TCP applicability of %s rule with DynamicTarget %q", r.Action, r.DynamicTarget)
	}
	if r.InterfaceAlias != "Any" || r.InterfaceType != "Any" {
		return fmt.Errorf("cannot confirm interface for %s rule with InterfaceAlias %q and InterfaceType %q", r.Action, r.InterfaceAlias, r.InterfaceType)
	}
	if r.PrimaryStatus != "OK" || !enforcementEffective(r.EnforcementStatus) {
		return fmt.Errorf("cannot confirm enforcement of inbound %s rule (PrimaryStatus %q, EnforcementStatus %q)", r.Action, r.PrimaryStatus, r.EnforcementStatus)
	}
	return nil
}

// NetSecurity reports EnforcementStatus as a list of flags. Current Windows
// returns "Enforced" (sometimes paired with "ProfileInactive"); fixtures and
// some versions use "Full". A negative flag means the rule is not active.
func enforcementEffective(status string) bool {
	effective := false
	for _, flag := range strings.Split(status, ",") {
		switch strings.TrimSpace(flag) {
		case "Full", "Enforced":
			effective = true
		case "OptimizedOut", "Disabled", "Duplicate",
			"NoDynamicTransport", "NoLocalPort", "NoRemoteAddress":
			return false
		}
	}
	return effective
}

// Only a concrete bind IP can be compared with a list of IPs and CIDRs.
// A wildcard bind or hostname does not identify the destination a peer uses.
func includesAddress(addresses string, ip netip.Addr) (bool, error) {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() || ip.IsUnspecified() {
		return false, fmt.Errorf("cannot determine destination for LocalAddress %q", addresses)
	}
	matched := false
	for _, item := range strings.Split(addresses, ",") {
		item = strings.TrimSpace(item)
		if addr, err := netip.ParseAddr(item); err == nil && addr.Zone() == "" {
			matched = matched || addr.Unmap() == ip
		} else if prefix, err := netip.ParsePrefix(item); err == nil {
			matched = matched || prefix.Contains(ip)
		} else {
			return false, fmt.Errorf("cannot evaluate LocalAddress %q", addresses)
		}
	}
	return matched, nil
}

// Validate the entire list even after a hit. Windows' named port filters
// select special traffic, not a fixed listener. Numeric ports require TCP
// here because the caller has already excluded UDP.
func includesPort(ports string, port uint64, anyProtocol bool) (bool, error) {
	switch strings.TrimSpace(ports) {
	case "Any", "*":
		return true, nil
	case "RPC", "RPC-EPMap", "RPCEPMap", "Teredo", "IPHTTPS", "IPHTTPSIn", "IPHTTPSOut", "PlayToDiscovery":
		return false, nil
	}
	if anyProtocol {
		return false, fmt.Errorf("unexpected local port %q for protocol Any", ports)
	}
	matched := false
	for _, item := range strings.Split(ports, ",") {
		first, last, ranged := strings.Cut(item, "-")
		if !ranged {
			last = first
		}
		lo, errLo := strconv.ParseUint(strings.TrimSpace(first), 10, 16)
		hi, errHi := strconv.ParseUint(strings.TrimSpace(last), 10, 16)
		if errLo != nil || errHi != nil || lo > hi {
			return false, fmt.Errorf("invalid local port %q", ports)
		}
		if lo <= port && port <= hi {
			matched = true
		}
	}
	return matched, nil
}
