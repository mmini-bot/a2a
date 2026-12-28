package delegationfirstprofile

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/roster"
)

// Switches mirrors the delegation and protection switches of config.Config.
// It is duplicated here to keep this package independent of provisioning and
// config, which import it.
type Switches struct {
	DelegationPolicy   bool
	DelegationStatus   bool
	DelegationIssuer   bool
	DelegationReceiver bool
	DelegationClock    bool
	Protection         bool
}

func (s Switches) Any() bool {
	return s.DelegationPolicy || s.DelegationStatus || s.DelegationIssuer ||
		s.DelegationReceiver || s.DelegationClock || s.Protection
}

// CheckOptions carries the node predicates evaluated by CheckWithOptions.
type CheckOptions struct {
	Mode            string
	NodeID          string
	Roles           []string
	Protection      *delegationprotection.Change
	Switches        Switches
	ContainedRuleID string
	// Local key evaluation is performed only in normal mode when DataDir or
	// NodeKey is supplied. RequireLocalKeys makes missing issuer/status key
	// files a refusal (used by readiness predicates, not init/policy install).
	DataDir          string
	NodeKey          ed25519.PrivateKey
	RequireLocalKeys bool
	StatusRuleID     string
	IssuerRuleID     string
	ProposedLocalKey *LocalKeyProposal
	Warn             func(string)
}

// LocalKeyProposal is a newly generated key that has not yet been published
// to keys/. Keygen validates it together with the existing local key set
// before writing any files.
type LocalKeyProposal struct {
	Purpose    string
	Stage      bool
	PrivateKey ed25519.PrivateKey
}

func hasRole(roles []string, want string) bool {
	for _, raw := range roles {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "s", "sender":
			if want == "S" {
				return true
			}
		case "i", "issuer":
			if want == "I" {
				return true
			}
		case "r", "receiver":
			if want == "R" {
				return true
			}
		}
	}
	return false
}

func normalizeRoles(in []string) []string {
	out := make([]string, 0, len(in))
	for _, r := range in {
		switch strings.ToLower(strings.TrimSpace(r)) {
		case "s", "sender":
			out = append(out, "S")
		case "i", "issuer":
			out = append(out, "I")
		case "r", "receiver":
			out = append(out, "R")
		default:
			out = append(out, strings.ToUpper(strings.TrimSpace(r)))
		}
	}
	return out
}

func tupleMatches(rule *delegationpolicy.Rule, pr delegationprotection.Rule) bool {
	return rule.Operation == pr.Operation && rule.MessageKind == pr.MessageKind &&
		rule.RepresentedAgent == pr.RepresentedAgent && rule.DestinationAgent == pr.DestinationAgent
}

func allDisabled(prot *delegationprotection.Change) bool {
	if prot == nil {
		return true
	}
	if prot.DefaultState != delegationprotection.Disabled {
		return false
	}
	for _, r := range prot.Rules {
		if r.State != delegationprotection.Disabled {
			return false
		}
	}
	return true
}

func checkProtectionShape(prot *delegationprotection.Change) error {
	if prot == nil {
		return nil
	}
	if prot.DefaultState != delegationprotection.Disabled {
		return invalidf("protection default_state must be disabled, got %q", prot.DefaultState)
	}
	for _, r := range prot.Rules {
		if r.Operation != "send.text" || r.MessageKind != "msg.text" {
			return invalidf("protection tuple %s/%s is outside the first-deployment profile (only send.text/msg.text)", r.Operation, r.MessageKind)
		}
		switch r.State {
		case delegationprotection.Disabled, delegationprotection.Observe, delegationprotection.RequiredFresh:
		default:
			return invalidf("protection tuple %s/%s state %q is not allowed (disabled, observe or required-fresh only)", r.Operation, r.MessageKind, r.State)
		}
	}
	return nil
}

func resolveContainedRule(p *delegationpolicy.Policy, prot *delegationprotection.Change, explicit string) (string, error) {
	if explicit != "" {
		found := false
		for i := range p.Rules {
			if p.Rules[i].RuleID == explicit {
				found = true
				break
			}
		}
		if !found {
			return "", invalidf("contained rule %q is not in the policy", explicit)
		}
		return explicit, nil
	}
	candidates := map[string]bool{}
	first := true
	if prot != nil {
		for _, pr := range prot.Rules {
			if pr.State == delegationprotection.Disabled {
				continue
			}
			matched := map[string]bool{}
			for i := range p.Rules {
				if tupleMatches(&p.Rules[i], pr) {
					matched[p.Rules[i].RuleID] = true
				}
			}
			if len(matched) == 0 {
				return "", invalidf("non-disabled tuple %s/%s %s->%s does not match any policy rule", pr.Operation, pr.MessageKind, pr.RepresentedAgent, pr.DestinationAgent)
			}
			if first {
				for id := range matched {
					candidates[id] = true
				}
				first = false
			} else {
				for id := range candidates {
					if !matched[id] {
						delete(candidates, id)
					}
				}
			}
		}
	}
	if len(candidates) == 0 {
		// No non-disabled tuple: if a single enabled rule exists, that is the
		// contained rule; otherwise no rule may be enabled.
		var enabled []string
		for i := range p.Rules {
			if p.Rules[i].Enabled {
				enabled = append(enabled, p.Rules[i].RuleID)
			}
		}
		if len(enabled) == 1 {
			return enabled[0], nil
		}
		if len(enabled) > 1 {
			return "", invalidf("contained mode requires no other rule enabled (found %s)", strings.Join(enabled, ", "))
		}
		return "", nil
	}
	if len(candidates) != 1 {
		return "", invalidf("non-disabled tuples do not match one contained rule")
	}
	for id := range candidates {
		return id, nil
	}
	return "", nil
}

// CheckWithOptions evaluates the mode-independent and mode-dependent role
// predicates of design sections 3.1, 3.2, 7.2 and 9.2.
func CheckWithOptions(p *delegationpolicy.Policy, r *roster.Roster, opts CheckOptions) error {
	if err := CheckPolicy(p, r); err != nil {
		return err
	}
	if err := checkProtectionShape(opts.Protection); err != nil {
		return err
	}
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = "normal"
	}
	roles := normalizeRoles(opts.Roles)
	prot := opts.Protection
	if prot == nil {
		prot = &delegationprotection.Change{DefaultState: delegationprotection.Disabled}
	}

	switch mode {
	case "normal":
		for _, pr := range prot.Rules {
			if pr.State == delegationprotection.Disabled {
				continue
			}
			if !opts.Switches.Protection {
				return invalidf("non-disabled tuple %s/%s %s->%s requires protection_enabled in normal mode",
					pr.Operation, pr.MessageKind, pr.RepresentedAgent, pr.DestinationAgent)
			}
			matched := false
			for i := range p.Rules {
				rule := &p.Rules[i]
				if !rule.Enabled || !tupleMatches(rule, pr) {
					continue
				}
				if hasRole(roles, "R") && rule.AudienceNode == opts.NodeID {
					matched = true
				}
				if hasRole(roles, "I") && rule.Issuer == opts.NodeID {
					matched = true
				}
			}
			if !matched {
				return invalidf("non-disabled tuple %s/%s %s->%s does not match an enabled rule where node %q is audience (R) or issuer (I)",
					pr.Operation, pr.MessageKind, pr.RepresentedAgent, pr.DestinationAgent, opts.NodeID)
			}
			if pr.State == delegationprotection.RequiredFresh {
				if hasRole(roles, "R") && (!opts.Switches.DelegationReceiver || !opts.Switches.DelegationClock) {
					return invalidf("required-fresh tuples on receiver node %q require delegation_receiver_enabled and delegation_clock_enabled", opts.NodeID)
				}
				if hasRole(roles, "I") && (!opts.Switches.DelegationIssuer || !opts.Switches.DelegationStatus) {
					return invalidf("required-fresh tuples on issuer node %q require delegation_issuer_enabled and delegation_status_enabled", opts.NodeID)
				}
			}
		}
		if opts.DataDir != "" || len(opts.NodeKey) == ed25519.PrivateKeySize {
			if err := checkLocalKeys(p, opts); err != nil {
				return err
			}
		}
	case "contained", "released":
		containedID, err := resolveContainedRule(p, prot, opts.ContainedRuleID)
		if err != nil {
			return err
		}
		for i := range p.Rules {
			rule := &p.Rules[i]
			if rule.Enabled && rule.RuleID != containedID {
				return invalidf("rule %q must be disabled in %s mode (only contained rule %q may remain enabled)", rule.RuleID, mode, containedID)
			}
		}
		for _, pr := range prot.Rules {
			if pr.State == delegationprotection.Disabled {
				continue
			}
			var found *delegationpolicy.Rule
			for i := range p.Rules {
				if p.Rules[i].RuleID == containedID {
					if tupleMatches(&p.Rules[i], pr) {
						found = &p.Rules[i]
					}
					break
				}
			}
			if containedID == "" || found == nil {
				return invalidf("non-disabled tuple %s/%s %s->%s does not match contained rule %q",
					pr.Operation, pr.MessageKind, pr.RepresentedAgent, pr.DestinationAgent, containedID)
			}
		}
		if mode == "released" && !allDisabled(prot) {
			return invalidf("released mode requires an all-disabled protection head")
		}
		if hasRole(roles, "R") {
			if opts.Switches.DelegationReceiver || !opts.Switches.Protection || !opts.Switches.DelegationPolicy || !opts.Switches.DelegationClock {
				return invalidf("%s receiver node %q requires delegation_receiver_enabled false and protection_enabled, delegation_policy_enabled and delegation_clock_enabled true", mode, opts.NodeID)
			}
		}
		if hasRole(roles, "I") {
			if opts.Switches.DelegationIssuer || opts.Switches.DelegationStatus {
				return invalidf("%s issuer node %q requires delegation_issuer_enabled and delegation_status_enabled false", mode, opts.NodeID)
			}
		}
	case "retired":
		if opts.Switches.Any() && opts.Warn != nil {
			opts.Warn("retired_switches_set")
		}
	default:
		return invalidf("unknown lifecycle mode %q", opts.Mode)
	}
	return nil
}

// Check is the exported role-predicate entry point. It accepts the common
// concrete forms (policy, roster, *delegationprotection.Change or nil, node id,
// []string roles, string mode) and optionally a CheckOptions or *CheckOptions
// as an extra argument carrying switches, local key context and contained rule.
func Check(p *delegationpolicy.Policy, r *roster.Roster, protection any, node any, roles any, mode any, extra ...any) error {
	opts := CheckOptions{
		NodeID: anyString(node),
		Roles:  anyStrings(roles),
		Mode:   anyString(mode),
	}
	switch v := protection.(type) {
	case nil:
	case *delegationprotection.Change:
		opts.Protection = v
	case delegationprotection.Change:
		cp := v
		opts.Protection = &cp
	default:
		return invalidf("unsupported protection argument")
	}
	// A node struct may carry switches, data directory and contained rule.
	extractNodeFields(node, &opts)
	for _, e := range extra {
		switch v := e.(type) {
		case CheckOptions:
			mergeOptions(&opts, v)
		case *CheckOptions:
			if v != nil {
				mergeOptions(&opts, *v)
			}
		case Switches:
			opts.Switches = v
		case string:
			if v != "" {
				opts.DataDir = v
			}
		default:
			if e != nil {
				rv := reflect.ValueOf(e)
				for rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface {
					if rv.IsNil() {
						break
					}
					rv = rv.Elem()
				}
				if rv.IsValid() && rv.Type().ConvertibleTo(reflect.TypeOf(Switches{})) {
					opts.Switches = rv.Convert(reflect.TypeOf(Switches{})).Interface().(Switches)
				}
			}
		}
	}
	return CheckWithOptions(p, r, opts)
}

func mergeOptions(dst *CheckOptions, src CheckOptions) {
	if src.Mode != "" {
		dst.Mode = src.Mode
	}
	if src.NodeID != "" {
		dst.NodeID = src.NodeID
	}
	if len(src.Roles) > 0 {
		dst.Roles = src.Roles
	}
	if src.Protection != nil {
		dst.Protection = src.Protection
	}
	if src.Switches.Any() {
		dst.Switches = src.Switches
	}
	if src.ContainedRuleID != "" {
		dst.ContainedRuleID = src.ContainedRuleID
	}
	if src.DataDir != "" {
		dst.DataDir = src.DataDir
	}
	if len(src.NodeKey) == ed25519.PrivateKeySize {
		dst.NodeKey = src.NodeKey
	}
	if src.RequireLocalKeys {
		dst.RequireLocalKeys = true
	}
	if src.StatusRuleID != "" {
		dst.StatusRuleID = src.StatusRuleID
	}
	if src.IssuerRuleID != "" {
		dst.IssuerRuleID = src.IssuerRuleID
	}
	if src.ProposedLocalKey != nil {
		dst.ProposedLocalKey = src.ProposedLocalKey
	}
	if src.Warn != nil {
		dst.Warn = src.Warn
	}
}

func anyString(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	rv := reflect.ValueOf(v)
	for rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface {
		if rv.IsNil() {
			return ""
		}
		rv = rv.Elem()
	}
	if rv.Kind() == reflect.String {
		return rv.String()
	}
	if rv.Kind() == reflect.Struct {
		for _, name := range []string{"NodeID", "ID", "Node", "ReceiverNode"} {
			f := rv.FieldByName(name)
			if f.IsValid() && f.Kind() == reflect.String {
				return f.String()
			}
		}
	}
	return ""
}

func anyStrings(v any) []string {
	if v == nil {
		return nil
	}
	if list, ok := v.([]string); ok {
		return append([]string(nil), list...)
	}
	rv := reflect.ValueOf(v)
	for rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface {
		if rv.IsNil() {
			return nil
		}
		rv = rv.Elem()
	}
	switch rv.Kind() {
	case reflect.String:
		if s := rv.String(); s != "" {
			return []string{s}
		}
	case reflect.Slice, reflect.Array:
		out := make([]string, 0, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			elem := rv.Index(i)
			for elem.Kind() == reflect.Pointer || elem.Kind() == reflect.Interface {
				if elem.IsNil() {
					break
				}
				elem = elem.Elem()
			}
			if elem.IsValid() && elem.Kind() == reflect.String {
				out = append(out, elem.String())
			}
		}
		return out
	}
	return nil
}

func extractNodeFields(v any, opts *CheckOptions) {
	if v == nil {
		return
	}
	rv := reflect.ValueOf(v)
	for rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface {
		if rv.IsNil() {
			return
		}
		rv = rv.Elem()
	}
	if rv.Kind() != reflect.Struct {
		return
	}
	if f := rv.FieldByName("DataDir"); f.IsValid() && f.Kind() == reflect.String && f.String() != "" {
		opts.DataDir = f.String()
	}
	if f := rv.FieldByName("ContainedRuleID"); f.IsValid() && f.Kind() == reflect.String && f.String() != "" {
		opts.ContainedRuleID = f.String()
	}
	if f := rv.FieldByName("Switches"); f.IsValid() && f.Type().ConvertibleTo(reflect.TypeOf(Switches{})) {
		opts.Switches = f.Convert(reflect.TypeOf(Switches{})).Interface().(Switches)
	}
	if f := rv.FieldByName("NodeKey"); f.IsValid() && f.Type() == reflect.TypeOf(ed25519.PrivateKey(nil)) {
		if k, ok := f.Interface().(ed25519.PrivateKey); ok {
			opts.NodeKey = k
		}
	}
}

type localKey struct {
	label   string
	purpose string
	fp      string
	signKey string
	priv    ed25519.PrivateKey
}

func loadLocal(path string) (ed25519.PrivateKey, error) {
	priv, err := identity.LoadEd25519(path)
	if err != nil {
		return nil, err
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("not an ed25519 key")
	}
	return priv, nil
}

func readPub(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := strings.TrimSpace(string(raw))
	pub, err := identity.ParseSignKey(s)
	if err != nil {
		return nil, err
	}
	return pub, nil
}

// CheckLocalKeys evaluates the section 7.2 local key separation and local
// issuer/status policy binding in normal mode, including an optional proposed
// key that has not been published yet.
func CheckLocalKeys(p *delegationpolicy.Policy, opts CheckOptions) error {
	if p == nil {
		return invalidf("a policy is required for local key validation")
	}
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = "normal"
	}
	if mode != "normal" {
		return nil
	}
	return checkLocalKeys(p, opts)
}

func proposalLocalKey(proposal *LocalKeyProposal) (localKey, error) {
	if proposal == nil {
		return localKey{}, nil
	}
	if len(proposal.PrivateKey) != ed25519.PrivateKeySize {
		return localKey{}, invalidf("proposed local key is not an ed25519 private key")
	}
	pub := proposal.PrivateKey.Public().(ed25519.PublicKey)
	k := localKey{fp: identity.Fingerprint(pub), signKey: identity.SignKeyString(pub)}
	switch proposal.Purpose {
	case "policy":
		if proposal.Stage {
			return localKey{}, invalidf("policy keys cannot be staged")
		}
		k.label, k.purpose, k.priv = "policy key", "policy", proposal.PrivateKey
	case "issuer":
		if proposal.Stage {
			k.label, k.purpose = "staged issuer key", "issuer"
		} else {
			k.label, k.purpose, k.priv = "issuer key", "issuer", proposal.PrivateKey
		}
	case "status":
		if proposal.Stage {
			return localKey{}, invalidf("status keys cannot be staged")
		}
		k.label, k.purpose, k.priv = "status key", "status", proposal.PrivateKey
	case "caller":
		if proposal.Stage {
			k.label, k.purpose = "staged caller key", "caller"
		} else {
			k.label, k.purpose, k.priv = "caller key", "caller", proposal.PrivateKey
		}
	default:
		return localKey{}, invalidf("unknown proposed local key purpose %q", proposal.Purpose)
	}
	return k, nil
}

func checkLocalKeys(p *delegationpolicy.Policy, opts CheckOptions) error {
	dataDir := opts.DataDir
	if dataDir == "" {
		return nil
	}
	keysDir := filepath.Join(dataDir, "keys")
	var entries []os.DirEntry
	if fi, err := os.Stat(keysDir); err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("%w: local keys: %v", ErrInvalid, err)
		}
	} else if !fi.IsDir() {
		return fmt.Errorf("%w: keys path is not a directory", ErrInvalid)
	} else if entries, err = os.ReadDir(keysDir); err != nil {
		return fmt.Errorf("%w: local keys: %v", ErrInvalid, err)
	}
	var nodeFP string
	if len(opts.NodeKey) == ed25519.PrivateKeySize {
		nodeFP = identity.Fingerprint(opts.NodeKey.Public().(ed25519.PublicKey))
	} else if raw, err := loadLocal(filepath.Join(keysDir, "node.ed25519")); err == nil {
		nodeFP = identity.Fingerprint(raw.Public().(ed25519.PublicKey))
	}
	var all []localKey
	if nodeFP != "" {
		all = append(all, localKey{label: "node key", purpose: "node", fp: nodeFP})
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		path := filepath.Join(keysDir, name)
		switch {
		case strings.HasPrefix(name, "agent-") && strings.HasSuffix(name, ".ed25519"):
			priv, err := loadLocal(path)
			if err != nil {
				return fmt.Errorf("%w: local agent key %s: %v", ErrInvalid, name, err)
			}
			pub := priv.Public().(ed25519.PublicKey)
			all = append(all, localKey{label: "agent key " + name, purpose: "agent", fp: identity.Fingerprint(pub), signKey: identity.SignKeyString(pub), priv: priv})
		case name == "delegation-issuer.ed25519":
			priv, err := loadLocal(path)
			if err != nil {
				return fmt.Errorf("%w: local issuer key: %v", ErrInvalid, err)
			}
			pub := priv.Public().(ed25519.PublicKey)
			all = append(all, localKey{label: "issuer key", purpose: "issuer", fp: identity.Fingerprint(pub), signKey: identity.SignKeyString(pub), priv: priv})
		case name == "delegation-status.ed25519":
			priv, err := loadLocal(path)
			if err != nil {
				return fmt.Errorf("%w: local status key: %v", ErrInvalid, err)
			}
			pub := priv.Public().(ed25519.PublicKey)
			all = append(all, localKey{label: "status key", purpose: "status", fp: identity.Fingerprint(pub), signKey: identity.SignKeyString(pub), priv: priv})
		case strings.HasPrefix(name, "delegation-caller-") && strings.HasSuffix(name, ".ed25519") && !strings.HasSuffix(name, ".next.ed25519"):
			priv, err := loadLocal(path)
			if err != nil {
				return fmt.Errorf("%w: local caller key %s: %v", ErrInvalid, name, err)
			}
			pub := priv.Public().(ed25519.PublicKey)
			all = append(all, localKey{label: "caller key " + name, purpose: "caller", fp: identity.Fingerprint(pub), signKey: identity.SignKeyString(pub), priv: priv})
		case name == "delegation-issuer.next.pub":
			pub, err := readPub(path)
			if err != nil {
				return fmt.Errorf("%w: staged issuer public key: %v", ErrInvalid, err)
			}
			all = append(all, localKey{label: "staged issuer key", purpose: "issuer", fp: identity.Fingerprint(pub), signKey: identity.SignKeyString(pub)})
		case strings.HasPrefix(name, "delegation-caller-") && strings.HasSuffix(name, ".next.pub"):
			pub, err := readPub(path)
			if err != nil {
				return fmt.Errorf("%w: staged caller public key %s: %v", ErrInvalid, name, err)
			}
			all = append(all, localKey{label: "staged caller key " + name, purpose: "caller", fp: identity.Fingerprint(pub), signKey: identity.SignKeyString(pub)})
		}
	}
	if opts.ProposedLocalKey != nil {
		proposed, err := proposalLocalKey(opts.ProposedLocalKey)
		if err != nil {
			return err
		}
		all = append(all, proposed)
	}
	// Key separation on the node: issuer, status and caller files must differ
	// from the node key, agent keys and each other. Only the exact staged
	// caller suffix .next.ed25519 is excluded from active caller detection;
	// agent names may legitimately contain ".next." elsewhere.
	for i := range all {
		for j := i + 1; j < len(all); j++ {
			a, b := all[i], all[j]
			if a.fp != b.fp {
				continue
			}
			// Section 7.2 requires local issuer, status and caller files to
			// differ from the node key, agent keys and each other. Duplicate
			// active caller keys across agents and identical active/staged
			// issuer keys are not exempt.
			return invalidf("local %s and %s reuse the same key (%s)", a.label, b.label, a.fp)
		}
	}
	// Local issuer/status rule binding, evaluated for the node's enabled
	// issuer/status rule when local files are present.
	var issuerRule *delegationpolicy.Rule
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Enabled && r.Issuer == opts.NodeID && r.StatusNode == opts.NodeID {
			if issuerRule != nil {
				return invalidf("multiple enabled issuer/status rules for node %q", opts.NodeID)
			}
			issuerRule = r
		}
	}
	if issuerRule == nil {
		return nil
	}
	issuerActiveKey := ""
	stagedIssuerSet := false
	stagedIssuerKey := ""
	statusSet := false
	statusFP := ""
	for _, k := range all {
		switch k.label {
		case "issuer key":
			issuerActiveKey = k.signKey
		case "staged issuer key":
			stagedIssuerSet = true
			stagedIssuerKey = k.signKey
		case "status key":
			statusSet = true
			statusFP = k.fp
		}
	}
	if statusSet {
		pub, err := identity.ParseSignKey(issuerRule.StatusKey)
		if err != nil || identity.Fingerprint(pub) != statusFP {
			return invalidf("local status key does not match rule %q status_key", issuerRule.RuleID)
		}
	} else if opts.RequireLocalKeys {
		return invalidf("local status key is missing for rule %q", issuerRule.RuleID)
	}
	if issuerActiveKey != "" {
		ok := issuerRule.IssuerKey == issuerActiveKey
		if !ok && stagedIssuerSet {
			ok = issuerRule.IssuerKey == stagedIssuerKey
		}
		if !ok {
			return invalidf("rule %q issuer_key does not match the active issuer key or staged .next.pub", issuerRule.RuleID)
		}
	} else if stagedIssuerSet {
		if issuerRule.IssuerKey != stagedIssuerKey {
			return invalidf("rule %q issuer_key does not match staged issuer .next.pub", issuerRule.RuleID)
		}
	} else if opts.RequireLocalKeys {
		return invalidf("local issuer key is missing for rule %q", issuerRule.RuleID)
	}
	return nil
}
