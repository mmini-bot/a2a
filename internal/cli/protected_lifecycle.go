package cli

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationcaller"
	"github.com/mmini-bot/a2a/internal/delegationfirstprofile"
	"github.com/mmini-bot/a2a/internal/delegationissuer"
	"github.com/mmini-bot/a2a/internal/delegationlifecycle"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationrecovery"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
)

// protectedLifecycleHooks lets tests inject later-slice P6/outstanding hooks.
var protectedLifecycleHooks delegationrecovery.P6Hooks

func runProtectedContain(args []string, stdout, stderr io.Writer) error {
	fs := protectedFS("contain", stderr)
	rule := fs.String("rule", "", "contained rule id (required with --rule)")
	release := fs.Bool("release", false, "release existing containment (requires --reason)")
	reason := fs.String("reason", "", "administrative reason code")
	defDir := os.Getenv("A2A_DATA_DIR")
	if defDir == "" {
		defDir = config.Current()
	}
	dd := fs.String("data-dir", defDir, "data directory")
	js := fs.Bool("json", false, "JSON output")
	if err := protectedParse(fs, args); err != nil {
		return err
	}
	if *dd == "" {
		return usageErr("--data-dir is required")
	}
	if *reason == "" || !isReasonCode(*reason) {
		return usageErr("--reason must match [a-z0-9_]{1,64}")
	}
	if *release {
		if *rule != "" {
			return usageErr("--rule cannot be combined with --release")
		}
	} else if *rule == "" {
		return usageErr("--rule RULE_ID is required (or pass --release)")
	}
	releaseLock, err := protectedAcquireDaemonLock(*dd, "protected contain")
	if err != nil {
		return withCode(ExitRejected, err)
	}
	defer releaseLock()
	cfg, keys, policyPub, err := protectedLifecycleNode(*dd)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	opts := delegationlifecycle.Options{
		DataDir: *dd, NodeID: cfg.NodeID, NodeKey: keys.Sign, PolicyPublicKey: policyPub,
		Config: cfg, Reason: *reason, RuleID: *rule, Hooks: protectedLifecycleHooks,
		Warn: func(w string) { fmt.Fprintf(stderr, "warning: %s\n", w) },
	}
	var res *delegationlifecycle.Result
	if *release {
		res, err = delegationlifecycle.Release(opts)
	} else {
		res, err = delegationlifecycle.Contain(opts)
	}
	if err != nil {
		return withCode(ExitRejected, err)
	}
	return printLifecycleResult(stdout, *js, res, *reason)
}

func runProtectedRetire(args []string, stdout, stderr io.Writer) error {
	fs := protectedFS("retire", stderr)
	reason := fs.String("reason", "", "administrative reason code")
	defDir := os.Getenv("A2A_DATA_DIR")
	if defDir == "" {
		defDir = config.Current()
	}
	dd := fs.String("data-dir", defDir, "data directory")
	js := fs.Bool("json", false, "JSON output")
	if err := protectedParse(fs, args); err != nil {
		return err
	}
	if *dd == "" {
		return usageErr("--data-dir is required")
	}
	if *reason == "" || !isReasonCode(*reason) {
		return usageErr("--reason must match [a-z0-9_]{1,64}")
	}
	releaseLock, err := protectedAcquireDaemonLock(*dd, "protected retire")
	if err != nil {
		return withCode(ExitRejected, err)
	}
	defer releaseLock()
	cfg, keys, policyPub, err := protectedLifecycleNode(*dd)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	res, err := delegationlifecycle.Retire(delegationlifecycle.Options{
		DataDir: *dd, NodeID: cfg.NodeID, NodeKey: keys.Sign, PolicyPublicKey: policyPub,
		Config: cfg, Reason: *reason, Hooks: protectedLifecycleHooks,
		Warn: func(w string) { fmt.Fprintf(stderr, "warning: %s\n", w) },
	})
	if err != nil {
		return withCode(ExitRejected, err)
	}
	return printLifecycleResult(stdout, *js, res, *reason)
}

func printLifecycleResult(stdout io.Writer, js bool, res *delegationlifecycle.Result, reason string) error {
	if js {
		out := struct {
			Mode        string `json:"mode"`
			EntryKind   string `json:"entry_kind,omitempty"`
			EntryDigest string `json:"entry_digest,omitempty"`
			Reason      string `json:"reason"`
		}{res.Mode, res.EntryKind, res.EntryDigest, reason}
		return printJSON(stdout, out)
	}
	fmt.Fprintf(stdout, "mode: %s\n", res.Mode)
	if res.EntryKind != "" {
		fmt.Fprintf(stdout, "entry: %s %s\n", res.EntryKind, res.EntryDigest)
	}
	return nil
}

func protectedLifecycleNode(dataDir string) (*config.Config, *identity.Keys, ed25519.PublicKey, error) {
	cfg, err := config.Load(dataDir)
	if err != nil {
		return nil, nil, nil, err
	}
	keys, err := identity.Load(dataDir)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("keys: %w", err)
	}
	policyPub, err := cfg.PolicyPublicKey()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: config delegation_policy_key: %v", delegationprovisioning.ErrPolicyKeyChanged, err)
	}
	return cfg, keys, policyPub, nil
}

func isReasonCode(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

// protectedModeForDataDir derives the lifecycle mode for an offline command.
// A nil manifest is still routed through DeriveMode so surviving protected
// artifacts or enabled switches refuse as storage_integrity_failure instead
// of being treated as unprovisioned.
func protectedModeForDataDir(dataDir string) (delegationprovisioning.Mode, error) {
	cfg, err := config.Load(dataDir)
	if err != nil {
		return "", err
	}
	keys, err := identity.Load(dataDir)
	if err != nil {
		return "", fmt.Errorf("keys: %w", err)
	}
	m, err := delegationprovisioning.Open(dataDir, cfg.NodeID, keys.Sign)
	if err != nil {
		return "", err
	}
	return delegationprovisioning.DeriveMode(m, dataDir, delegationprovisioning.SwitchesFromConfig(cfg))
}

// protectedKeygenInspectMode derives the lifecycle mode read-only for keygen
// preflight. It neither creates the daemon lock nor repairs manifest storage.
func protectedKeygenInspectMode(dataDir string) (delegationprovisioning.Mode, error) {
	cfg, err := config.Load(dataDir)
	if err != nil {
		return "", err
	}
	keys, err := identity.Load(dataDir)
	if err != nil {
		return "", fmt.Errorf("keys: %w", err)
	}
	return delegationprovisioning.InspectMode(dataDir, cfg.NodeID, keys.Sign, delegationprovisioning.SwitchesFromConfig(cfg))
}

// protectedKeygenValidateLocal validates a proposed key together with the
// existing local key set against section 7.2 separation and the installed
// policy binding. The caller holds run/daemon.lock and has not published any
// key files yet. Policy store access is inspect-only: validation never
// advances a lagging checkpoint or modifies any persistent state.
func protectedKeygenValidateLocal(nodeDir, purpose string, stage bool, priv ed25519.PrivateKey) error {
	cfg, keys, policyPub, err := protectedLifecycleNode(nodeDir)
	if err != nil {
		return err
	}
	insp, err := delegationpolicy.Inspect(
		filepath.Join(nodeDir, "state", "delegation-policy"),
		filepath.Join(nodeDir, "protected", "delegation-policy.head"),
		keys.Sign, policyPub)
	if err != nil {
		return fmt.Errorf("%w: policy store: %w", delegationprovisioning.ErrInconsistent, err)
	}
	policy := insp.Head
	if policy == nil {
		return fmt.Errorf("%w: installed policy head is missing", delegationprovisioning.ErrInconsistent)
	}
	if err := delegationfirstprofile.CheckLocalKeys(policy, delegationfirstprofile.CheckOptions{
		Mode: "normal", NodeID: cfg.NodeID, DataDir: nodeDir, NodeKey: keys.Sign,
		StatusRuleID: cfg.DelegationStatusRuleID, IssuerRuleID: cfg.DelegationIssuerRuleID,
		ProposedLocalKey: &delegationfirstprofile.LocalKeyProposal{
			Purpose: purpose, Stage: stage, PrivateKey: priv,
		},
	}); err != nil {
		return fmt.Errorf("%w: %w", delegationprovisioning.ErrProfileViolation, err)
	}
	return nil
}

// isKeygenNodeKeysDir reports whether dir identifies nodeDir/keys. Existing
// directories are compared by file identity so a case variant or alias on a
// case-insensitive filesystem cannot bypass local validation; non-existing
// paths fall back to a normalized absolute comparison.
func isKeygenNodeKeysDir(nodeDir, dir string) (bool, error) {
	keysDir := filepath.Join(nodeDir, "keys")
	dirInfo, dirErr := os.Stat(dir)
	keysInfo, keysErr := os.Stat(keysDir)
	if dirErr == nil && keysErr == nil {
		return os.SameFile(keysInfo, dirInfo), nil
	}
	if dirErr != nil && !os.IsNotExist(dirErr) {
		return false, dirErr
	}
	if keysErr != nil && !os.IsNotExist(keysErr) {
		return false, keysErr
	}
	if dirErr == nil || keysErr == nil {
		return false, nil
	}
	norm := func(p string) string {
		abs, err := filepath.Abs(p)
		if err != nil {
			return filepath.Clean(p)
		}
		return filepath.Clean(abs)
	}
	return norm(dir) == norm(keysDir), nil
}

// resolveKeygenDestination resolves symlinks in the keygen destination,
// including the longest existing prefix when the directory does not exist yet.
func resolveKeygenDestination(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved, nil
	} else if !os.IsNotExist(err) {
		return "", err
	}
	var tail []string
	cur := abs
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			parts := append([]string{resolved}, tail...)
			return filepath.Join(parts...), nil
		}
		if !os.IsNotExist(err) {
			return "", err
		}
	}
}

// keygenNodeConfigMarkerPresent reports whether dir/config.json is a
// node-specific a2a configuration rather than an unrelated project file that
// happens to share the name. A node configuration carries a valid node_id and
// the random init marker recorded by config.Init.
func keygenNodeConfigMarkerPresent(dir string) (bool, error) {
	path := filepath.Join(dir, "config.json")
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	var probe struct {
		NodeID string `json:"node_id"`
		Marker string `json:"marker"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return false, nil
	}
	return identity.ValidNodeID(probe.NodeID) && strings.TrimSpace(probe.Marker) != "", nil
}

// keygenNodeIdentityFiles are the identity files that mark a directory as a
// node's keys directory when they appear directly inside it.
var keygenNodeIdentityFiles = []string{"node.ed25519", "node.x25519", "node.id", "tls.pem"}

// keygenNodeIdentityFilesPresent reports whether dir itself contains node
// identity files. Errors fail closed instead of being treated as absence.
func keygenNodeIdentityFilesPresent(dir string) (bool, error) {
	for _, name := range keygenNodeIdentityFiles {
		path := filepath.Join(dir, name)
		if _, err := os.Lstat(path); err == nil {
			return true, nil
		} else if !os.IsNotExist(err) {
			return false, err
		}
	}
	return false, nil
}

// keygenNodeMarkerPresent reports whether dir carries persistent markers of an
// initialized node: a provisioning manifest (current or scratch), lifecycle
// lock, node-specific configuration, init marker, identity key files, or
// surviving protected artifacts. Enabled delegation switches are covered
// because they live in the config file, which is itself a marker. Errors fail
// closed instead of being treated as absence.
func keygenNodeMarkerPresent(dir string) (bool, error) {
	markers := []string{
		delegationprovisioning.ManifestPath(dir),
		delegationprovisioning.ManifestNextPath(dir),
		filepath.Join(dir, "run", "daemon.lock"),
		filepath.Join(dir, "a2a.marker"),
	}
	for _, name := range keygenNodeIdentityFiles {
		markers = append(markers, filepath.Join(dir, "keys", name))
	}
	for _, marker := range markers {
		if _, err := os.Lstat(marker); err == nil {
			return true, nil
		} else if !os.IsNotExist(err) {
			return false, err
		}
	}
	hasConfig, err := keygenNodeConfigMarkerPresent(dir)
	if err != nil {
		return false, err
	}
	if hasConfig {
		return true, nil
	}
	for _, path := range []string{filepath.Join(dir, "protected"), filepath.Join(dir, "state", "protection")} {
		if _, err := os.Lstat(path); err == nil {
			if delegationprovisioning.HasProtectedArtifact(dir) {
				return true, nil
			}
		} else if !os.IsNotExist(err) {
			return false, err
		}
	}
	stateDir := filepath.Join(dir, "state")
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "delegation-") && len(name) > len("delegation-") {
			return true, nil
		}
	}
	return false, nil
}

// findKeygenNodeDataDir identifies a node data directory by its persistent
// contents walking up a candidate path. Initialized nodes are recognized even
// before their first daemon start or when the manifest is missing.
func findKeygenNodeDataDir(resolved string) (string, bool, error) {
	cur := filepath.Clean(resolved)
	for {
		found, err := keygenNodeMarkerPresent(cur)
		if err != nil {
			return "", false, err
		}
		if found {
			return cur, true, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", false, nil
		}
		cur = parent
	}
}

func sameKeygenNodeDir(a, b string) (bool, error) {
	aInfo, aErr := os.Stat(a)
	bInfo, bErr := os.Stat(b)
	if aErr == nil && bErr == nil {
		return os.SameFile(aInfo, bInfo), nil
	}
	if aErr != nil && !os.IsNotExist(aErr) {
		return false, aErr
	}
	if bErr != nil && !os.IsNotExist(bErr) {
		return false, bErr
	}
	norm := func(p string) string {
		abs, err := filepath.Abs(p)
		if err != nil {
			return filepath.Clean(p)
		}
		return filepath.Clean(abs)
	}
	return norm(a) == norm(b), nil
}

// keygenSymlinkTargetPaths returns the lexical target path of each symlink hop
// from path, stopping at a non-symlink or missing component. Intermediate
// targets preserve the parent of a symlinked keys directory (for example
// /alias -> node/keys -> /external/keys still exposes node/keys as a candidate).
func keygenSymlinkTargetPaths(path string) ([]string, error) {
	var targets []string
	cur := filepath.Clean(path)
	seen := make(map[string]bool)
	for hops := 0; ; hops++ {
		if hops > 40 {
			return nil, fmt.Errorf("too many symlink levels resolving keygen destination %q", path)
		}
		if seen[cur] {
			return nil, fmt.Errorf("symlink cycle resolving keygen destination %q", path)
		}
		seen[cur] = true
		info, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return targets, nil
			}
			return nil, err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return targets, nil
		}
		target, err := os.Readlink(cur)
		if err != nil {
			return nil, err
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(cur), target)
		}
		target = filepath.Clean(target)
		targets = append(targets, target)
		cur = target
	}
}

// findKeygenNodeDataDirForDestination checks the lexical original path
// ancestry, the symlink-resolved ancestry, and intermediate symlink target
// ancestries for node markers. A symlinked keys directory can move one
// ancestry out of the node while another still identifies it, so no ancestry
// may collapse to "no node" when another identifies an initialized node.
// Distinct discovered node identities refuse as ambiguous. A destination that
// itself contains node identity files but whose owning node cannot be
// established refuses instead of proceeding without lifecycle and local-key
// validation.
func findKeygenNodeDataDirForDestination(original, resolved string) (string, bool, error) {
	candidates := []string{original, resolved}
	targets, err := keygenSymlinkTargetPaths(original)
	if err != nil {
		return "", false, err
	}
	candidates = append(candidates, targets...)
	resTargets, err := keygenSymlinkTargetPaths(resolved)
	if err != nil {
		return "", false, err
	}
	candidates = append(candidates, resTargets...)
	var discovered []string
	for _, candidate := range candidates {
		node, has, err := findKeygenNodeDataDir(candidate)
		if err != nil {
			return "", false, err
		}
		if !has {
			continue
		}
		duplicate := false
		for _, prev := range discovered {
			same, err := sameKeygenNodeDir(prev, node)
			if err != nil {
				return "", false, err
			}
			if same {
				duplicate = true
				break
			}
		}
		if !duplicate {
			discovered = append(discovered, node)
		}
	}
	if len(discovered) > 1 {
		return "", false, fmt.Errorf("conflicting node data directories in keygen destination: %q and %q", discovered[0], discovered[1])
	}
	origIdentity, err := keygenNodeIdentityFilesPresent(original)
	if err != nil {
		return "", false, err
	}
	resIdentity, err := keygenNodeIdentityFilesPresent(resolved)
	if err != nil {
		return "", false, err
	}
	if origIdentity || resIdentity {
		if len(discovered) == 0 {
			return "", false, fmt.Errorf("keygen destination %q contains node identity files but its owning node data directory cannot be established from path ancestry; refusing to proceed without lifecycle and local-key validation", resolved)
		}
		node := discovered[0]
		ownedResolved, err := isKeygenNodeKeysDir(node, resolved)
		if err != nil {
			return "", false, err
		}
		ownedOriginal, err := isKeygenNodeKeysDir(node, original)
		if err != nil {
			return "", false, err
		}
		if !ownedResolved && !ownedOriginal {
			return "", false, fmt.Errorf("keygen destination %q contains node identity files but is not the keys directory of node data directory %q; refusing to proceed without lifecycle and local-key validation", resolved, node)
		}
		return node, true, nil
	}
	if len(discovered) == 1 {
		return discovered[0], true, nil
	}
	return "", false, nil
}

// resolveKeygenNodeDir resolves the keygen destination and discovers its node
// data directory across both the original and resolved path ancestry.
func resolveKeygenNodeDir(dir string) (dirPath, nodeDir string, hasNode bool, err error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", "", false, err
	}
	resolved, err := resolveKeygenDestination(abs)
	if err != nil {
		return "", "", false, err
	}
	node, has, err := findKeygenNodeDataDirForDestination(abs, resolved)
	if err != nil {
		return "", "", false, err
	}
	return resolved, node, has, nil
}

// protectedModeForKeygenDir finds a node data directory by contents for a
// keygen --dir and derives its lifecycle mode.
func protectedModeForKeygenDir(dir string) (delegationprovisioning.Mode, error) {
	_, nodeDir, hasNode, err := resolveKeygenNodeDir(dir)
	if err != nil {
		return "", err
	}
	if !hasNode {
		return delegationprovisioning.ModeUnprovisioned, nil
	}
	return protectedKeygenInspectMode(nodeDir)
}

func refuseProtectedMode(mode delegationprovisioning.Mode, allowed ...delegationprovisioning.Mode) error {
	for _, a := range allowed {
		if mode == a {
			return nil
		}
	}
	if mode == "" || mode == delegationprovisioning.ModeUnprovisioned {
		return nil
	}
	return &delegationprovisioning.ModeRefusal{Mode: mode}
}

func refuseKeygenMode(mode delegationprovisioning.Mode) error {
	switch mode {
	case delegationprovisioning.ModeContained, delegationprovisioning.ModeReleased,
		delegationprovisioning.ModeRetired, delegationprovisioning.ModeProvisioning:
		return &delegationprovisioning.ModeRefusal{Mode: mode}
	}
	return nil
}

func runProtectedIssuer(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a protected issuer activate --reason CODE [--data-dir D] [--json]")
	}
	sub, rest := args[0], args[1:]
	if sub != "activate" {
		return usageErr("unknown protected issuer subcommand %q (only: activate)", sub)
	}
	fs := protectedFS("issuer activate", stderr)
	reason := fs.String("reason", "", "administrative reason code")
	defDir := os.Getenv("A2A_DATA_DIR")
	if defDir == "" {
		defDir = config.Current()
	}
	dd := fs.String("data-dir", defDir, "data directory")
	js := fs.Bool("json", false, "JSON output")
	if err := protectedParse(fs, rest); err != nil {
		return err
	}
	if *dd == "" {
		return usageErr("--data-dir is required")
	}
	if *reason == "" || !isReasonCode(*reason) {
		return usageErr("--reason must match [a-z0-9_]{1,64}")
	}
	releaseLock, err := protectedAcquireDaemonLock(*dd, "protected issuer activate")
	if err != nil {
		return withCode(ExitRejected, err)
	}
	defer releaseLock()
	cfg, keys, policyPub, err := protectedLifecycleNode(*dd)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if err := delegationrecovery.PreflightAdminAudit(*dd, keys.Sign); err != nil {
		return withCode(ExitRejected, err)
	}
	m, err := delegationprovisioning.Open(*dd, cfg.NodeID, keys.Sign)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if m == nil {
		return withCode(ExitRejected, fmt.Errorf("%w: node is not provisioned", delegationprovisioning.ErrInvalid))
	}
	mode, err := delegationprovisioning.DeriveMode(m, *dd, delegationprovisioning.SwitchesFromConfig(cfg))
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if mode != delegationprovisioning.ModeNormal {
		return withCode(ExitRejected, &delegationprovisioning.ModeRefusal{Mode: mode})
	}
	roles, err := delegationprovisioning.RolesOf(m)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	isIssuer := false
	for _, r := range roles {
		if r == delegationprovisioning.RoleIssuer {
			isIssuer = true
		}
	}
	if !isIssuer {
		return withCode(ExitRejected, fmt.Errorf("%w: node does not hold the issuer role", delegationprovisioning.ErrProfileViolation))
	}
	recOpts := delegationrecovery.Options{
		DataDir: *dd, NodeID: cfg.NodeID, NodeKey: keys.Sign, PolicyPublicKey: policyPub,
		StatusRuleID: cfg.DelegationStatusRuleID, IssuerRuleID: cfg.DelegationIssuerRuleID,
		Switches: delegationprovisioning.SwitchesFromConfig(cfg), Hooks: protectedLifecycleHooks,
		Warn: func(w string) { fmt.Fprintf(stderr, "warning: %s\n", w) },
	}
	_, recErr := delegationrecovery.RecoverAdmin(recOpts)
	if recErr != nil {
		if !(errors.Is(recErr, delegationrecovery.ErrAdminOperationIncomplete) && strings.Contains(recErr.Error(), "protected issuer activate")) {
			return withCode(ExitRejected, recErr)
		}
		// The pending issuer rotation is the partial operation this command
		// resumes; Activate below continues it from the recorded bytes.
	} else {
		policy, perr := delegationcaller.LoadInstalledPolicy(*dd, cfg.NodeID, keys.Sign, policyPub)
		if perr != nil {
			return withCode(ExitRejected, perr)
		}
		r, rosterRaw, rerr := protectedLoadNodeRoster(*dd, cfg, cfg.NodeID, keys.Sign)
		if rerr != nil {
			return withCode(ExitRejected, rerr)
		}
		prot, prerr := delegationprovisioning.LoadProtectionHead(*dd, keys.Sign)
		if prerr != nil {
			return withCode(ExitRejected, prerr)
		}
		if err := delegationprovisioning.CheckNode(delegationprovisioning.NodeCheckOptions{
			DataDir: *dd, NodeID: cfg.NodeID, NodeKey: keys.Sign,
			Policy: policy, Roster: r, RosterRaw: rosterRaw, Mode: mode, Roles: roles,
			Protection: prot, Switches: delegationprovisioning.SwitchesFromConfig(cfg),
			ContainedRuleID: delegationprovisioning.ContainedRuleID(m),
			StatusRuleID:    cfg.DelegationStatusRuleID, IssuerRuleID: cfg.DelegationIssuerRuleID,
		}); err != nil {
			return withCode(ExitRejected, err)
		}
	}
	res, err := delegationissuer.Activate(delegationissuer.ActivationOptions{
		DataDir: *dd, NodeID: cfg.NodeID, NodeKey: keys.Sign, PolicyPublicKey: policyPub,
		Reason: *reason, StatusRuleID: cfg.DelegationStatusRuleID, IssuerRuleID: cfg.DelegationIssuerRuleID,
	})
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if _, rerr := delegationrecovery.Run(recOpts); rerr != nil {
		return withCode(ExitRejected, rerr)
	}
	if *js {
		return printJSON(stdout, struct {
			FromFingerprint string `json:"from_fingerprint,omitempty"`
			ToFingerprint   string `json:"to_fingerprint"`
			EventID         string `json:"event_id,omitempty"`
			EventDigest     string `json:"event_digest,omitempty"`
			RetiredOldPath  string `json:"retired_old_path,omitempty"`
			KeyPath         string `json:"key_path"`
			PublicPath      string `json:"public_path"`
			Resumed         bool   `json:"resumed"`
			AlreadyActive   bool   `json:"already_active,omitempty"`
			Reason          string `json:"reason"`
		}{res.FromFingerprint, res.ToFingerprint, res.EventID, res.EventDigest,
			res.RetiredOldPath, res.KeyPath, res.PublicPath, res.Resumed, res.AlreadyActive, *reason})
	}
	fmt.Fprintf(stdout, "from_fingerprint: %s\n", res.FromFingerprint)
	fmt.Fprintf(stdout, "to_fingerprint: %s\n", res.ToFingerprint)
	if res.EventID != "" {
		fmt.Fprintf(stdout, "event_id: %s\n", res.EventID)
		fmt.Fprintf(stdout, "event_digest: %s\n", res.EventDigest)
	}
	if res.RetiredOldPath != "" {
		fmt.Fprintf(stdout, "retired_old_path: %s\n", res.RetiredOldPath)
	}
	fmt.Fprintf(stdout, "key_path: %s\npublic_path: %s\n", res.KeyPath, res.PublicPath)
	if res.Resumed {
		fmt.Fprintln(stdout, "resumed: true")
	}
	if res.AlreadyActive {
		fmt.Fprintln(stdout, "already_active: true")
	}
	return nil
}

// rosterProfileViolationCheck is the offline roster-change hook: after a
// roster install it re-evaluates Check for the node's lifecycle mode and
// publishes a profile_violation warning/audit event when it fails.
func rosterProfileViolationCheck(dataDir string, cfg *config.Config, rs *roster.Store, stdout io.Writer) {
	fail := func(stage string, err error) {
		if stdout != nil {
			fmt.Fprintf(stdout, "profile_check_failed: %s: %v\n", stage, err)
		}
	}
	if cfg == nil || rs == nil {
		return
	}
	keys, err := identity.Load(dataDir)
	if err != nil {
		fail("keys", err)
		return
	}
	m, err := delegationprovisioning.Open(dataDir, cfg.NodeID, keys.Sign)
	if err != nil || m == nil {
		if err != nil {
			fail("manifest", err)
		}
		return
	}
	switches := delegationprovisioning.SwitchesFromConfig(cfg)
	mode, err := delegationprovisioning.DeriveMode(m, dataDir, switches)
	if err != nil || (mode != delegationprovisioning.ModeNormal && mode != delegationprovisioning.ModeContained && mode != delegationprovisioning.ModeReleased) {
		if err != nil {
			fail("mode", err)
		}
		return
	}
	policyPub, err := cfg.PolicyPublicKey()
	if err != nil {
		fail("policy_key", err)
		return
	}
	ps, err := delegationpolicy.OpenStore(
		filepath.Join(dataDir, "state", "delegation-policy"),
		filepath.Join(dataDir, "protected", "delegation-policy.head"), keys.Sign, policyPub)
	if err != nil {
		fail("policy_store", err)
		return
	}
	ps.SetNodeID(cfg.NodeID)
	policy, err := ps.VerifiedHead()
	_ = ps.Close()
	if err != nil || policy == nil {
		if err != nil {
			fail("policy_head", err)
		}
		return
	}
	roles, err := delegationprovisioning.RolesOf(m)
	if err != nil {
		fail("roles", err)
		return
	}
	r, raw := rs.Current()
	if r == nil || len(raw) == 0 {
		fail("roster", fmt.Errorf("no roster installed"))
		return
	}
	prot, err := delegationprovisioning.LoadProtectionHead(dataDir, keys.Sign)
	if err != nil {
		fail("protection", err)
		return
	}
	var pinnedRaw []byte
	if policy.RosterSeq > 0 {
		if b, gerr := rs.RenewalHistoryRaw(uint64(policy.RosterSeq)); gerr == nil {
			pinnedRaw = b
		}
	}
	checkErr := delegationfirstprofile.CheckRosterPinsWithStore(policy, raw, r, rs)
	if checkErr == nil {
		checkErr = delegationprovisioning.CheckNode(delegationprovisioning.NodeCheckOptions{
			DataDir: dataDir, NodeID: cfg.NodeID, NodeKey: keys.Sign,
			Policy: policy, Roster: r, RosterRaw: raw, PinnedRosterRaw: pinnedRaw,
			Mode: mode, Roles: roles,
			Protection: prot, Switches: switches,
			ContainedRuleID: delegationprovisioning.ContainedRuleID(m),
			StatusRuleID:    cfg.DelegationStatusRuleID, IssuerRuleID: cfg.DelegationIssuerRuleID,
		})
	}
	if checkErr == nil {
		if stdout != nil {
			fmt.Fprintf(stdout, "profile_check_ok: %s\n", mode)
		}
		return
	}
	if stdout != nil {
		fmt.Fprintf(stdout, "profile_violation: %v\n", checkErr)
	}
	digest, derr := roster.Hash(raw)
	if derr != nil {
		fail("roster_hash", derr)
		return
	}
	ev, eerr := delegationadminaudit.NewIntegrityFailureEvent(cfg.NodeID, keys.KeyID(), "protected-delegation",
		"profile_violation", digest, ids.Now(), "profile_violation\n"+digest)
	if eerr != nil {
		fail("audit_event", eerr)
		return
	}
	stream, serr := delegationadminaudit.Open(
		filepath.Join(dataDir, "state", "delegation-admin-audit"),
		filepath.Join(dataDir, "protected", "delegation-admin-audit.head"), keys.Sign)
	if serr != nil {
		fail("audit_open", serr)
		return
	}
	if _, _, lerr := stream.LookupDigest(ev.EventID); lerr == nil {
		if _, aerr := stream.Append(*ev); aerr != nil {
			fail("audit_append", aerr)
		}
	} else {
		fail("audit_lookup", lerr)
	}
	if cerr := stream.Close(); cerr != nil {
		fail("audit_close", cerr)
	}
}
