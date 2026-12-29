package cli

// Offline Stage 4.1 operator tooling (design section 13, slice 1):
// key generation, unsigned policy candidate canonicalization, policy signing
// with approval coverage, policy verification, and caller scope digests.
// Nothing here touches a running node or changes runtime behaviour.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationcaller"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationfirstprofile"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/secretfile"
)

func runProtected(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a protected keygen | policy candidate|sign|verify|install | rule scope-digest | caller request|approve|activate | protection apply | admission attest --in F --reason CODE | init | recover --admin | contain | retire | issuer activate | probe --rule RULE_ID | check --offline|--live | summary ...")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "keygen":
		return runProtectedKeygen(rest, stdout, stderr)
	case "policy":
		return runProtectedPolicy(rest, stdout, stderr)
	case "rule":
		return runProtectedRule(rest, stdout, stderr)
	case "caller":
		return runProtectedCaller(rest, stdout, stderr)
	case "init":
		return runProtectedInit(rest, stdout, stderr)
	case "recover":
		return runProtectedRecover(rest, stdout, stderr)
	case "contain":
		return runProtectedContain(rest, stdout, stderr)
	case "retire":
		return runProtectedRetire(rest, stdout, stderr)
	case "issuer":
		return runProtectedIssuer(rest, stdout, stderr)
	case "probe":
		return runProtectedProbe(rest, stdout, stderr)
	case "check":
		return runProtectedCheck(rest, stdout, stderr)
	case "summary":
		return runProtectedSummary(rest, stdout, stderr)
	case "protection":
		return runProtectedProtection(rest, stdout, stderr)
	case "admission":
		return runProtectedAdmission(rest, stdout, stderr)
	default:
		return usageErr("unknown protected subcommand %q (only: keygen, policy, rule, caller, protection, admission, init, recover, contain, retire, issuer, probe, check, summary)", sub)
	}
}

func protectedFS(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("a2a protected "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

var protectedCreateFileExclusive = func(path string, data []byte, perm os.FileMode) (fsutil.Durability, error) {
	return secretfile.CreateExclusive(path, data, perm, secretfile.Key)
}

// protectedLink publishes a file by hard link so an existing path is never
// replaced; the caller owns the source and any path it linked itself.
var protectedLink = os.Link

func protectedParse(fs *flag.FlagSet, args []string) error {
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageErr("unexpected positional argument %q", pos[0])
	}
	return nil
}

func runProtectedInit(args []string, stdout, stderr io.Writer) error {
	fs := protectedFS("init", stderr)
	rolesArg := fs.String("roles", "", "comma-separated roles: sender, issuer, receiver")
	expect := fs.String("expect-policy-kid", "", "required expected policy-key fingerprint recorded in begin")
	policyPath := fs.String("policy", "", "required signed policy document")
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
	if *rolesArg == "" {
		return usageErr("--roles is required")
	}
	if strings.TrimSpace(*expect) == "" {
		return usageErr("--expect-policy-kid is required for initial provisioning")
	}
	if *policyPath == "" {
		return usageErr("--policy is required")
	}
	policyRaw, err := os.ReadFile(*policyPath)
	if err != nil {
		return err
	}
	roles, err := delegationprovisioning.ParseRoleList(*rolesArg)
	if err != nil {
		return withCode(ExitUsage, err)
	}
	if err := delegationclock.CheckOSClockReader(); err != nil {
		return withCode(ExitRejected, fmt.Errorf("protected delegation initialization requires an OS clock reader: %w", err))
	}
	cfg, err := config.Load(*dd)
	if err != nil {
		return err
	}
	policyPub, err := cfg.PolicyPublicKey()
	if err != nil {
		return withCode(ExitRejected, fmt.Errorf("%w: config delegation_policy_key: %v", delegationprovisioning.ErrPolicyKeyChanged, err))
	}
	keys, err := identity.Load(*dd)
	if err != nil {
		return withCode(ExitRejected, fmt.Errorf("keys: %w", err))
	}
	if err := os.MkdirAll(filepath.Join(*dd, "run"), 0o700); err != nil {
		return err
	}
	lock, err := config.AcquireLock(filepath.Join(*dd, "run", "daemon.lock"))
	if err != nil {
		if errors.Is(err, config.ErrLocked) {
			return withCode(ExitRejected, fmt.Errorf("another a2a daemon holds the data-directory lock; stop it before protected init"))
		}
		return err
	}
	defer lock.Release()
	res, err := delegationprovisioning.Init(delegationprovisioning.InitOptions{
		DataDir: *dd, NodeID: cfg.NodeID, NodeKey: keys.Sign, PolicyPublicKey: policyPub,
		PolicyRaw: policyRaw, ExpectPolicyKID: *expect, Roles: roles,
		Switches:     delegationprovisioning.SwitchesFromConfig(cfg),
		StatusRuleID: cfg.DelegationStatusRuleID, IssuerRuleID: cfg.DelegationIssuerRuleID,
		Warn: func(w string) { fmt.Fprintf(stderr, "warning: %s\n", w) },
	})
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if *js {
		type entryOut struct {
			Kind   string `json:"kind"`
			Digest string `json:"digest"`
			Prev   string `json:"prev"`
		}
		out := struct {
			Mode    string     `json:"mode"`
			Roles   []string   `json:"roles"`
			Stores  []string   `json:"stores"`
			Entries []entryOut `json:"entries"`
		}{Mode: string(res.Mode)}
		for _, r := range res.Roles {
			out.Roles = append(out.Roles, string(r))
		}
		for _, s := range res.Stores {
			out.Stores = append(out.Stores, string(s))
		}
		for _, e := range res.Entries {
			d, err := e.Digest()
			if err != nil {
				return err
			}
			out.Entries = append(out.Entries, entryOut{Kind: string(e.Kind), Digest: d, Prev: e.Prev})
		}
		return printJSON(stdout, out)
	}
	fmt.Fprintf(stdout, "mode: %s\n", res.Mode)
	fmt.Fprintf(stdout, "roles: %s\n", strings.Join(roleNames(res.Roles), ","))
	fmt.Fprintf(stdout, "stores: %s\n", strings.Join(storeNames(res.Stores), ","))
	for _, e := range res.Entries {
		d, err := e.Digest()
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "entry: %s %s\n", e.Kind, d)
	}
	return nil
}

func roleNames(roles []delegationprovisioning.Role) []string {
	out := make([]string, len(roles))
	for i, r := range roles {
		out[i] = string(r)
	}
	return out
}

func storeNames(stores []delegationprovisioning.StoreName) []string {
	out := make([]string, len(stores))
	for i, s := range stores {
		out[i] = string(s)
	}
	return out
}

func runProtectedKeygen(args []string, stdout, stderr io.Writer) error {
	fs := protectedFS("keygen", stderr)
	purpose := fs.String("purpose", "", "policy|issuer|status|caller")
	agent := fs.String("agent", "", "agent name for --purpose caller")
	stage := fs.Bool("stage", false, "write the staged .next key pair (issuer or caller)")
	dir := fs.String("dir", "", "directory for the key files")
	js := fs.Bool("json", false, "JSON output")
	if err := protectedParse(fs, args); err != nil {
		return err
	}
	if *dir == "" {
		return usageErr("--dir is required")
	}
	if *purpose != "policy" && *purpose != "issuer" && *purpose != "status" && *purpose != "caller" {
		return usageErr("--purpose must be policy, issuer, status or caller")
	}
	switch *purpose {
	case "policy", "issuer", "status":
		if *agent != "" {
			return usageErr("--agent only applies to --purpose caller")
		}
	case "caller":
		if *agent == "" {
			return usageErr("--purpose caller requires --agent")
		}
		if !identity.ValidAgentName(*agent) {
			return usageErr("--agent %q is not an agent name", *agent)
		}
		if strings.HasSuffix(*agent, ".next") {
			return usageErr("--agent %q ends in .next; its caller key filename is ambiguous with the staged .next key of agent %q", *agent, strings.TrimSuffix(*agent, ".next"))
		}
	}
	if *stage && *purpose != "issuer" && *purpose != "caller" {
		return usageErr("--stage only applies to --purpose issuer or caller")
	}
	base := ""
	switch *purpose {
	case "policy":
		base = "delegation-policy"
	case "issuer":
		base = "delegation-issuer"
	case "status":
		base = "delegation-status"
	case "caller":
		base = "delegation-caller-" + *agent
	}
	if *stage {
		base += ".next"
	}
	privName := base + ".ed25519"
	pubName := privName + ".pub"
	if *stage {
		pubName = base + ".pub"
	}
	// Resolve symlinks and identify the node data directory by its persistent
	// contents (manifest, lock, config, identity markers, protected artifacts),
	// never by a lexical "keys" basename. Inspect mode read-only before taking
	// run/daemon.lock so an invalid lifecycle state refuses without creating or
	// modifying persistent state; then lock and re-check before publishing.
	dirPath, nodeDir, hasNode, err := resolveKeygenNodeDir(*dir)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	var mode delegationprovisioning.Mode
	if hasNode {
		inspectMode, inerr := protectedKeygenInspectMode(nodeDir)
		if inerr != nil {
			return withCode(ExitRejected, inerr)
		}
		if err := refuseKeygenMode(inspectMode); err != nil {
			return withCode(ExitRejected, err)
		}
		release, lerr := protectedAcquireDaemonLock(nodeDir, "protected keygen")
		if lerr != nil {
			return withCode(ExitRejected, lerr)
		}
		defer release()
		var merr error
		mode, merr = protectedKeygenInspectMode(nodeDir)
		if merr != nil {
			return withCode(ExitRejected, merr)
		}
		if err := refuseKeygenMode(mode); err != nil {
			return withCode(ExitRejected, err)
		}
	}
	privPath := filepath.Join(dirPath, privName)
	pubPath := filepath.Join(dirPath, pubName)
	for _, path := range []string{privPath, pubPath} {
		if _, err := os.Lstat(path); err == nil {
			return withCode(ExitRejected, fmt.Errorf("%s exists; refusing to overwrite", path))
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	signKey := identity.SignKeyString(pub)
	if hasNode && mode == delegationprovisioning.ModeNormal {
		isNodeKeys, kerr := isKeygenNodeKeysDir(nodeDir, dirPath)
		if kerr != nil {
			return withCode(ExitRejected, kerr)
		}
		if isNodeKeys {
			if err := protectedKeygenValidateLocal(nodeDir, *purpose, *stage, priv); err != nil {
				return withCode(ExitRejected, err)
			}
		}
	}
	if err := os.MkdirAll(dirPath, 0o700); err != nil {
		return err
	}
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	tmpPath := filepath.Join(dirPath, "."+base+".ed25519.tmp-"+hex.EncodeToString(suffix[:]))
	if _, err := protectedCreateFileExclusive(tmpPath, privPEM, 0o600); err != nil {
		return err
	}
	if _, err := protectedCreateFileExclusive(pubPath, []byte(signKey+"\n"), 0o644); err != nil {
		_ = os.Remove(tmpPath)
		if errors.Is(err, os.ErrExist) {
			return withCode(ExitRejected, fmt.Errorf("%s exists; refusing to overwrite", pubPath))
		}
		return err
	}
	pubInfo, err := os.Lstat(pubPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := protectedLink(tmpPath, privPath); err != nil {
		_ = os.Remove(tmpPath)
		if cur, lerr := os.Lstat(pubPath); lerr == nil && os.SameFile(pubInfo, cur) {
			if rerr := os.Remove(pubPath); rerr != nil {
				return fmt.Errorf("%w; cleanup of %s failed: %v", err, pubPath, rerr)
			}
		}
		if errors.Is(err, os.ErrExist) {
			return withCode(ExitRejected, fmt.Errorf("%s exists; refusing to overwrite", privPath))
		}
		return err
	}
	if err := os.Remove(tmpPath); err != nil {
		return fmt.Errorf("%w; temporary file %s may remain", err, tmpPath)
	}
	keyID := identity.Fingerprint(pub)
	if *js {
		return printJSON(stdout, struct {
			Purpose     string `json:"purpose"`
			Agent       string `json:"agent,omitempty"`
			Stage       bool   `json:"stage"`
			KeyID       string `json:"key_id"`
			SignKey     string `json:"sign_key"`
			PrivatePath string `json:"private_path"`
			PublicPath  string `json:"public_path"`
		}{*purpose, *agent, *stage, keyID, signKey, privPath, pubPath})
	}
	fmt.Fprintf(stdout, "key_id: %s\n", keyID)
	fmt.Fprintf(stdout, "purpose: %s\n", *purpose)
	if *agent != "" {
		fmt.Fprintf(stdout, "agent: %s\n", *agent)
	}
	if *stage {
		fmt.Fprintln(stdout, "stage: next")
	}
	fmt.Fprintf(stdout, "sign_key: %s\n", signKey)
	fmt.Fprintf(stdout, "private_path: %s\n", privPath)
	fmt.Fprintf(stdout, "public_path: %s\n", pubPath)
	return nil
}

func runProtectedPolicy(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a protected policy candidate|sign|verify|install ...")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "candidate":
		return runProtectedPolicyCandidate(rest, stdout, stderr)
	case "sign":
		return runProtectedPolicySign(rest, stdout, stderr)
	case "verify":
		return runProtectedPolicyVerify(rest, stdout, stderr)
	case "install":
		return runProtectedPolicyInstall(rest, stdout, stderr)
	default:
		return usageErr("unknown protected policy subcommand %q (only: candidate, sign, verify, install)", sub)
	}
}

func runProtectedPolicyCandidate(args []string, stdout, stderr io.Writer) error {
	fs := protectedFS("policy candidate", stderr)
	in := fs.String("in", "", "unsigned candidate policy JSON")
	out := fs.String("out", "", "canonical unsigned JCS output file (default stdout)")
	if err := protectedParse(fs, args); err != nil {
		return err
	}
	if *in == "" {
		return usageErr("--in is required")
	}
	raw, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	_, body, err := delegationpolicy.ParseCandidate(raw)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if *out != "" {
		if _, err := fsutil.WriteFileAtomic(*out, body, 0o644); err != nil {
			return err
		}
		return nil
	}
	_, err = stdout.Write(body)
	return err
}

func runProtectedPolicySign(args []string, stdout, stderr io.Writer) error {
	fs := protectedFS("policy sign", stderr)
	in := fs.String("in", "", "unsigned candidate policy JSON")
	keyPath := fs.String("key", "", "policy private key file (PKCS8 PEM)")
	rosterPath := fs.String("roster", "", "signed roster JSON")
	trustPath := fs.String("roster-trust", "", "roster trust JSON")
	approvalsDir := fs.String("approvals", "", "directory of approval JSON files")
	prevPath := fs.String("prev", "", "signed predecessor policy")
	ledgerPath := fs.String("ledger", "", "approval ledger JSONL")
	defDir := os.Getenv("A2A_DATA_DIR")
	if defDir == "" {
		defDir = config.Current()
	}
	dd := fs.String("data-dir", defDir, "data directory holding the caller approval ledger")
	out := fs.String("out", "", "signed policy output file (default stdout)")
	if err := protectedParse(fs, args); err != nil {
		return err
	}
	if *in == "" || *keyPath == "" || *rosterPath == "" || *trustPath == "" {
		return usageErr("--in, --key, --roster and --roster-trust are required")
	}
	priv, err := identity.LoadEd25519(*keyPath)
	if err != nil {
		return withCode(ExitRejected, fmt.Errorf("policy key: %w", err))
	}
	policyPub := priv.Public().(ed25519.PublicKey)
	r, rosterRaw, err := protectedAuthenticateRoster(*rosterPath, *trustPath)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	raw, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	candidate, _, err := delegationpolicy.ParseCandidate(raw)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if err := delegationfirstprofile.CheckRosterPins(candidate, rosterRaw, r); err != nil {
		return withCode(ExitRejected, err)
	}
	if err := delegationfirstprofile.CheckPolicy(candidate, r); err != nil {
		return withCode(ExitRejected, err)
	}
	var prev *delegationpolicy.Policy
	if *prevPath != "" {
		prevRaw, err := os.ReadFile(*prevPath)
		if err != nil {
			return err
		}
		prev, err = delegationpolicy.Verify(prevRaw, policyPub)
		if err != nil {
			return withCode(ExitRejected, fmt.Errorf("predecessor: %w", err))
		}
		if err := delegationpolicy.CheckSuccessor(prev, candidate); err != nil {
			return withCode(ExitRejected, err)
		}
	} else if candidate.Seq != 1 || candidate.Prev != "" {
		return withCode(ExitRejected, fmt.Errorf("successor candidate seq %d requires --prev", candidate.Seq))
	}
	approvals, err := protectedLoadApprovalsDir(*approvalsDir, policyPub)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	ledgerFile := *ledgerPath
	if ledgerFile == "" {
		var candidates []string
		if *dd != "" {
			candidates = append(candidates, delegationcaller.LedgerPath(*dd))
		}
		if *approvalsDir != "" {
			clean := filepath.Clean(*approvalsDir)
			candidates = append(candidates,
				filepath.Join(filepath.Dir(clean), "protected", "caller-approval-ledger.jsonl"),
				filepath.Join(clean, "protected", "caller-approval-ledger.jsonl"))
		}
		candidates = append(candidates, delegationcaller.LedgerPath("."))
		for _, candidate := range candidates {
			if _, lerr := os.Stat(candidate); lerr == nil {
				ledgerFile = candidate
				break
			}
		}
	}
	ledger, err := protectedLoadLedger(ledgerFile, policyPub)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if err := delegationfirstprofile.CheckCoverage(candidate, prev, approvals, ledger, policyPub); err != nil {
		return withCode(ExitRejected, err)
	}
	signed, err := delegationpolicy.Sign(candidate, priv)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if *out != "" {
		if _, err := fsutil.WriteFileAtomic(*out, signed, 0o644); err != nil {
			return err
		}
		return nil
	}
	_, err = stdout.Write(signed)
	return err
}

func runProtectedPolicyVerify(args []string, stdout, stderr io.Writer) error {
	fs := protectedFS("policy verify", stderr)
	in := fs.String("in", "", "signed policy JSON")
	keyPath := fs.String("policy-key", "", "policy public key (ed25519:<hex> or key file)")
	rosterPath := fs.String("roster", "", "signed roster JSON")
	trustPath := fs.String("roster-trust", "", "roster trust JSON")
	prevPath := fs.String("prev", "", "signed predecessor policy")
	js := fs.Bool("json", false, "JSON output")
	if err := protectedParse(fs, args); err != nil {
		return err
	}
	if *in == "" || *keyPath == "" || *rosterPath == "" || *trustPath == "" {
		return usageErr("--in, --policy-key, --roster and --roster-trust are required")
	}
	policyPub, err := protectedLoadPolicyPublicKey(*keyPath)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	raw, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	p, err := delegationpolicy.Verify(raw, policyPub)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	r, rosterRaw, err := protectedAuthenticateRoster(*rosterPath, *trustPath)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if err := delegationfirstprofile.CheckRosterPins(p, rosterRaw, r); err != nil {
		return withCode(ExitRejected, err)
	}
	if err := delegationfirstprofile.CheckPolicy(p, r); err != nil {
		return withCode(ExitRejected, err)
	}
	if *prevPath != "" {
		prevRaw, err := os.ReadFile(*prevPath)
		if err != nil {
			return err
		}
		prev, err := delegationpolicy.Verify(prevRaw, policyPub)
		if err != nil {
			return withCode(ExitRejected, fmt.Errorf("predecessor: %w", err))
		}
		if err := delegationpolicy.CheckSuccessor(prev, p); err != nil {
			return withCode(ExitRejected, err)
		}
	}
	digest, err := p.Digest()
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if *js {
		return printJSON(stdout, struct {
			Verified     bool   `json:"verified"`
			Domain       string `json:"domain"`
			Seq          int64  `json:"seq"`
			Digest       string `json:"digest"`
			KeyID        string `json:"key_id"`
			RosterSeq    int64  `json:"roster_seq"`
			RosterDigest string `json:"roster_digest"`
			Rules        int    `json:"rules"`
		}{true, p.Domain, p.Seq, digest, p.KeyID, p.RosterSeq, p.RosterDigest, len(p.Rules)})
	}
	fmt.Fprintf(stdout, "OK seq=%d digest=%s key_id=%s rules=%d roster_seq=%d roster_digest=%s\n",
		p.Seq, digest, p.KeyID, len(p.Rules), p.RosterSeq, p.RosterDigest)
	return nil
}

func runProtectedRule(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a protected rule scope-digest --policy FILE --rule RULE_ID [--json]")
	}
	sub, rest := args[0], args[1:]
	if sub != "scope-digest" {
		return usageErr("unknown protected rule subcommand %q (only: scope-digest)", sub)
	}
	fs := protectedFS("rule scope-digest", stderr)
	policyPath := fs.String("policy", "", "signed or unsigned policy JSON")
	ruleID := fs.String("rule", "", "rule_id inside the policy")
	js := fs.Bool("json", false, "JSON output")
	if err := protectedParse(fs, rest); err != nil {
		return err
	}
	if *policyPath == "" || *ruleID == "" {
		return usageErr("--policy and --rule are required")
	}
	raw, err := os.ReadFile(*policyPath)
	if err != nil {
		return err
	}
	p, err := protectedParseAnyPolicy(raw)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	var rule *delegationpolicy.Rule
	for i := range p.Rules {
		if p.Rules[i].RuleID == *ruleID {
			rule = &p.Rules[i]
			break
		}
	}
	if rule == nil {
		return withCode(ExitRejected, fmt.Errorf("rule %q is not in the policy", *ruleID))
	}
	digest, err := delegationfirstprofile.ScopeDigest(p, *rule)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if *js {
		return printJSON(stdout, struct {
			RuleID      string `json:"rule_id"`
			ScopeDigest string `json:"scope_digest"`
		}{*ruleID, digest})
	}
	fmt.Fprintln(stdout, digest)
	return nil
}

func protectedParseAnyPolicy(raw []byte) (*delegationpolicy.Policy, error) {
	p, signedErr := delegationpolicy.Parse(raw)
	if signedErr == nil {
		return p, nil
	}
	if p, _, err := delegationpolicy.ParseCandidate(raw); err == nil {
		return p, nil
	} else {
		return nil, fmt.Errorf("not a valid signed or unsigned policy: %v (unsigned: %v)", signedErr, err)
	}
}

func protectedLoadPolicyPublicKey(arg string) (ed25519.PublicKey, error) {
	if pub, err := identity.ParseSignKey(strings.TrimSpace(arg)); err == nil {
		return pub, nil
	}
	raw, err := os.ReadFile(arg)
	if err != nil {
		return nil, fmt.Errorf("policy key %q is not an ed25519:<hex> key or a readable file: %w", arg, err)
	}
	if pub, err := identity.ParseSignKey(strings.TrimSpace(string(raw))); err == nil {
		return pub, nil
	}
	if priv, err := identity.LoadEd25519(arg); err == nil {
		return priv.Public().(ed25519.PublicKey), nil
	}
	return nil, fmt.Errorf("policy key %q is neither an ed25519:<hex> key nor an Ed25519 key file", arg)
}

// protectedRosterTrust uses the same member names as node configuration keys
// (coordinator_key, mate_key, recovery_key, coordinator_key_next,
// mate_key_next, recovery_key_next and key_rotation_start in RFC3339).
type protectedRosterTrust struct {
	CoordinatorKey     string `json:"coordinator_key"`
	MateKey            string `json:"mate_key,omitempty"`
	RecoveryKey        string `json:"recovery_key,omitempty"`
	CoordinatorKeyNext string `json:"coordinator_key_next,omitempty"`
	MateKeyNext        string `json:"mate_key_next,omitempty"`
	RecoveryKeyNext    string `json:"recovery_key_next,omitempty"`
	KeyRotationStart   string `json:"key_rotation_start,omitempty"`
}

func protectedLoadTrust(path string) (roster.Keyring, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return roster.Keyring{}, err
	}
	var t protectedRosterTrust
	if err := jcs.Unmarshal(raw, &t); err != nil {
		return roster.Keyring{}, fmt.Errorf("roster trust %s: %w", path, err)
	}
	cfg := &config.Config{
		CoordinatorKey:     t.CoordinatorKey,
		MateKey:            t.MateKey,
		RecoveryKey:        t.RecoveryKey,
		CoordinatorKeyNext: t.CoordinatorKeyNext,
		MateKeyNext:        t.MateKeyNext,
		RecoveryKeyNext:    t.RecoveryKeyNext,
		KeyRotationStart:   t.KeyRotationStart,
	}
	kr, err := cfg.Keyring()
	if err != nil {
		return roster.Keyring{}, fmt.Errorf("roster trust %s: %w", path, err)
	}
	return kr, nil
}

func protectedAuthenticateRoster(rosterPath, trustPath string) (*roster.Roster, []byte, error) {
	kr, err := protectedLoadTrust(trustPath)
	if err != nil {
		return nil, nil, err
	}
	raw, err := os.ReadFile(rosterPath)
	if err != nil {
		return nil, nil, err
	}
	r, err := roster.Verify(raw, kr)
	if err != nil {
		return nil, nil, fmt.Errorf("unauthenticated roster: %w", err)
	}
	return r, raw, nil
}

func protectedLoadApprovalsDir(dir string, policyKey ed25519.PublicKey) ([]*delegationfirstprofile.Approval, error) {
	if dir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var approvals []*delegationfirstprofile.Approval
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		a, err := delegationfirstprofile.VerifyApproval(raw, policyKey)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		approvals = append(approvals, a)
	}
	return approvals, nil
}

func protectedLoadLedger(path string, policyKey ed25519.PublicKey) ([]*delegationfirstprofile.LedgerRecord, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var records []*delegationfirstprofile.LedgerRecord
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		rec, _, err := delegationfirstprofile.ParseLedgerRecord([]byte(line), policyKey)
		if err != nil {
			return nil, fmt.Errorf("ledger line %d: %w", i+1, err)
		}
		records = append(records, rec)
	}
	return records, nil
}
