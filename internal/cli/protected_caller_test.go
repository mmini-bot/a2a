package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationcaller"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
)

type callerFixture struct {
	dir           string
	policyPriv    ed25519.PrivateKey
	policyPub     ed25519.PublicKey
	policyKeyPath string
	rosterPath    string
	trustPath     string
	roster        *roster.Roster
	rosterRaw     []byte
	basePolicy    delegationpolicy.Policy
	issuerKey     ed25519.PrivateKey // private key behind rule issuer_key (not needed for activation)
	approvalsDir  string
}

func newCallerFixture(t *testing.T) *callerFixture {
	t.Helper()
	t.Cleanup(func() { _ = os.Remove("caller-approval.json") })
	dd := t.TempDir()
	code, _, errs := runCLI(t, "init", "--data-dir", dd, "--node", "n1", "--api", freeAPIAddr(t))
	if code != ExitOK {
		t.Fatalf("a2a init: exit %d stderr %q", code, errs)
	}
	keys, err := identity.Load(dd)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(dd)
	if err != nil {
		t.Fatal(err)
	}
	capPub, capPriv, _ := ed25519.GenerateKey(rand.Reader)
	matePub, matePriv, _ := ed25519.GenerateKey(rand.Reader)
	cfg.CoordinatorKey = identity.SignKeyString(capPub)
	cfg.MateKey = identity.SignKeyString(matePub)
	cfg.DelegationDomain = "example.test"
	cfg.DelegationIssuerRuleID = "rule-send"
	cfg.DelegationStatusRuleID = "rule-send"
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(dd, "config.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	pubKey := keys.Public()
	randomKey := func() string {
		p, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return identity.SignKeyString(p)
	}
	raw, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{
		{ID: "n1", SignKey: pubKey.SignKey, EncKey: pubKey.EncKey, TLSSPKI: pubKey.TLSSPKI,
			Agents: []string{"agent-a", "agent-a2"}},
		{ID: "peer1", SignKey: randomKey(), Agents: []string{"agent-b"}},
		{ID: "hub1", SignKey: randomKey()},
	}}, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: capPriv}, {KeyID: roster.KeyMate, Key: matePriv},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := cfg.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStore(dd, kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := rs.Install(raw, nil); err != nil || !ok {
		t.Fatalf("install roster: %v %v", ok, err)
	}
	r, raw := rs.Current()
	rosterDigest, err := roster.Hash(raw)
	if err != nil {
		t.Fatal(err)
	}
	trustRaw, err := json.Marshal(map[string]string{
		"coordinator_key": identity.SignKeyString(capPub),
		"mate_key":        identity.SignKeyString(matePub),
	})
	if err != nil {
		t.Fatal(err)
	}
	rosterPath := filepath.Join(dd, "roster.json")
	trustPath := filepath.Join(dd, "roster-trust.json")
	if err := os.WriteFile(rosterPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trustPath, trustRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	policyPub, policyPriv, _ := ed25519.GenerateKey(rand.Reader)
	policyKeyPath := filepath.Join(dd, "delegation-policy.ed25519")
	writePrivKey(t, policyKeyPath, policyPriv)
	cfg.DelegationPolicyKey = identity.SignKeyString(policyPub)
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(dd, "config.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	_, issuerPriv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC()
	base := delegationpolicy.Policy{
		V: delegationpolicy.Version, Type: delegationpolicy.DocType, Domain: "example.test",
		Seq: 1, Prev: "", RosterSeq: int64(r.Seq), RosterDigest: rosterDigest,
		IssuedAt: formatTime(now.Add(-time.Hour)), NotAfter: formatTime(now.Add(24 * time.Hour)),
		KeyID: identity.Fingerprint(policyPub),
		Rules: []delegationpolicy.Rule{},
	}
	approvalsDir := filepath.Join(dd, "approvals")
	if err := os.MkdirAll(approvalsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return &callerFixture{dir: dd, policyPriv: policyPriv, policyPub: policyPub, policyKeyPath: policyKeyPath,
		rosterPath: rosterPath, trustPath: trustPath, roster: r, rosterRaw: raw,
		basePolicy: base, issuerKey: issuerPriv, approvalsDir: approvalsDir}
}

func formatTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

func (f *callerFixture) policyWithRule(callerKey string) delegationpolicy.Policy {
	_, issuerPriv := generateKeyPair()
	_, statusPriv := generateKeyPair()
	p := f.basePolicy
	p.Rules = []delegationpolicy.Rule{{
		RuleID: "rule-send", Enabled: true, Issuer: "hub1", IssuerKey: identity.SignKeyString(issuerPriv.Public().(ed25519.PublicKey)),
		SubjectNode: "n1", SubjectAgent: "agent-a", CallerKey: callerKey, RepresentedAgent: "agent-a",
		AudienceNode: "peer1", DestinationAgent: "agent-b", Operation: "send.text", MessageKind: "msg.text",
		MaxLifetimeSeconds: 60, Freshness: "fresh", StatusNode: "hub1",
		StatusKey: identity.SignKeyString(statusPriv.Public().(ed25519.PublicKey)), MaxDepth: 0,
	}}
	return p
}

func generateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey) {
	p, s, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return p, s
}

func (f *callerFixture) writeCandidate(t *testing.T, p delegationpolicy.Policy) string {
	t.Helper()
	raw, err := json.MarshalIndent(&p, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	fp, err := os.CreateTemp(f.dir, "candidate-*.json")
	if err != nil {
		t.Fatal(err)
	}
	path := fp.Name()
	if _, err := fp.Write(append(raw, '\n')); err != nil {
		fp.Close()
		t.Fatal(err)
	}
	if err := fp.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func (f *callerFixture) signPolicy(t *testing.T, p delegationpolicy.Policy, extra ...string) (int, string, string) {
	t.Helper()
	candidate := f.writeCandidate(t, p)
	args := []string{"protected", "policy", "sign", "--in", candidate,
		"--key", f.policyKeyPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--data-dir", f.dir}
	args = append(args, extra...)
	return runCLI(t, args...)
}

func (f *callerFixture) policyInstall(t *testing.T, p delegationpolicy.Policy, reason string, prev *delegationpolicy.Policy) string {
	t.Helper()
	path := filepath.Join(f.dir, "policy-next.json")
	raw, err := delegationpolicy.Sign(&p, f.policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	args := []string{"protected", "policy", "install", "--in", path, "--reason", reason, "--data-dir", f.dir, "--json"}
	_ = prev
	code, out, errs := runCLI(t, args...)
	if code != ExitOK {
		t.Fatalf("policy install: code %d out %s err %s", code, out, errs)
	}
	return path
}

type callerFlow struct {
	f              *callerFixture
	requestPath    string
	callerKey      string
	callerFP       string
	challengeID    string
	requestDigest  string
	approvalPath   string
	approvalDigest string
	candidatePath  string
	candidate      delegationpolicy.Policy
	policyPath     string
}

func (f *callerFixture) request(t *testing.T, agent, rule string, extra ...string) (int, string, string) {
	args := []string{"protected", "caller", "request", "--agent", agent, "--rule", rule,
		"--reason", "register", "--data-dir", f.dir, "--json"}
	args = append(args, extra...)
	return runCLI(t, args...)
}

func (f *callerFixture) initWithPolicyForCaller(t *testing.T, callerKey string) {
	t.Helper()
	p := f.policyWithRule(callerKey)
	raw, err := delegationpolicy.Sign(&p, f.policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.dir, "policy-recovered.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCLI(t, "protected", "init", "--roles", "sender",
		"--expect-policy-kid", identity.Fingerprint(f.policyPub),
		"--policy", path, "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("init after discard recovery: code %d out %q err %q", code, out, errs)
	}
}

func (f *callerFixture) prepareFlow(t *testing.T, agent, rule string) *callerFlow {
	t.Helper()
	code, out, errs := f.request(t, agent, rule)
	if code != ExitOK {
		t.Fatalf("caller request: %d %s %s", code, out, errs)
	}
	var reqRes struct {
		ChallengeID   string `json:"challenge_id"`
		CallerKey     string `json:"caller_key"`
		CallerFP      string `json:"caller_fingerprint"`
		RequestDigest string `json:"request_digest"`
		RequestPath   string `json:"request_path"`
	}
	if err := json.Unmarshal([]byte(out), &reqRes); err != nil {
		t.Fatalf("request json: %v\n%s", err, out)
	}
	cand := f.policyWithRule(reqRes.CallerKey)
	candPath := f.writeCandidate(t, cand)
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", reqRes.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--data-dir", f.dir)
	if code == ExitOK {
		t.Fatalf("approve without --confirm succeeded: %s", out)
	}
	digest := extractField(out+errs, "approval_digest:")
	if !strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("approve refusal did not print approval_digest: out=%q err=%q", out, errs)
	}
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", reqRes.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--confirm", digest, "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("approve: %d %s %s", code, out, errs)
	}
	var appRes struct {
		ApprovalDigest string `json:"approval_digest"`
		ApprovalPath   string `json:"approval_path"`
		LedgerPath     string `json:"ledger_path"`
	}
	if err := json.Unmarshal([]byte(out), &appRes); err != nil {
		t.Fatalf("approve json: %v\n%s", err, out)
	}
	if appRes.ApprovalDigest != digest {
		t.Fatalf("approve digest = %s want %s", appRes.ApprovalDigest, digest)
	}
	appBytes, rerr := os.ReadFile(appRes.ApprovalPath)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if err := os.WriteFile(filepath.Join(f.approvalsDir, "caller-approval.json"), appBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errs = f.signPolicy(t, cand, "--approvals", f.approvalsDir, "--out", filepath.Join(f.dir, "policy-signed.json"))
	if code != ExitOK {
		t.Fatalf("policy sign: %d %s %s", code, out, errs)
	}
	policyPath := filepath.Join(f.dir, "policy-signed.json")
	kid := identity.Fingerprint(f.policyPub)
	code, out, errs = runCLI(t, "protected", "init", "--roles", "sender",
		"--expect-policy-kid", kid, "--policy", policyPath, "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("init: %d %s %s", code, out, errs)
	}
	return &callerFlow{f: f, requestPath: reqRes.RequestPath, callerKey: reqRes.CallerKey,
		callerFP: reqRes.CallerFP, challengeID: reqRes.ChallengeID, requestDigest: reqRes.RequestDigest,
		approvalPath: appRes.ApprovalPath, approvalDigest: digest, candidatePath: candPath,
		candidate: cand, policyPath: policyPath}
}

func (f *callerFixture) fullFlow(t *testing.T, agent, rule string) *callerFlow {
	t.Helper()
	fl := f.prepareFlow(t, agent, rule)
	code, out, errs := runCLI(t, "protected", "caller", "activate",
		"--approval", fl.approvalPath, "--reason", "register", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("activate: %d %s %s", code, out, errs)
	}
	return fl
}

func extractField(s, prefix string) string {
	idx := strings.Index(s, prefix)
	if idx < 0 {
		return ""
	}
	rest := strings.TrimSpace(s[idx+len(prefix):])
	if nl := strings.IndexAny(rest, "\r\n \t"); nl >= 0 {
		rest = rest[:nl]
	}
	return rest
}

func snapshotFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return out
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		raw, rerr := os.ReadFile(filepath.Join(dir, ent.Name()))
		if rerr != nil {
			t.Fatal(rerr)
		}
		out[ent.Name()] = string(raw)
	}
	return out
}

func assertFilesUnchanged(t *testing.T, what string, before, after map[string]string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("%s changed: before %d entries, after %d entries", what, len(before), len(after))
	}
	for name, raw := range before {
		if after[name] != raw {
			t.Fatalf("%s changed: entry %s", what, name)
		}
	}
}

func TestProtectedCallerRequestApproveActivate(t *testing.T) {
	f := newCallerFixture(t)
	fl := f.fullFlow(t, "agent-a", "rule-send")
	// Active key moved from .next to the active path, activation record verifies.
	if _, err := os.Stat(delegationcaller.CallerKeyPath(f.dir, "agent-a")); err != nil {
		t.Fatalf("active caller key missing: %v", err)
	}
	if _, err := os.Stat(delegationcaller.CallerNextKeyPath(f.dir, "agent-a")); !os.IsNotExist(err) {
		t.Fatalf("staged .next key still present after activation: %v", err)
	}
	raw, err := os.ReadFile(delegationcaller.ActivationRecordPath(f.dir, fl.callerFP))
	if err != nil {
		t.Fatalf("activation record: %v", err)
	}
	keys, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	rec, approval, _, err := delegationcaller.VerifyActivationRecord(raw, keys.Sign, f.policyPub)
	if err != nil {
		t.Fatalf("verify activation record: %v", err)
	}
	if rec.Agent != "agent-a" || rec.RuleID != "rule-send" || rec.ApprovalDigest != fl.approvalDigest || approval.ChallengeID != fl.challengeID {
		t.Fatalf("activation record = %+v approval=%+v", rec, approval)
	}
	// The event exists in admin audit.
	records, err := delegationadminaudit.Inspect(filepath.Join(f.dir, "state", "delegation-admin-audit"),
		filepath.Join(f.dir, "protected", "delegation-admin-audit.head"), keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range records {
		if r.Event.Kind == "caller_registration" && r.Event.EventID == rec.EventID {
			found = true
		}
	}
	if !found {
		t.Fatal("caller_registration audit event missing")
	}
	// Rerun refuses already_activated.
	code, _, errs := runCLI(t, "protected", "caller", "activate", "--approval", fl.approvalPath,
		"--reason", "register", "--data-dir", f.dir)
	if code == ExitOK || !strings.Contains(errs, "already_activated") {
		t.Fatalf("second activate: code %d stderr %q", code, errs)
	}
	// The active key verifies against the installed policy.
	policy, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	rule := policy.Rules[0]
	key, err := delegationcaller.LoadRuleCallerKey(f.dir, "n1", keys.Sign, f.policyPub, policy, &rule)
	if err != nil {
		t.Fatalf("load caller key: %v", err)
	}
	if identity.SignKeyString(key.Public().(ed25519.PublicKey)) != fl.callerKey {
		t.Fatal("loaded caller key does not match rule caller_key")
	}
	_ = errors.Is
}

func TestProtectedCallerAgentNotOnS(t *testing.T) {
	f := newCallerFixture(t)
	code, _, errs := f.request(t, "agent-x", "rule-send")
	if code == ExitOK || !strings.Contains(errs, "not hosted") {
		t.Fatalf("agent not on S: code %d stderr %q", code, errs)
	}
	if _, err := os.Stat(delegationcaller.CallerNextKeyPath(f.dir, "agent-x")); !os.IsNotExist(err) {
		t.Fatal("refused request created a staged key")
	}
}

func TestProtectedCallerExpiredChallengeRefused(t *testing.T) {
	f := newCallerFixture(t)
	// Create an expired request with the node key by using a crafted clock in
	// the caller package fixture: run request, then replace the staged request
	// with an expired but validly signed one.
	keys, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(delegationcaller.StagingDir(f.dir), "expired.json")
	if err := os.MkdirAll(delegationcaller.StagingDir(f.dir), 0o700); err != nil {
		t.Fatal(err)
	}
	// Generate the staged key through the package.
	r, _ := f.roster, f.rosterRaw
	_ = r
	// Use request once to create the key, then build an expired signed request.
	code, out, errs := f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatalf("request: %d %s %s", code, out, errs)
	}
	var rr struct {
		RequestPath string `json:"request_path"`
		CallerKey   string `json:"caller_key"`
	}
	_ = json.Unmarshal([]byte(out), &rr)
	rawReq, err := os.ReadFile(rr.RequestPath)
	if err != nil {
		t.Fatal(err)
	}
	req, err := delegationcaller.VerifyRequest(rawReq, keys.Sign.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	callerPriv, err := identity.LoadEd25519(delegationcaller.CallerNextKeyPath(f.dir, "agent-a"))
	if err != nil {
		t.Fatal(err)
	}
	req.ExpiresAt = formatTime(time.Now().Add(-time.Minute))
	expiredRaw, err := delegationcaller.SignRequest(req, callerPriv, keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(rr.RequestPath)
	if err := os.WriteFile(staged, expiredRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	cand := f.policyWithRule(rr.CallerKey)
	candPath := f.writeCandidate(t, cand)
	code, _, errs = runCLI(t, "protected", "caller", "approve", "--request", staged,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--data-dir", f.dir)
	if code == ExitOK || !strings.Contains(errs, "expired") {
		t.Fatalf("approve expired: code %d stderr %q", code, errs)
	}
	// init refuses an expired staged request too.
	kid := identity.Fingerprint(f.policyPub)
	signed, serr := delegationpolicy.Sign(&cand, f.policyPriv)
	if serr != nil {
		t.Fatal(serr)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "policy-signed.json"), signed, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errs = runCLI(t, "protected", "init", "--roles", "sender",
		"--expect-policy-kid", kid, "--policy", filepath.Join(f.dir, "policy-signed.json"),
		"--data-dir", f.dir)
	if code == ExitOK || !strings.Contains(errs, "expired") {
		t.Fatalf("init expired staged: code %d stderr %q", code, errs)
	}
}

func TestProtectedCallerReplayAndAlteredCandidate(t *testing.T) {
	f := newCallerFixture(t)
	// Request + approve happy path up to approval.
	code, out, errs := f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	var rr struct {
		CallerKey   string `json:"caller_key"`
		RequestPath string `json:"request_path"`
	}
	_ = json.Unmarshal([]byte(out), &rr)
	cand := f.policyWithRule(rr.CallerKey)
	candPath := f.writeCandidate(t, cand)
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--data-dir", f.dir)
	if code == ExitOK {
		t.Fatal("approve without confirm succeeded")
	}
	digest := extractField(out+errs, "approval_digest:")
	// Altered candidate: change a scope field (max_lifetime) -> digest changes.
	altered := cand
	altered.Rules = append([]delegationpolicy.Rule(nil), cand.Rules...)
	altered.Rules[0].MaxLifetimeSeconds = 30
	alteredPath := f.writeCandidate(t, altered)
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", alteredPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--confirm", digest, "--data-dir", f.dir)
	if code == ExitOK || !strings.Contains(out+errs, "does not equal approval digest") {
		t.Fatalf("altered candidate with old confirm: code %d out %q err %q", code, out, errs)
	}
	// Substituted candidate: change rule caller_key.
	subst := cand
	subst.Rules = append([]delegationpolicy.Rule(nil), cand.Rules...)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	subst.Rules[0].CallerKey = identity.SignKeyString(otherPub)
	substPath := f.writeCandidate(t, subst)
	code, _, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", substPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--confirm", digest, "--data-dir", f.dir)
	if code == ExitOK || !strings.Contains(errs, "does not match") {
		t.Fatalf("substituted candidate: code %d stderr %q", code, errs)
	}
	// Correct approval.
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--confirm", digest, "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	var ar struct {
		ApprovalPath string `json:"approval_path"`
		LedgerPath   string `json:"ledger_path"`
	}
	_ = json.Unmarshal([]byte(out), &ar)
	// Simulate crash after ledger append: delete approval file, rerun approve
	// re-emits stored bytes without appending a second ledger line.
	if err := os.Remove(ar.ApprovalPath); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(ar.LedgerPath)
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--confirm", digest, "--data-dir", f.dir, "--json")
	if code != ExitOK || !strings.Contains(out, `"reused"`) || !strings.Contains(out, "true") {
		t.Fatalf("reemit approval: %d %s %s", code, out, errs)
	}
	after, _ := os.ReadFile(ar.LedgerPath)
	if !bytes.Equal(before, after) {
		t.Fatal("re-emitted approval appended a duplicate ledger line")
	}
	// Replay with different candidate digest under same challenge id refuses.
	code, _, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", alteredPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--confirm", digest, "--data-dir", f.dir)
	if code == ExitOK {
		t.Fatal("replay succeeded")
	}
	_ = errors.Is
}

func TestProtectedCallerCrashAfterNextCreationAndDiscard(t *testing.T) {
	f := newCallerFixture(t)
	// Simulate crash after .next creation: pre-create a valid staged key via a
	// first request, delete the published request, then request again.
	code, out, errs := f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	var rr struct {
		RequestPath string `json:"request_path"`
		CallerKey   string `json:"caller_key"`
	}
	_ = json.Unmarshal([]byte(out), &rr)
	stagedKey, err := os.ReadFile(delegationcaller.CallerNextKeyPath(f.dir, "agent-a"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(rr.RequestPath); err != nil {
		t.Fatal(err)
	}
	code, out, errs = f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	var rr2 struct {
		CallerKey string `json:"caller_key"`
	}
	_ = json.Unmarshal([]byte(out), &rr2)
	if rr2.CallerKey != rr.CallerKey {
		t.Fatal("request did not reuse the existing valid staged key")
	}
	stagedKey2, _ := os.ReadFile(delegationcaller.CallerNextKeyPath(f.dir, "agent-a"))
	if !bytes.Equal(stagedKey, stagedKey2) {
		t.Fatal("staged key bytes changed")
	}
	// --discard-staged retires the unused .next and its staged request.
	code, out, errs = f.request(t, "agent-a", "rule-send", "--discard-staged")
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	if _, err := os.Stat(delegationcaller.CallerNextKeyPath(f.dir, "agent-a")); !os.IsNotExist(err) {
		t.Fatalf(".next key survived discard: %v", err)
	}
	if matches, _ := filepath.Glob(filepath.Join(delegationcaller.StagingDir(f.dir), "*.json")); len(matches) != 0 {
		t.Fatalf("staged requests survived discard: %v", matches)
	}
}

func keygenStagedCaller(t *testing.T, f *callerFixture, agent string) (privPath, pubPath string) {
	t.Helper()
	keysDir := filepath.Join(f.dir, "keys")
	code, out, errs := runCLI(t, "protected", "keygen", "--purpose", "caller",
		"--agent", agent, "--stage", "--dir", keysDir, "--json")
	if code != ExitOK {
		t.Fatalf("keygen staged caller %s: code %d out %q err %q", agent, code, out, errs)
	}
	var kg struct {
		PrivatePath string `json:"private_path"`
		PublicPath  string `json:"public_path"`
	}
	if err := json.Unmarshal([]byte(out), &kg); err != nil {
		t.Fatalf("keygen json: %v\n%s", err, out)
	}
	if kg.PrivatePath != delegationcaller.CallerNextKeyPath(f.dir, agent) ||
		kg.PublicPath != delegationcaller.CallerNextPubPath(f.dir, agent) {
		t.Fatalf("keygen paths = %q %q, want staged paths for %s", kg.PrivatePath, kg.PublicPath, agent)
	}
	return kg.PrivatePath, kg.PublicPath
}

func TestProtectedCallerDiscardCrashAfterPublicRemovalBeforeRetirement(t *testing.T) {
	f := newCallerFixture(t)
	nextPath, nextPubPath := keygenStagedCaller(t, f, "agent-a")
	staged, err := identity.LoadEd25519(nextPath)
	if err != nil {
		t.Fatal(err)
	}
	oldKey := identity.SignKeyString(staged.Public().(ed25519.PublicKey))
	fp := identity.Fingerprint(staged.Public().(ed25519.PublicKey))
	retired := delegationcaller.RetiredKeyPath(f.dir, fp)
	code, out, errs := f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatalf("caller request: code %d out %q err %q", code, out, errs)
	}

	crash := errors.New("injected crash after discard public-key removal")
	restore := delegationcaller.InjectFaultAfterDiscardPublicRemoval(func() error { return crash })
	code, out, errs = f.request(t, "agent-a", "rule-send", "--discard-staged")
	restore()
	if code == ExitOK || !strings.Contains(errs, "injected crash after discard public-key removal") {
		t.Fatalf("discard crash after public removal: code %d out %q err %q", code, out, errs)
	}
	if _, err := os.Stat(nextPath); err != nil {
		t.Fatalf("staged private key missing after crash before retirement: %v", err)
	}
	if _, err := os.Stat(nextPubPath); !os.IsNotExist(err) {
		t.Fatalf("staged public key survived public-removal crash: %v", err)
	}
	if _, err := os.Stat(retired); !os.IsNotExist(err) {
		t.Fatalf("retired key exists after crash before retirement: %v", err)
	}

	// Retry tolerates the missing .next.pub and retires the staged key.
	code, out, errs = f.request(t, "agent-a", "rule-send", "--discard-staged")
	if code != ExitOK {
		t.Fatalf("discard retry after public removal crash: code %d out %q err %q", code, out, errs)
	}
	if _, err := os.Stat(nextPath); !os.IsNotExist(err) {
		t.Fatalf(".next private key survived retry: %v", err)
	}
	if _, err := os.Stat(nextPubPath); !os.IsNotExist(err) {
		t.Fatalf(".next public key survived retry: %v", err)
	}
	if _, err := os.Stat(retired); err != nil {
		t.Fatalf("retired key missing after retry: %v", err)
	}
	if matches, _ := filepath.Glob(filepath.Join(delegationcaller.StagingDir(f.dir), "*.json")); len(matches) != 0 {
		t.Fatalf("staged requests survived retry: %v", matches)
	}

	// A subsequent caller request succeeds and stages a fresh key.
	code, out, errs = f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatalf("subsequent caller request: code %d out %q err %q", code, out, errs)
	}
	var rr struct {
		CallerKey string `json:"caller_key"`
	}
	if err := json.Unmarshal([]byte(out), &rr); err != nil {
		t.Fatalf("request json: %v\n%s", err, out)
	}
	if rr.CallerKey == oldKey {
		t.Fatal("subsequent request reused the discarded caller key")
	}
	if _, err := os.Stat(nextPath); err != nil {
		t.Fatalf("subsequent request did not stage a new key: %v", err)
	}
	f.initWithPolicyForCaller(t, rr.CallerKey)
}

func TestProtectedCallerDiscardRecoveryCrashAfterPublicKeyBeforeRequestRemoval(t *testing.T) {
	f := newCallerFixture(t)
	nextPath, nextPubPath := keygenStagedCaller(t, f, "agent-a")
	staged, err := identity.LoadEd25519(nextPath)
	if err != nil {
		t.Fatal(err)
	}
	fp := identity.Fingerprint(staged.Public().(ed25519.PublicKey))
	retired := delegationcaller.RetiredKeyPath(f.dir, fp)
	code, out, errs := f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatalf("caller request: code %d out %q err %q", code, out, errs)
	}
	var rr struct {
		CallerKey   string `json:"caller_key"`
		RequestPath string `json:"request_path"`
	}
	if err := json.Unmarshal([]byte(out), &rr); err != nil {
		t.Fatalf("request json: %v\n%s", err, out)
	}
	if err := os.MkdirAll(delegationcaller.RetiredDir(f.dir), 0o700); err != nil {
		t.Fatal(err)
	}
	// Legacy crash state: private key retired, staged public key and its
	// request (the attribution evidence) both still present.
	if err := os.Rename(nextPath, retired); err != nil {
		t.Fatal(err)
	}

	crash := errors.New("injected crash after discard public-key removal")
	restore := delegationcaller.InjectFaultAfterDiscardPublicRemoval(func() error { return crash })
	code, _, errs = f.request(t, "agent-a", "rule-send", "--discard-staged")
	restore()
	if code == ExitOK || !strings.Contains(errs, "injected crash after discard public-key removal") {
		t.Fatalf("discard recovery crash: code %d err %q", code, errs)
	}
	if _, err := os.Stat(nextPubPath); !os.IsNotExist(err) {
		t.Fatalf("staged public key survived crash after its removal: %v", err)
	}
	if _, err := os.Stat(rr.RequestPath); err != nil {
		t.Fatalf("supporting request was removed before crash: %v", err)
	}

	// Retry finishes because the request evidence is still present, and a
	// subsequent request must not hit ErrStagedConflict.
	code, out, errs = f.request(t, "agent-a", "rule-send", "--discard-staged")
	if code != ExitOK {
		t.Fatalf("discard retry after recovery crash: code %d out %q err %q", code, out, errs)
	}
	if _, err := os.Stat(rr.RequestPath); !os.IsNotExist(err) {
		t.Fatalf("retired-key staged request survived retry: %v", err)
	}
	code, out, errs = f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatalf("subsequent caller request: code %d out %q err %q", code, out, errs)
	}
	var rr2 struct {
		CallerKey string `json:"caller_key"`
	}
	if err := json.Unmarshal([]byte(out), &rr2); err != nil {
		t.Fatalf("subsequent request json: %v\n%s", err, out)
	}
	if rr2.CallerKey == rr.CallerKey {
		t.Fatal("subsequent request reused the discarded caller key")
	}
}

func TestProtectedCallerDiscardCrashAfterRetirementReconcilesOrphanPub(t *testing.T) {
	f := newCallerFixture(t)
	nextPath, nextPubPath := keygenStagedCaller(t, f, "agent-a")
	staged, err := identity.LoadEd25519(nextPath)
	if err != nil {
		t.Fatal(err)
	}
	fp := identity.Fingerprint(staged.Public().(ed25519.PublicKey))
	retired := delegationcaller.RetiredKeyPath(f.dir, fp)
	code, out, errs := f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatalf("caller request: code %d out %q err %q", code, out, errs)
	}
	if err := os.MkdirAll(delegationcaller.RetiredDir(f.dir), 0o700); err != nil {
		t.Fatal(err)
	}
	// Simulate a crash after private-key retirement but before the matching
	// public key was removed: only the orphaned .next.pub remains staged.
	if err := os.Rename(nextPath, retired); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(nextPubPath); err != nil {
		t.Fatalf("staged public key missing in orphan setup: %v", err)
	}

	code, out, errs = f.request(t, "agent-a", "rule-send", "--discard-staged")
	if code != ExitOK {
		t.Fatalf("discard retry with retired key and orphan .next.pub: code %d out %q err %q", code, out, errs)
	}
	if res := decodeDiscardResult(t, out); !res.Discarded || res.CallerFingerprint != fp || res.RetiredPath != retired {
		t.Fatalf("matching orphan .next.pub retry result = %+v, want fp %s path %s", res, fp, retired)
	}
	if _, err := os.Stat(nextPubPath); !os.IsNotExist(err) {
		t.Fatalf("matching orphan .next.pub survived retirement reconciliation: %v", err)
	}
	if _, err := os.Stat(retired); err != nil {
		t.Fatalf("retired key missing after reconciliation: %v", err)
	}
	if matches, _ := filepath.Glob(filepath.Join(delegationcaller.StagingDir(f.dir), "*.json")); len(matches) != 0 {
		t.Fatalf("staged requests survived reconciliation: %v", matches)
	}

	code, out, errs = f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatalf("subsequent caller request after retirement reconciliation: code %d out %q err %q", code, out, errs)
	}
	if _, err := os.Stat(nextPath); err != nil {
		t.Fatalf("subsequent request did not stage a new key: %v", err)
	}
}

func TestProtectedCallerDiscardCrashAfterStagedRequestRemoval(t *testing.T) {
	f := newCallerFixture(t)
	keygenStagedCaller(t, f, "agent-a")
	nextPath := delegationcaller.CallerNextKeyPath(f.dir, "agent-a")
	nextPubPath := delegationcaller.CallerNextPubPath(f.dir, "agent-a")
	code, out, errs := f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatalf("caller request: code %d out %q err %q", code, out, errs)
	}
	var rr struct {
		CallerKey string `json:"caller_key"`
	}
	if err := json.Unmarshal([]byte(out), &rr); err != nil {
		t.Fatalf("request json: %v\n%s", err, out)
	}

	crash := errors.New("injected crash after discard request removal")
	restore := delegationcaller.InjectFaultAfterDiscardRequestRemoval(func() error { return crash })
	code, out, errs = f.request(t, "agent-a", "rule-send", "--discard-staged")
	restore()
	if code == ExitOK || !strings.Contains(errs, "injected crash after discard request removal") {
		t.Fatalf("discard crash after request removal: code %d out %q err %q", code, out, errs)
	}
	if matches, _ := filepath.Glob(filepath.Join(delegationcaller.StagingDir(f.dir), "*.json")); len(matches) != 0 {
		t.Fatalf("staged requests survived request-removal crash: %v", matches)
	}
	if _, err := os.Stat(nextPath); err != nil {
		t.Fatalf("staged private key missing after request-removal crash: %v", err)
	}
	if _, err := os.Stat(nextPubPath); err != nil {
		t.Fatalf("staged public key missing after request-removal crash: %v", err)
	}

	code, out, errs = f.request(t, "agent-a", "rule-send", "--discard-staged")
	if code != ExitOK {
		t.Fatalf("discard retry after request removal crash: code %d out %q err %q", code, out, errs)
	}
	if _, err := os.Stat(nextPath); !os.IsNotExist(err) {
		t.Fatalf(".next private key survived retry: %v", err)
	}
	if _, err := os.Stat(nextPubPath); !os.IsNotExist(err) {
		t.Fatalf(".next public key survived retry: %v", err)
	}

	code, out, errs = f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatalf("subsequent caller request: code %d out %q err %q", code, out, errs)
	}
	var rr2 struct {
		CallerKey string `json:"caller_key"`
	}
	if err := json.Unmarshal([]byte(out), &rr2); err != nil {
		t.Fatalf("request json: %v\n%s", err, out)
	}
	if rr2.CallerKey == rr.CallerKey {
		t.Fatal("subsequent request reused the discarded caller key")
	}
	f.initWithPolicyForCaller(t, rr2.CallerKey)
}

func TestProtectedCallerDiscardCrashAfterPrivateRetirement(t *testing.T) {
	f := newCallerFixture(t)
	nextPath, nextPubPath := keygenStagedCaller(t, f, "agent-a")
	staged, err := identity.LoadEd25519(nextPath)
	if err != nil {
		t.Fatal(err)
	}
	oldKey := identity.SignKeyString(staged.Public().(ed25519.PublicKey))
	fp := identity.Fingerprint(staged.Public().(ed25519.PublicKey))
	retired := delegationcaller.RetiredKeyPath(f.dir, fp)
	code, out, errs := f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatalf("caller request: code %d out %q err %q", code, out, errs)
	}

	crash := errors.New("injected crash after discard retirement")
	restore := delegationcaller.InjectFaultAfterDiscardRetirement(func() error { return crash })
	code, out, errs = f.request(t, "agent-a", "rule-send", "--discard-staged")
	restore()
	if code == ExitOK || !strings.Contains(errs, "injected crash after discard retirement") {
		t.Fatalf("discard crash after retirement: code %d out %q err %q", code, out, errs)
	}
	if _, err := os.Stat(nextPath); !os.IsNotExist(err) {
		t.Fatalf("staged private key survived retirement: %v", err)
	}
	if _, err := os.Stat(nextPubPath); !os.IsNotExist(err) {
		t.Fatalf("staged public key survived retirement: %v", err)
	}
	if _, err := os.Stat(retired); err != nil {
		t.Fatalf("retired key missing after retirement crash: %v", err)
	}
	if matches, _ := filepath.Glob(filepath.Join(delegationcaller.StagingDir(f.dir), "*.json")); len(matches) != 0 {
		t.Fatalf("staged requests survived retirement crash: %v", matches)
	}

	// Retry is idempotent even though both staged key files and requests are gone.
	code, out, errs = f.request(t, "agent-a", "rule-send", "--discard-staged")
	if code != ExitOK {
		t.Fatalf("discard retry after retirement crash: code %d out %q err %q", code, out, errs)
	}

	code, out, errs = f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatalf("subsequent caller request: code %d out %q err %q", code, out, errs)
	}
	var rr struct {
		CallerKey string `json:"caller_key"`
	}
	if err := json.Unmarshal([]byte(out), &rr); err != nil {
		t.Fatalf("request json: %v\n%s", err, out)
	}
	if rr.CallerKey == oldKey {
		t.Fatal("subsequent request reused the retired caller key")
	}
	if _, err := os.Stat(nextPath); err != nil {
		t.Fatalf("subsequent request did not stage a new key: %v", err)
	}
	f.initWithPolicyForCaller(t, rr.CallerKey)
}

type discardResult struct {
	Agent             string `json:"agent"`
	CallerFingerprint string `json:"caller_fingerprint"`
	Discarded         bool   `json:"discarded"`
	RetiredPath       string `json:"retired_path"`
}

func decodeDiscardResult(t *testing.T, out string) discardResult {
	t.Helper()
	var res discardResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("discard json: %v\n%s", err, out)
	}
	return res
}

func TestProtectedCallerDiscardDoesNotClaimOtherAgentsRetiredKey(t *testing.T) {
	f := newCallerFixture(t)
	nextPath, _ := keygenStagedCaller(t, f, "agent-a")
	staged, err := identity.LoadEd25519(nextPath)
	if err != nil {
		t.Fatal(err)
	}
	fp := identity.Fingerprint(staged.Public().(ed25519.PublicKey))
	retired := delegationcaller.RetiredKeyPath(f.dir, fp)
	if code, out, errs := f.request(t, "agent-a", "rule-send"); code != ExitOK {
		t.Fatalf("caller request: code %d out %q err %q", code, out, errs)
	}
	code, out, errs := f.request(t, "agent-a", "rule-send", "--discard-staged")
	if code != ExitOK {
		t.Fatalf("discard agent-a: code %d out %q err %q", code, out, errs)
	}
	if res := decodeDiscardResult(t, out); res.CallerFingerprint != fp || res.RetiredPath != retired {
		t.Fatalf("agent-a discard result = %+v, want fp %s path %s", res, fp, retired)
	}

	// Agent-b has never staged a key. Discarding it must not claim agent-a's
	// retired key from the shared retirement directory.
	code, out, errs = f.request(t, "agent-a2", "rule-send", "--discard-staged")
	if code != ExitOK {
		t.Fatalf("discard agent-a2: code %d out %q err %q", code, out, errs)
	}
	res := decodeDiscardResult(t, out)
	if !res.Discarded || res.CallerFingerprint != "" || res.RetiredPath != "" {
		t.Fatalf("agent-a2 discard claimed a key: %+v", res)
	}
	if strings.Contains(out, fp) || strings.Contains(out, retired) {
		t.Fatalf("agent-a2 discard output claimed agent-a's key: %s", out)
	}
	if _, err := os.Stat(retired); err != nil {
		t.Fatalf("agent-a retired key changed by agent-a2 discard: %v", err)
	}
}

func TestProtectedCallerDiscardRetryWithTwoRetiredKeysClaimsNeither(t *testing.T) {
	f := newCallerFixture(t)
	type retiredKey struct {
		fp   string
		path string
	}
	var retiredKeys []retiredKey
	for i := 0; i < 2; i++ {
		nextPath, _ := keygenStagedCaller(t, f, "agent-a")
		staged, err := identity.LoadEd25519(nextPath)
		if err != nil {
			t.Fatal(err)
		}
		fp := identity.Fingerprint(staged.Public().(ed25519.PublicKey))
		retired := delegationcaller.RetiredKeyPath(f.dir, fp)
		if code, out, errs := f.request(t, "agent-a", "rule-send"); code != ExitOK {
			t.Fatalf("caller request %d: code %d out %q err %q", i, code, out, errs)
		}
		code, out, errs := f.request(t, "agent-a", "rule-send", "--discard-staged")
		if code != ExitOK {
			t.Fatalf("discard %d: code %d out %q err %q", i, code, out, errs)
		}
		if res := decodeDiscardResult(t, out); res.CallerFingerprint != fp || res.RetiredPath != retired {
			t.Fatalf("discard %d result = %+v, want fp %s path %s", i, res, fp, retired)
		}
		retiredKeys = append(retiredKeys, retiredKey{fp: fp, path: retired})
	}
	if retiredKeys[0].fp == retiredKeys[1].fp {
		t.Fatal("two discards produced the same retired fingerprint")
	}
	code, out, errs := f.request(t, "agent-a", "rule-send", "--discard-staged")
	if code != ExitOK {
		t.Fatalf("retry discard with two retired keys: code %d out %q err %q", code, out, errs)
	}
	res := decodeDiscardResult(t, out)
	if !res.Discarded || res.CallerFingerprint != "" || res.RetiredPath != "" {
		t.Fatalf("retry with two retired keys claimed a key: %+v", res)
	}
	for _, rk := range retiredKeys {
		if strings.Contains(out, rk.fp) || strings.Contains(out, rk.path) {
			t.Fatalf("retry output claimed retired key %s: %s", rk.fp, out)
		}
		if _, err := os.Stat(rk.path); err != nil {
			t.Fatalf("retired key %s changed by retry: %v", rk.fp, err)
		}
	}
}

func TestProtectedCallerDiscardRetryAfterSuccessClaimsNothing(t *testing.T) {
	f := newCallerFixture(t)
	nextPath, _ := keygenStagedCaller(t, f, "agent-a")
	staged, err := identity.LoadEd25519(nextPath)
	if err != nil {
		t.Fatal(err)
	}
	fp := identity.Fingerprint(staged.Public().(ed25519.PublicKey))
	retired := delegationcaller.RetiredKeyPath(f.dir, fp)
	if code, out, errs := f.request(t, "agent-a", "rule-send"); code != ExitOK {
		t.Fatalf("caller request: code %d out %q err %q", code, out, errs)
	}
	code, out, errs := f.request(t, "agent-a", "rule-send", "--discard-staged")
	if code != ExitOK {
		t.Fatalf("discard: code %d out %q err %q", code, out, errs)
	}
	first := decodeDiscardResult(t, out)
	if !first.Discarded || first.CallerFingerprint != fp || first.RetiredPath != retired {
		t.Fatalf("first discard result = %+v, want fp %s path %s", first, fp, retired)
	}
	if _, err := os.Stat(retired); err != nil {
		t.Fatalf("retired key missing after discard: %v", err)
	}

	code, out, errs = f.request(t, "agent-a", "rule-send", "--discard-staged")
	if code != ExitOK {
		t.Fatalf("retry discard: code %d out %q err %q", code, out, errs)
	}
	retry := decodeDiscardResult(t, out)
	if !retry.Discarded || retry.CallerFingerprint != "" || retry.RetiredPath != "" {
		t.Fatalf("retry discard claimed a fingerprint/path: %+v", retry)
	}
	if strings.Contains(out, fp) || strings.Contains(out, retired) {
		t.Fatalf("retry discard output claimed the retired key: %s", out)
	}
}

func TestProtectedCallerDiscardRecoversRetiredKeyStagedRequest(t *testing.T) {
	f := newCallerFixture(t)
	nextPath, nextPubPath := keygenStagedCaller(t, f, "agent-a")
	staged, err := identity.LoadEd25519(nextPath)
	if err != nil {
		t.Fatal(err)
	}
	oldKey := identity.SignKeyString(staged.Public().(ed25519.PublicKey))
	fp := identity.Fingerprint(staged.Public().(ed25519.PublicKey))
	retired := delegationcaller.RetiredKeyPath(f.dir, fp)
	code, out, errs := f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatalf("caller request: code %d out %q err %q", code, out, errs)
	}
	var rr struct {
		CallerKey   string `json:"caller_key"`
		RequestPath string `json:"request_path"`
	}
	if err := json.Unmarshal([]byte(out), &rr); err != nil {
		t.Fatalf("request json: %v\n%s", err, out)
	}
	if err := os.MkdirAll(delegationcaller.RetiredDir(f.dir), 0o700); err != nil {
		t.Fatal(err)
	}
	// Simulate the legacy crash after private-key retirement but before request
	// cleanup: both staged key files are absent and the old request remains.
	if err := os.Rename(nextPath, retired); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(nextPubPath); err != nil {
		t.Fatal(err)
	}

	// Add an unrelated valid request for another key and a malformed request;
	// both must be preserved by reconciliation.
	keys, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	_, foreignPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	foreign := &delegationcaller.Request{
		V: 1, Type: delegationcaller.RequestType, Domain: "example.test",
		SubjectNode: "n1", Agent: "agent-a",
		CallerKey: identity.SignKeyString(foreignPriv.Public().(ed25519.PublicKey)),
		RuleID:    "rule-send", Challenge: strings.Repeat("ab", 32),
		ChallengeID: "foreign-request", ExpiresAt: formatTime(time.Now().UTC().Add(time.Hour)),
	}
	foreignRaw, err := delegationcaller.SignRequest(foreign, foreignPriv, keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	foreignPath := filepath.Join(delegationcaller.StagingDir(f.dir), "foreign.json")
	if err := os.WriteFile(foreignPath, foreignRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	malformedPath := filepath.Join(delegationcaller.StagingDir(f.dir), "malformed.json")
	malformedRaw := []byte(`{"not":"a request"}`)
	if err := os.WriteFile(malformedPath, malformedRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, errs = f.request(t, "agent-a", "rule-send", "--discard-staged")
	if code != ExitOK {
		t.Fatalf("discard recovery with retired key request: code %d out %q err %q", code, out, errs)
	}
	if _, err := os.Stat(rr.RequestPath); !os.IsNotExist(err) {
		t.Fatalf("retired-key staged request survived reconciliation: %v", err)
	}
	if got, err := os.ReadFile(foreignPath); err != nil || !bytes.Equal(got, foreignRaw) {
		t.Fatalf("unrelated request was not preserved: got %q err %v", got, err)
	}
	if got, err := os.ReadFile(malformedPath); err != nil || !bytes.Equal(got, malformedRaw) {
		t.Fatalf("malformed request was not preserved: got %q err %v", got, err)
	}
	if err := os.Remove(foreignPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(malformedPath); err != nil {
		t.Fatal(err)
	}

	code, out, errs = f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatalf("subsequent caller request: code %d out %q err %q", code, out, errs)
	}
	var rr2 struct {
		CallerKey string `json:"caller_key"`
	}
	if err := json.Unmarshal([]byte(out), &rr2); err != nil {
		t.Fatalf("request json: %v\n%s", err, out)
	}
	if rr2.CallerKey == oldKey || rr2.CallerKey == rr.CallerKey {
		t.Fatal("subsequent request reused the retired caller key")
	}
	f.initWithPolicyForCaller(t, rr2.CallerKey)
}

func TestProtectedCallerNewRequestReconcilesRetiredKeyStagedRequest(t *testing.T) {
	f := newCallerFixture(t)
	nextPath, nextPubPath := keygenStagedCaller(t, f, "agent-a")
	staged, err := identity.LoadEd25519(nextPath)
	if err != nil {
		t.Fatal(err)
	}
	fp := identity.Fingerprint(staged.Public().(ed25519.PublicKey))
	retired := delegationcaller.RetiredKeyPath(f.dir, fp)
	code, out, errs := f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatalf("caller request: code %d out %q err %q", code, out, errs)
	}
	if err := os.MkdirAll(delegationcaller.RetiredDir(f.dir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(nextPath, retired); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(nextPubPath); err != nil {
		t.Fatal(err)
	}

	// A fresh request without an explicit discard retry must still reconcile
	// the legacy retired-key request so init is not blocked.
	code, out, errs = f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatalf("subsequent caller request: code %d out %q err %q", code, out, errs)
	}
	var rr struct {
		CallerKey string `json:"caller_key"`
	}
	if err := json.Unmarshal([]byte(out), &rr); err != nil {
		t.Fatalf("request json: %v\n%s", err, out)
	}
	if matches, _ := filepath.Glob(filepath.Join(delegationcaller.StagingDir(f.dir), "*.json")); len(matches) != 1 {
		t.Fatalf("staged requests after new request = %v, want 1", matches)
	}
	f.initWithPolicyForCaller(t, rr.CallerKey)
}

func TestProtectedCallerDiscardPreservesMalformedAndUnrelatedNextPub(t *testing.T) {
	type setupCase struct {
		name       string
		writePub   func(t *testing.T, f *callerFixture, pubPath string) []byte
		keepPriv   bool
		wantOK     bool
		wantRetire bool
	}
	unrelatedSetup := func(t *testing.T, f *callerFixture, pubPath string) []byte {
		_, otherPub := keygenStagedCaller(t, f, "agent-a2")
		raw, err := os.ReadFile(otherPub)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pubPath, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	malformedSetup := func(t *testing.T, f *callerFixture, pubPath string) []byte {
		raw := []byte("not a valid ed25519 public key\n")
		if err := os.WriteFile(pubPath, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	cases := []setupCase{
		{name: "malformed pub with staged key", writePub: malformedSetup, keepPriv: true, wantOK: true, wantRetire: true},
		{name: "unrelated pub with staged key", writePub: unrelatedSetup, keepPriv: true, wantOK: true, wantRetire: true},
		{name: "malformed pub without staged key", writePub: malformedSetup, keepPriv: false, wantOK: true, wantRetire: false},
		{name: "unrelated pub without staged key", writePub: unrelatedSetup, keepPriv: false, wantOK: true, wantRetire: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newCallerFixture(t)
			nextPath, nextPubPath := keygenStagedCaller(t, f, "agent-a")
			staged, err := identity.LoadEd25519(nextPath)
			if err != nil {
				t.Fatal(err)
			}
			fp := identity.Fingerprint(staged.Public().(ed25519.PublicKey))
			retired := delegationcaller.RetiredKeyPath(f.dir, fp)
			code, out, errs := f.request(t, "agent-a", "rule-send")
			if code != ExitOK {
				t.Fatalf("caller request: code %d out %q err %q", code, out, errs)
			}
			preserved := tc.writePub(t, f, nextPubPath)
			if !tc.keepPriv {
				if err := os.Remove(nextPath); err != nil {
					t.Fatal(err)
				}
			}

			code, out, errs = f.request(t, "agent-a", "rule-send", "--discard-staged")
			if tc.wantOK && code != ExitOK {
				t.Fatalf("discard: code %d out %q err %q", code, out, errs)
			}
			if !tc.wantOK && code == ExitOK {
				t.Fatalf("discard unexpectedly succeeded: out %q", out)
			}
			got, err := os.ReadFile(nextPubPath)
			if err != nil || !bytes.Equal(got, preserved) {
				t.Fatalf(".next.pub was not preserved: got %q err %v want %q", got, err, preserved)
			}
			if _, err := os.Stat(nextPath); !os.IsNotExist(err) {
				t.Fatalf(".next private key still present: %v", err)
			}
			_, rerr := os.Stat(retired)
			if tc.wantRetire && rerr != nil {
				t.Fatalf("retired key missing after discard: %v", rerr)
			}
			if !tc.wantRetire && !os.IsNotExist(rerr) {
				t.Fatalf("retired key present for refused discard: %v", rerr)
			}
		})
	}
}

func TestProtectedCallerDiscardRetryDoesNotAttributeOtherAgentsRetiredKeyFromNextPub(t *testing.T) {
	f := newCallerFixture(t)
	aNext, aPub := keygenStagedCaller(t, f, "agent-a")
	_, bPub := keygenStagedCaller(t, f, "agent-a2")
	aPriv, err := identity.LoadEd25519(aNext)
	if err != nil {
		t.Fatal(err)
	}
	aFP := identity.Fingerprint(aPriv.Public().(ed25519.PublicKey))
	aRetired := delegationcaller.RetiredKeyPath(f.dir, aFP)
	bPriv, err := identity.LoadEd25519(delegationcaller.CallerNextKeyPath(f.dir, "agent-a2"))
	if err != nil {
		t.Fatal(err)
	}
	bFP := identity.Fingerprint(bPriv.Public().(ed25519.PublicKey))
	bRetired := delegationcaller.RetiredKeyPath(f.dir, bFP)
	aPubRaw, err := os.ReadFile(aPub)
	if err != nil {
		t.Fatal(err)
	}

	// Replace agent-a2's unrelated .next.pub with agent-a's public key.
	if err := os.WriteFile(bPub, aPubRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := f.request(t, "agent-a", "rule-send", "--discard-staged"); code != ExitOK {
		t.Fatalf("discard agent-a: code %d out %q err %q", code, out, errs)
	}
	aRetiredBefore, err := os.ReadFile(aRetired)
	if err != nil {
		t.Fatal(err)
	}
	if code, out, errs := f.request(t, "agent-a2", "rule-send", "--discard-staged"); code != ExitOK {
		t.Fatalf("discard agent-a2: code %d out %q err %q", code, out, errs)
	}
	if got, err := os.ReadFile(bPub); err != nil || !bytes.Equal(got, aPubRaw) {
		t.Fatalf("agent-a2 discard changed unrelated .next.pub: got %q err %v want %q", got, err, aPubRaw)
	}

	// Retrying agent-a2's discard must not attribute agent-a's retired key or
	// remove the unrelated .next.pub from its content alone.
	code, out, errs := f.request(t, "agent-a2", "rule-send", "--discard-staged")
	if code != ExitOK {
		t.Fatalf("retry discard agent-a2: code %d out %q err %q", code, out, errs)
	}
	res := decodeDiscardResult(t, out)
	if !res.Discarded || res.CallerFingerprint != "" || res.RetiredPath != "" {
		t.Fatalf("agent-a2 retry claimed a fingerprint/retirement path: %+v", res)
	}
	for _, claimed := range []string{aFP, aRetired, bFP, bRetired} {
		if strings.Contains(out, claimed) {
			t.Fatalf("agent-a2 retry output claimed %s: %s", claimed, out)
		}
	}
	if got, err := os.ReadFile(bPub); err != nil || !bytes.Equal(got, aPubRaw) {
		t.Fatalf("unrelated .next.pub was not preserved on retry: got %q err %v want %q", got, err, aPubRaw)
	}
	aRetiredAfter, err := os.ReadFile(aRetired)
	if err != nil || !bytes.Equal(aRetiredBefore, aRetiredAfter) {
		t.Fatalf("agent-a retired key changed by agent-a2 retry: err %v", err)
	}
	if _, err := os.Stat(bRetired); err != nil {
		t.Fatalf("agent-a2 retired key missing after discard: %v", err)
	}
}

func TestProtectedCallerStagingInitVerification(t *testing.T) {
	// Verified staged request is listed in begin and moved to protected.
	f := newCallerFixture(t)
	code, out, errs := f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	var rr struct {
		CallerKey     string `json:"caller_key"`
		RequestDigest string `json:"request_digest"`
		RequestPath   string `json:"request_path"`
	}
	_ = json.Unmarshal([]byte(out), &rr)
	cand := f.policyWithRule(rr.CallerKey)
	candPath := f.writeCandidate(t, cand)
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--data-dir", f.dir)
	digest := extractField(out+errs, "approval_digest:")
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--confirm", digest, "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	if rawApp, rerr := os.ReadFile(filepath.Join(f.dir, "caller-approval.json")); rerr == nil {
		_ = os.WriteFile(filepath.Join(f.approvalsDir, "caller-approval.json"), rawApp, 0o644)
	}
	code, out, errs = f.signPolicy(t, cand, "--approvals", f.approvalsDir, "--out", filepath.Join(f.dir, "policy-signed.json"))
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	kid := identity.Fingerprint(f.policyPub)
	code, out, errs = runCLI(t, "protected", "init", "--roles", "sender",
		"--expect-policy-kid", kid, "--policy", filepath.Join(f.dir, "policy-signed.json"),
		"--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("init staged: %d %s %s", code, out, errs)
	}
	// begin lists digest and file moved to protected/caller-requests.
	m, err := delegationprovisioning.Open(f.dir, "n1", loadInitNodeKey(t, f.dir))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Begin().StagedRequestDigests) != 1 || m.Begin().StagedRequestDigests[0] != rr.RequestDigest {
		t.Fatalf("begin staged digests = %v want %s", m.Begin().StagedRequestDigests, rr.RequestDigest)
	}
	matches, _ := filepath.Glob(filepath.Join(delegationcaller.CallerRequestsDir(f.dir), "*.json"))
	if len(matches) != 1 {
		t.Fatalf("protected caller requests = %v", matches)
	}
	// Tampered staged file refuses init.
	f2 := newCallerFixture(t)
	code, out, errs = f2.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	var rr2 struct {
		CallerKey   string `json:"caller_key"`
		RequestPath string `json:"request_path"`
	}
	_ = json.Unmarshal([]byte(out), &rr2)
	raw, _ := os.ReadFile(rr2.RequestPath)
	raw[len(raw)-1] = ' '
	_ = os.WriteFile(rr2.RequestPath, raw, 0o600)
	cand2 := f2.policyWithRule(rr2.CallerKey)
	_ = cand2
	signed2, serr := delegationpolicy.Sign(&cand2, f2.policyPriv)
	if serr != nil {
		t.Fatal(serr)
	}
	signed2Path := filepath.Join(f2.dir, "policy-signed.json")
	if err := os.WriteFile(signed2Path, signed2, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errs = runCLI(t, "protected", "init", "--roles", "sender",
		"--expect-policy-kid", identity.Fingerprint(f2.policyPub), "--policy", signed2Path,
		"--data-dir", f2.dir)
	if code == ExitOK {
		t.Fatal("init accepted tampered staged request")
	}
	if _, err := os.Stat(delegationprovisioning.ManifestPath(f2.dir)); !os.IsNotExist(err) {
		t.Fatal("refused init wrote a manifest")
	}
	_ = jcs.Marshal
}

func TestProtectedCallerDeletedRecordRepairAndRotationDisable(t *testing.T) {
	f := newCallerFixture(t)
	fl := f.fullFlow(t, "agent-a", "rule-send")
	keys, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	// Delete the activation record; --repair rebuilds it from the audit event.
	recPath := delegationcaller.ActivationRecordPath(f.dir, fl.callerFP)
	if err := os.Remove(recPath); err != nil {
		t.Fatal(err)
	}
	// Missing record makes the caller key unavailable.
	policy, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	rule := policy.Rules[0]
	if _, err := delegationcaller.LoadRuleCallerKey(f.dir, "n1", keys.Sign, f.policyPub, policy, &rule); !errors.Is(err, delegationcaller.ErrCallerKeyNotActivated) {
		t.Fatalf("missing record loader error = %v, want caller_key_not_activated", err)
	}
	code, out, errs := runCLI(t, "protected", "caller", "activate", "--approval", fl.approvalPath,
		"--reason", "register", "--repair", "--data-dir", f.dir, "--json")
	if code != ExitOK || !strings.Contains(out, `"repaired"`) || !strings.Contains(out, "true") {
		t.Fatalf("repair: %d %s %s", code, out, errs)
	}
	if _, err := os.Stat(recPath); err != nil {
		t.Fatalf("repaired record missing: %v", err)
	}
	if _, err := delegationcaller.LoadRuleCallerKey(f.dir, "n1", keys.Sign, f.policyPub, policy, &rule); err != nil {
		t.Fatalf("load after repair: %v", err)
	}
	// Issuer rotation successor: same scope, new issuer key, no new approval.
	next := f.policyWithRule(fl.callerKey)
	next.Seq = 2
	next.Prev = mustPolicyDigest(t, policy)
	_, newIssuerPriv, _ := ed25519.GenerateKey(rand.Reader)
	next.Rules[0].IssuerKey = identity.SignKeyString(newIssuerPriv.Public().(ed25519.PublicKey))
	// policy sign requires --prev for successor.
	prevPath := fl.policyPath
	code, out, errs = f.signPolicy(t, next, "--prev", prevPath, "--out", filepath.Join(f.dir, "policy2.json"))
	if code != ExitOK {
		t.Fatalf("sign rotation: %d %s %s", code, out, errs)
	}
	code, out, errs = runCLI(t, "protected", "policy", "install", "--in", filepath.Join(f.dir, "policy2.json"),
		"--reason", "issuer_rotation", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("install rotation: %d %s %s", code, out, errs)
	}
	if _, err := delegationcaller.LoadRuleCallerKey(f.dir, "n1", keys.Sign, f.policyPub, policy, &rule); err != nil {
		t.Fatalf("old rule pointer after rotation: %v", err)
	}
	policy2, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	rule2 := policy2.Rules[0]
	if _, err := delegationcaller.LoadRuleCallerKey(f.dir, "n1", keys.Sign, f.policyPub, policy2, &rule2); err != nil {
		t.Fatalf("load after issuer rotation: %v", err)
	}
	// Recovery P1-P5 verifies the record after issuer rotation.
	code, out, errs = runCLI(t, "protected", "recover", "--admin", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("recover after issuer rotation: %d %s %s", code, out, errs)
	}
	// Emergency disablement successor: disabled rule, same scope.
	disabled := next
	disabled.Seq = 3
	disabled.Prev = mustPolicyDigest(t, policy2)
	disabled.Rules = append([]delegationpolicy.Rule(nil), next.Rules...)
	disabled.Rules[0].Enabled = false
	code, out, errs = f.signPolicy(t, disabled, "--prev", filepath.Join(f.dir, "policy2.json"),
		"--out", filepath.Join(f.dir, "policy3.json"))
	if code != ExitOK {
		t.Fatalf("sign disable: %d %s %s", code, out, errs)
	}
	code, out, errs = runCLI(t, "protected", "policy", "install", "--in", filepath.Join(f.dir, "policy3.json"),
		"--reason", "emergency_disable", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("install disable: %d %s %s", code, out, errs)
	}
	policy3, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	rule3 := policy3.Rules[0]
	if _, err := delegationcaller.LoadRuleCallerKey(f.dir, "n1", keys.Sign, f.policyPub, policy3, &rule3); err != nil {
		t.Fatalf("load after disablement: %v", err)
	}
	code, out, errs = runCLI(t, "protected", "recover", "--admin", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("recover after disablement: %d %s %s", code, out, errs)
	}
}

func mustPolicyDigest(t *testing.T, p *delegationpolicy.Policy) string {
	t.Helper()
	d, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestProtectedCallerReplayUnderSameChallengeIDRefused(t *testing.T) {
	f := newCallerFixture(t)
	code, out, errs := f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	var rr struct {
		CallerKey   string `json:"caller_key"`
		RequestPath string `json:"request_path"`
	}
	_ = json.Unmarshal([]byte(out), &rr)
	cand := f.policyWithRule(rr.CallerKey)
	candPath := f.writeCandidate(t, cand)
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--data-dir", f.dir)
	digest := extractField(out+errs, "approval_digest:")
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--confirm", digest, "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	// Same challenge id, different candidate and correctly confirmed new digest => replay.
	other := cand
	other.Rules = append([]delegationpolicy.Rule(nil), cand.Rules...)
	other.Rules[0].MaxLifetimeSeconds = 30
	otherPath := f.writeCandidate(t, other)
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", otherPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--data-dir", f.dir)
	digest2 := extractField(out+errs, "approval_digest:")
	if digest2 == digest || digest2 == "" {
		t.Fatalf("altered candidate digest = %q, first %q", digest2, digest)
	}
	code, _, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", otherPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--confirm", digest2, "--data-dir", f.dir)
	if code == ExitOK || !strings.Contains(errs, "replay") {
		t.Fatalf("replay: code %d stderr %q", code, errs)
	}
	// Truncated ledger tail refuses and stays untouched.
	ledger := delegationcaller.LedgerPath(f.dir)
	raw, err := os.ReadFile(ledger)
	if err != nil {
		t.Fatal(err)
	}
	truncated := append(append([]byte(nil), raw...), []byte(`{"challenge_id":`)...)
	if err := os.WriteFile(ledger, truncated, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--confirm", digest, "--data-dir", f.dir)
	if code == ExitOK || !strings.Contains(errs, "truncated") {
		t.Fatalf("truncated ledger: code %d stderr %q", code, errs)
	}
	after, _ := os.ReadFile(ledger)
	if !bytes.Equal(after, truncated) {
		t.Fatal("truncated ledger was modified")
	}
}

func TestProtectedCallerRequestCrashAndLedgerCrashResume(t *testing.T) {
	f := newCallerFixture(t)
	crash := errors.New("injected crash")
	restore := delegationcaller.InjectFaultAfterNextKey(func() error { return crash })
	code, _, errs := f.request(t, "agent-a", "rule-send")
	restore()
	if code == ExitOK || !strings.Contains(errs, "injected crash") {
		t.Fatalf("request crash after .next: code %d stderr %q", code, errs)
	}
	stagedPath := delegationcaller.CallerNextKeyPath(f.dir, "agent-a")
	firstKey, err := os.ReadFile(stagedPath)
	if err != nil {
		t.Fatalf(".next key not created before crash: %v", err)
	}
	if matches, _ := filepath.Glob(filepath.Join(delegationcaller.StagingDir(f.dir), "*.json")); len(matches) != 0 {
		t.Fatalf("crash after .next wrote requests: %v", matches)
	}
	code, out, errs := f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatalf("request resume: %d %s %s", code, out, errs)
	}
	secondKey, _ := os.ReadFile(stagedPath)
	if !bytes.Equal(firstKey, secondKey) {
		t.Fatal("request resume did not reuse the valid staged key")
	}
	var rr struct {
		CallerKey   string `json:"caller_key"`
		RequestPath string `json:"request_path"`
	}
	_ = json.Unmarshal([]byte(out), &rr)
	cand := f.policyWithRule(rr.CallerKey)
	candPath := f.writeCandidate(t, cand)
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--data-dir", f.dir)
	digest := extractField(out+errs, "approval_digest:")
	restore = delegationcaller.InjectFaultAfterLedgerAppend(func(string) error { return crash })
	code, _, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--confirm", digest, "--data-dir", f.dir)
	restore()
	if code == ExitOK || !strings.Contains(errs, "injected crash") {
		t.Fatalf("approve crash after ledger: code %d stderr %q", code, errs)
	}
	if _, err := os.Stat(filepath.Join(f.dir, "caller-approval.json")); !os.IsNotExist(err) {
		t.Fatalf("caller-approval.json written before crash boundary: %v", err)
	}
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--confirm", digest, "--data-dir", f.dir, "--json")
	if code != ExitOK || !strings.Contains(out, "true") {
		t.Fatalf("approve resume after ledger crash: %d %s %s", code, out, errs)
	}
	if _, err := os.Stat(filepath.Join(f.dir, "caller-approval.json")); err != nil {
		t.Fatalf("caller-approval.json missing after resume: %v", err)
	}
}

func TestProtectedCallerActivationCrashEachStepAndRecovery(t *testing.T) {
	steps := []struct {
		name string
		set  func(func() error) func()
	}{
		{"after pending write", func(fn func() error) func() { return delegationcaller.InjectFaultAfterPendingWrite(fn) }},
		{"after record write", func(fn func() error) func() { return delegationcaller.InjectFaultAfterRecordWrite(fn) }},
		{"after stage rename", func(fn func() error) func() { return delegationcaller.InjectFaultAfterStageRename(fn) }},
		{"after event append", func(fn func() error) func() { return delegationcaller.InjectFaultAfterEventAppend(fn) }},
		{"after request remove", func(fn func() error) func() { return delegationcaller.InjectFaultAfterRequestRemove(fn) }},
	}
	for _, tc := range steps {
		t.Run(tc.name+" rerun", func(t *testing.T) {
			f := newCallerFixture(t)
			fl := f.prepareFlow(t, "agent-a", "rule-send")
			crash := errors.New("injected crash")
			restore := tc.set(func() error { return crash })
			code, _, errs := runCLI(t, "protected", "caller", "activate",
				"--approval", fl.approvalPath, "--reason", "register", "--data-dir", f.dir)
			restore()
			if code == ExitOK || !strings.Contains(errs, "injected crash") {
				t.Fatalf("activate crash: code %d stderr %q", code, errs)
			}
			code, out, errs := runCLI(t, "protected", "caller", "activate",
				"--approval", fl.approvalPath, "--reason", "register", "--data-dir", f.dir, "--json")
			if code != ExitOK {
				t.Fatalf("activate resume: %d %s %s", code, out, errs)
			}
			keys, err := identity.Load(f.dir)
			if err != nil {
				t.Fatal(err)
			}
			policy, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
			if err != nil {
				t.Fatal(err)
			}
			rule := policy.Rules[0]
			if _, err := delegationcaller.LoadRuleCallerKey(f.dir, "n1", keys.Sign, f.policyPub, policy, &rule); err != nil {
				t.Fatalf("load after resume: %v", err)
			}
			if matches, _ := filepath.Glob(filepath.Join(delegationcaller.CallerRequestsDir(f.dir), "*.json")); len(matches) != 0 {
				t.Fatalf("request survived resume: %v", matches)
			}
		})
		t.Run(tc.name+" recover admin", func(t *testing.T) {
			f := newCallerFixture(t)
			fl := f.prepareFlow(t, "agent-a", "rule-send")
			crash := errors.New("injected crash")
			restore := tc.set(func() error { return crash })
			code, _, errs := runCLI(t, "protected", "caller", "activate",
				"--approval", fl.approvalPath, "--reason", "register", "--data-dir", f.dir)
			restore()
			if code == ExitOK {
				t.Fatalf("activate crash did not fail: %s", errs)
			}
			code, out, errs := runCLI(t, "protected", "recover", "--admin", "--data-dir", f.dir, "--json")
			if code != ExitOK {
				t.Fatalf("recover --admin: %d %s %s", code, out, errs)
			}
			keys, err := identity.Load(f.dir)
			if err != nil {
				t.Fatal(err)
			}
			policy, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
			if err != nil {
				t.Fatal(err)
			}
			rule := policy.Rules[0]
			if _, err := delegationcaller.LoadRuleCallerKey(f.dir, "n1", keys.Sign, f.policyPub, policy, &rule); err != nil {
				t.Fatalf("load after recover: %v", err)
			}
		})
	}
}

func TestProtectedCallerPendingActivationRefusesStagingAndRecoveryIgnoresNext(t *testing.T) {
	recoveries := []struct {
		name string
		run  func(t *testing.T, f *callerFixture, approvalPath string)
	}{
		{"activate rerun", func(t *testing.T, f *callerFixture, approvalPath string) {
			code, out, errs := runCLI(t, "protected", "caller", "activate",
				"--approval", approvalPath, "--reason", "register", "--data-dir", f.dir, "--json")
			if code != ExitOK {
				t.Fatalf("activate resume: code %d out %q err %q", code, out, errs)
			}
		}},
		{"recover admin", func(t *testing.T, f *callerFixture, approvalPath string) {
			code, out, errs := runCLI(t, "protected", "recover", "--admin", "--data-dir", f.dir, "--json")
			if code != ExitOK {
				t.Fatalf("recover --admin: code %d out %q err %q", code, out, errs)
			}
		}},
	}
	staging := []struct {
		name  string
		write func(t *testing.T, path string)
	}{
		{"unrelated valid staged key", func(t *testing.T, path string) {
			_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			writePrivKey(t, path, otherPriv)
		}},
		{"damaged staged key", func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("not a private key"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, rec := range recoveries {
		for _, st := range staging {
			t.Run(rec.name+"/"+st.name, func(t *testing.T) {
				f := newCallerFixture(t)
				fl := f.prepareFlow(t, "agent-a", "rule-send")
				crash := errors.New("injected crash")
				restore := delegationcaller.InjectFaultAfterStageRename(func() error { return crash })
				code, _, errs := runCLI(t, "protected", "caller", "activate",
					"--approval", fl.approvalPath, "--reason", "register", "--data-dir", f.dir)
				restore()
				if code == ExitOK || !strings.Contains(errs, "injected crash") {
					t.Fatalf("activate crash after stage rename: code %d stderr %q", code, errs)
				}
				keys, err := identity.Load(f.dir)
				if err != nil {
					t.Fatal(err)
				}
				pending, err := delegationwriteahead.ReadAll(f.dir, keys.Sign)
				if err != nil || len(pending) != 1 || pending[0].Record.Locator.Type != delegationwriteahead.LocatorActivation {
					t.Fatalf("pending after stage rename crash = %+v, %v", pending, err)
				}
				activePath := delegationcaller.CallerKeyPath(f.dir, "agent-a")
				active, err := identity.LoadEd25519(activePath)
				if err != nil {
					t.Fatal(err)
				}
				if identity.SignKeyString(active.Public().(ed25519.PublicKey)) != fl.callerKey {
					t.Fatal("active key is not the approved caller key after stage rename")
				}
				nextPath := delegationcaller.CallerNextKeyPath(f.dir, "agent-a")
				if _, err := os.Stat(nextPath); !os.IsNotExist(err) {
					t.Fatalf(".next still present after stage rename: %v", err)
				}
				pendingPath := pending[0].Path
				pendingBytes, err := os.ReadFile(pendingPath)
				if err != nil {
					t.Fatal(err)
				}
				recordPath := delegationcaller.ActivationRecordPath(f.dir, fl.callerFP)
				recordBefore, err := os.ReadFile(recordPath)
				if err != nil {
					t.Fatal(err)
				}
				activeBefore, err := os.ReadFile(activePath)
				if err != nil {
					t.Fatal(err)
				}
				stagedBefore := snapshotFiles(t, delegationcaller.StagingDir(f.dir))
				publishedBefore := snapshotFiles(t, delegationcaller.CallerRequestsDir(f.dir))
				retiredBefore := snapshotFiles(t, delegationcaller.RetiredDir(f.dir))
				auditDir := filepath.Join(f.dir, "state", "delegation-admin-audit")
				auditCP := filepath.Join(f.dir, "protected", "delegation-admin-audit.head")
				auditBefore, err := delegationadminaudit.Inspect(auditDir, auditCP, keys.Sign)
				if err != nil {
					t.Fatal(err)
				}

				// A caller request for the same agent must refuse without
				// creating or renewing staging while activation is pending.
				code, out, errs := f.request(t, "agent-a", "rule-send")
				if code == ExitOK || !strings.Contains(out+errs, "admin_operation_incomplete") ||
					!strings.Contains(out+errs, "caller activate") {
					t.Fatalf("caller request during pending activation: code %d out %q err %q", code, out, errs)
				}
				if _, err := os.Stat(nextPath); !os.IsNotExist(err) {
					t.Fatalf("refused caller request created a staged key: %v", err)
				}
				assertFilesUnchanged(t, "staging during refused request", stagedBefore, snapshotFiles(t, delegationcaller.StagingDir(f.dir)))
				assertFilesUnchanged(t, "published requests during refused request", publishedBefore, snapshotFiles(t, delegationcaller.CallerRequestsDir(f.dir)))
				assertFilesUnchanged(t, "retired keys during refused request", retiredBefore, snapshotFiles(t, delegationcaller.RetiredDir(f.dir)))
				pendingAfterRefusal, err := os.ReadFile(pendingPath)
				if err != nil || !bytes.Equal(pendingBytes, pendingAfterRefusal) {
					t.Fatalf("pending record changed by refused request: %v", err)
				}
				recordAfterRefusal, err := os.ReadFile(recordPath)
				if err != nil || !bytes.Equal(recordBefore, recordAfterRefusal) {
					t.Fatalf("activation record changed by refused request: %v", err)
				}
				activeAfterRefusal, err := os.ReadFile(activePath)
				if err != nil || !bytes.Equal(activeBefore, activeAfterRefusal) {
					t.Fatalf("active key changed by refused request: %v", err)
				}
				auditAfterRefusal, err := delegationadminaudit.Inspect(auditDir, auditCP, keys.Sign)
				if err != nil || len(auditAfterRefusal) != len(auditBefore) {
					t.Fatalf("admin audit changed by refused request: before %d after %d err %v",
						len(auditBefore), len(auditAfterRefusal), err)
				}

				// Recovery must complete cleanup without touching or validating
				// an unrelated staged .next.
				st.write(t, nextPath)
				nextBefore, err := os.ReadFile(nextPath)
				if err != nil {
					t.Fatal(err)
				}
				rec.run(t, f, fl.approvalPath)
				nextAfter, err := os.ReadFile(nextPath)
				if err != nil || !bytes.Equal(nextBefore, nextAfter) {
					t.Fatalf("recovery touched unrelated staged .next: %v", err)
				}
				if remaining, err := delegationwriteahead.ReadAll(f.dir, keys.Sign); err != nil || len(remaining) != 0 {
					t.Fatalf("pending after recovery = %+v, %v", remaining, err)
				}
				if matches, _ := filepath.Glob(filepath.Join(delegationcaller.CallerRequestsDir(f.dir), "*.json")); len(matches) != 0 {
					t.Fatalf("request survived recovery: %v", matches)
				}
				activeAfter, err := os.ReadFile(activePath)
				if err != nil || !bytes.Equal(activeBefore, activeAfter) {
					t.Fatalf("active key changed by recovery: %v", err)
				}
				auditAfter, err := delegationadminaudit.Inspect(auditDir, auditCP, keys.Sign)
				if err != nil {
					t.Fatal(err)
				}
				regs := 0
				for _, r := range auditAfter {
					if r.Event.Kind == "caller_registration" {
						regs++
					}
				}
				if regs != 1 {
					t.Fatalf("caller_registration events = %d, want 1", regs)
				}
				policy, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
				if err != nil {
					t.Fatal(err)
				}
				rule := policy.Rules[0]
				loaded, err := delegationcaller.LoadRuleCallerKey(f.dir, "n1", keys.Sign, f.policyPub, policy, &rule)
				if err != nil {
					t.Fatalf("load after recovery: %v", err)
				}
				if identity.SignKeyString(loaded.Public().(ed25519.PublicKey)) != fl.callerKey {
					t.Fatal("loaded key is not the approved caller key")
				}
			})
		}
	}
}

func TestProtectedCallerActivationCrashBeforeStagedPubCleanupReconcilesOrphan(t *testing.T) {
	recoveries := []struct {
		name string
		run  func(t *testing.T, f *callerFixture, approvalPath string)
	}{
		{"activate rerun", func(t *testing.T, f *callerFixture, approvalPath string) {
			code, out, errs := runCLI(t, "protected", "caller", "activate",
				"--approval", approvalPath, "--reason", "register", "--data-dir", f.dir, "--json")
			if code != ExitOK {
				t.Fatalf("activate rerun: code %d out %q err %q", code, out, errs)
			}
		}},
		{"recover admin", func(t *testing.T, f *callerFixture, approvalPath string) {
			code, out, errs := runCLI(t, "protected", "recover", "--admin", "--data-dir", f.dir, "--json")
			if code != ExitOK {
				t.Fatalf("recover --admin: code %d out %q err %q", code, out, errs)
			}
		}},
	}
	for _, rec := range recoveries {
		t.Run(rec.name, func(t *testing.T) {
			f := newCallerFixture(t)
			keysDir := filepath.Join(f.dir, "keys")
			code, out, errs := runCLI(t, "protected", "keygen", "--purpose", "caller",
				"--agent", "agent-a", "--stage", "--dir", keysDir, "--json")
			if code != ExitOK {
				t.Fatalf("keygen staged caller pair: code %d out %q err %q", code, out, errs)
			}
			var kg struct {
				SignKey     string `json:"sign_key"`
				PrivatePath string `json:"private_path"`
				PublicPath  string `json:"public_path"`
			}
			if err := json.Unmarshal([]byte(out), &kg); err != nil {
				t.Fatalf("keygen json: %v\n%s", err, out)
			}
			nextPath := delegationcaller.CallerNextKeyPath(f.dir, "agent-a")
			nextPubPath := delegationcaller.CallerNextPubPath(f.dir, "agent-a")
			if kg.PrivatePath != nextPath || kg.PublicPath != nextPubPath {
				t.Fatalf("keygen paths = %q %q, want %q %q", kg.PrivatePath, kg.PublicPath, nextPath, nextPubPath)
			}
			if _, err := os.Stat(nextPath); err != nil {
				t.Fatalf("staged private key missing after keygen: %v", err)
			}
			if _, err := os.Stat(nextPubPath); err != nil {
				t.Fatalf("staged public key missing after keygen: %v", err)
			}

			fl := f.prepareFlow(t, "agent-a", "rule-send")
			if fl.callerKey != kg.SignKey {
				t.Fatalf("request reused caller key %s, want keygen key %s", fl.callerKey, kg.SignKey)
			}

			crash := errors.New("injected crash after staged private-key rename")
			restore := delegationcaller.InjectFaultAfterStageRename(func() error { return crash })
			code, _, errs = runCLI(t, "protected", "caller", "activate",
				"--approval", fl.approvalPath, "--reason", "register", "--data-dir", f.dir)
			restore()
			if code == ExitOK || !strings.Contains(errs, "injected crash after staged private-key rename") {
				t.Fatalf("activate crash before pub cleanup: code %d stderr %q", code, errs)
			}
			activePath := delegationcaller.CallerKeyPath(f.dir, "agent-a")
			active, err := identity.LoadEd25519(activePath)
			if err != nil {
				t.Fatalf("active key missing after stage rename crash: %v", err)
			}
			if identity.SignKeyString(active.Public().(ed25519.PublicKey)) != fl.callerKey {
				t.Fatal("active key is not the approved caller key after stage rename crash")
			}
			if _, err := os.Stat(nextPath); !os.IsNotExist(err) {
				t.Fatalf(".next private key still present after stage rename crash: %v", err)
			}
			if _, err := os.Stat(nextPubPath); err != nil {
				t.Fatalf(".next public key orphan missing after stage rename crash: %v", err)
			}
			keys, err := identity.Load(f.dir)
			if err != nil {
				t.Fatal(err)
			}
			if pending, err := delegationwriteahead.ReadAll(f.dir, keys.Sign); err != nil || len(pending) != 1 {
				t.Fatalf("pending after stage rename crash = %+v, %v", pending, err)
			}

			rec.run(t, f, fl.approvalPath)

			if _, err := os.Stat(nextPubPath); !os.IsNotExist(err) {
				t.Fatalf("orphaned .next.pub survived recovery: %v", err)
			}
			if _, err := os.Stat(nextPath); !os.IsNotExist(err) {
				t.Fatalf(".next private key reappeared after recovery: %v", err)
			}
			if pending, err := delegationwriteahead.ReadAll(f.dir, keys.Sign); err != nil || len(pending) != 0 {
				t.Fatalf("pending after recovery = %+v, %v", pending, err)
			}
			activeAfter, err := os.ReadFile(activePath)
			if err != nil {
				t.Fatal(err)
			}
			if len(activeAfter) == 0 {
				t.Fatal("active caller key is empty after recovery")
			}

			code, out, errs = f.request(t, "agent-a", "rule-send")
			if code != ExitOK {
				t.Fatalf("caller request after recovery: code %d out %q err %q", code, out, errs)
			}
			if _, err := os.Stat(nextPath); err != nil {
				t.Fatalf("caller request after recovery did not stage a new key: %v", err)
			}
		})
	}
}

func TestProtectedCallerActivationPreservesMalformedAndUnrelatedNextPub(t *testing.T) {
	cases := []struct {
		name     string
		writePub func(t *testing.T, f *callerFixture, pubPath string) []byte
	}{
		{"malformed", func(t *testing.T, f *callerFixture, pubPath string) []byte {
			raw := []byte("not a valid ed25519 public key\n")
			if err := os.WriteFile(pubPath, raw, 0o644); err != nil {
				t.Fatal(err)
			}
			return raw
		}},
		{"unrelated", func(t *testing.T, f *callerFixture, pubPath string) []byte {
			_, otherPub := keygenStagedCaller(t, f, "agent-a2")
			raw, err := os.ReadFile(otherPub)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(pubPath, raw, 0o644); err != nil {
				t.Fatal(err)
			}
			return raw
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newCallerFixture(t)
			nextPath, nextPubPath := keygenStagedCaller(t, f, "agent-a")
			fl := f.prepareFlow(t, "agent-a", "rule-send")
			preserved := tc.writePub(t, f, nextPubPath)

			code, out, errs := runCLI(t, "protected", "caller", "activate",
				"--approval", fl.approvalPath, "--reason", "register", "--data-dir", f.dir, "--json")
			if code != ExitOK {
				t.Fatalf("activate: code %d out %q err %q", code, out, errs)
			}
			got, err := os.ReadFile(nextPubPath)
			if err != nil || !bytes.Equal(got, preserved) {
				t.Fatalf("reconcile did not preserve .next.pub: got %q err %v want %q", got, err, preserved)
			}
			if _, err := os.Stat(nextPath); !os.IsNotExist(err) {
				t.Fatalf(".next private key survived activation: %v", err)
			}
			active, err := identity.LoadEd25519(delegationcaller.CallerKeyPath(f.dir, "agent-a"))
			if err != nil {
				t.Fatalf("active key missing after activation: %v", err)
			}
			if identity.SignKeyString(active.Public().(ed25519.PublicKey)) != fl.callerKey {
				t.Fatal("active key is not the approved caller key")
			}
		})
	}
}

func TestProtectedCallerActivationRotationCrashAfterRetireOld(t *testing.T) {
	f := newCallerFixture(t)
	fl1 := f.fullFlow(t, "agent-a", "rule-send")
	// Issue a new staged key: .next was moved, so request creates a new staged key.
	code, out, errs := f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	var rr struct {
		CallerKey     string `json:"caller_key"`
		RequestPath   string `json:"request_path"`
		RequestDigest string `json:"request_digest"`
		ChallengeID   string `json:"challenge_id"`
	}
	_ = json.Unmarshal([]byte(out), &rr)
	if rr.CallerKey == fl1.callerKey {
		t.Fatal("new request reused active caller key instead of staged .next")
	}
	keys, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	prevPolicy, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	next := f.policyWithRule(rr.CallerKey)
	next.Seq = 2
	next.Prev = mustPolicyDigest(t, prevPolicy)
	nextPath := filepath.Join(f.dir, "policy2.json")
	candPath := f.writeCandidate(t, next)
	rawNext, err := delegationpolicy.Sign(&next, f.policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nextPath, rawNext, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--data-dir", f.dir)
	digest := extractField(out+errs, "approval_digest:")
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--confirm", digest, "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	approvalPath := filepath.Join(f.dir, "caller-approval.json")
	code, out, errs = runCLI(t, "protected", "policy", "install", "--in", nextPath,
		"--reason", "caller_rotation", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("install caller rotation: %d %s %s", code, out, errs)
	}
	crash := errors.New("injected crash")
	restore := delegationcaller.InjectFaultAfterRetireOld(func() error { return crash })
	code, _, errs = runCLI(t, "protected", "caller", "activate",
		"--approval", approvalPath, "--reason", "caller_rotation", "--data-dir", f.dir)
	restore()
	if code == ExitOK || !strings.Contains(errs, "injected crash") {
		t.Fatalf("activate crash after retire old: code %d stderr %q", code, errs)
	}
	// The old active key was retired; .next is still staged. recover --admin
	// resumes the rotation offline.
	if _, err := os.Stat(delegationcaller.RetiredKeyPath(f.dir, fl1.callerFP)); err != nil {
		t.Fatalf("old key was not retired before the crash: %v", err)
	}
	code, out, errs = runCLI(t, "protected", "recover", "--admin", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("recover rotation: %d %s %s", code, out, errs)
	}
	policy2, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	rule2 := policy2.Rules[0]
	key, err := delegationcaller.LoadRuleCallerKey(f.dir, "n1", keys.Sign, f.policyPub, policy2, &rule2)
	if err != nil {
		t.Fatalf("load rotated caller key: %v", err)
	}
	if identity.SignKeyString(key.Public().(ed25519.PublicKey)) != rr.CallerKey {
		t.Fatal("rotated active key is not the new caller key")
	}
	if _, err := os.Stat(delegationcaller.CallerNextKeyPath(f.dir, "agent-a")); !os.IsNotExist(err) {
		t.Fatalf(".next survived rotation recovery: %v", err)
	}
	if matches, _ := filepath.Glob(filepath.Join(delegationcaller.CallerRequestsDir(f.dir), "*.json")); len(matches) != 0 {
		t.Fatalf("request survived rotation recovery: %v", matches)
	}
	recs, err := delegationadminaudit.Inspect(filepath.Join(f.dir, "state", "delegation-admin-audit"),
		filepath.Join(f.dir, "protected", "delegation-admin-audit.head"), keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	rotationEvents := 0
	for _, rec := range recs {
		if rec.Event.Kind == "key_rotation" {
			rotationEvents++
		}
	}
	if rotationEvents != 1 {
		t.Fatalf("key_rotation events = %d, want 1", rotationEvents)
	}
}

func TestProtectedCallerStagingUnlistedValidRequestRefused(t *testing.T) {
	f := newCallerFixture(t)
	code, out, errs := f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	var rr struct {
		CallerKey   string `json:"caller_key"`
		RequestPath string `json:"request_path"`
	}
	_ = json.Unmarshal([]byte(out), &rr)
	// Build and sign a policy with a staged request present; then append a
	// second valid request after the begin entry exists.
	cand := f.policyWithRule(rr.CallerKey)
	candPath := f.writeCandidate(t, cand)
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--data-dir", f.dir)
	digest := extractField(out+errs, "approval_digest:")
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--confirm", digest, "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	if rawApp, rerr := os.ReadFile(filepath.Join(f.dir, "caller-approval.json")); rerr == nil {
		_ = os.WriteFile(filepath.Join(f.approvalsDir, "caller-approval.json"), rawApp, 0o644)
	}
	code, out, errs = f.signPolicy(t, cand, "--approvals", f.approvalsDir, "--out", filepath.Join(f.dir, "policy-signed.json"))
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	// Create a second valid staged request for another rule before init by
	// writing a manually signed request with the same staged key.
	keys, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	rawReq, err := os.ReadFile(rr.RequestPath)
	if err != nil {
		t.Fatal(err)
	}
	req, err := delegationcaller.VerifyRequest(rawReq, keys.Sign.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	callerPriv, err := identity.LoadEd25519(delegationcaller.CallerNextKeyPath(f.dir, "agent-a"))
	if err != nil {
		t.Fatal(err)
	}
	firstDigest := delegationcaller.RequestDigest(rawReq)
	extra := *req
	extra.Challenge = strings.Repeat("ab", 32)
	extra.ChallengeID = "11111111-1111-7111-8111-111111111111"
	extraRaw, err := delegationcaller.SignRequest(&extra, callerPriv, keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(delegationcaller.StagingDir(f.dir), "extra.json"), extraRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	// Write the signed begin entry listing only the first request, simulating
	// a crash after begin and before the staged move.
	signedPolicyRaw, err := os.ReadFile(filepath.Join(f.dir, "policy-signed.json"))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := delegationpolicy.Verify(signedPolicyRaw, f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	polDigest, err := pol.Digest()
	if err != nil {
		t.Fatal(err)
	}
	stores := delegationprovisioning.StoresForRoles([]delegationprovisioning.Role{delegationprovisioning.RoleSender})
	storeNames := make([]string, len(stores))
	for i, st := range stores {
		storeNames[i] = string(st)
	}
	m, err := delegationprovisioning.NewManifest(f.dir, "n1", keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Append(delegationprovisioning.Entry{
		Kind: delegationprovisioning.KindBegin, Profile: "first", Roles: []string{"S"},
		PolicyKeyFingerprint: identity.Fingerprint(f.policyPub), PolicyDigest: polDigest,
		StagedRequestDigests: []string{firstDigest}, IntendedStores: storeNames,
	}); err != nil {
		t.Fatal(err)
	}
	code, _, errs = runCLI(t, "protected", "init", "--roles", "sender",
		"--expect-policy-kid", identity.Fingerprint(f.policyPub), "--policy", filepath.Join(f.dir, "policy-signed.json"),
		"--data-dir", f.dir)
	if code == ExitOK || !strings.Contains(errs, "not listed") {
		t.Fatalf("init unlisted valid staged request: code %d stderr %q", code, errs)
	}
	if matches, _ := filepath.Glob(filepath.Join(delegationcaller.StagingDir(f.dir), "*.json")); len(matches) == 0 {
		t.Fatal("refused init moved staged files")
	}
}

type rotationFlow struct {
	oldFP         string
	callerKey     string
	callerFP      string
	approvalPath  string
	requestPath   string
	requestDigest string
	challengeID   string
}

func (f *callerFixture) prepareRotation(t *testing.T) *rotationFlow {
	t.Helper()
	fl1 := f.fullFlow(t, "agent-a", "rule-send")
	code, out, errs := f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	var rr struct {
		CallerKey     string `json:"caller_key"`
		CallerFP      string `json:"caller_fingerprint"`
		RequestPath   string `json:"request_path"`
		RequestDigest string `json:"request_digest"`
		ChallengeID   string `json:"challenge_id"`
	}
	if err := json.Unmarshal([]byte(out), &rr); err != nil {
		t.Fatalf("request json: %v\n%s", err, out)
	}
	if rr.CallerKey == fl1.callerKey {
		t.Fatal("new request reused active caller key instead of staged .next")
	}
	keys, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	prevPolicy, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	next := f.policyWithRule(rr.CallerKey)
	next.Seq = 2
	next.Prev = mustPolicyDigest(t, prevPolicy)
	candPath := f.writeCandidate(t, next)
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--data-dir", f.dir)
	digest := extractField(out+errs, "approval_digest:")
	if !strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("approve refusal did not print approval_digest: out=%q err=%q", out, errs)
	}
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--confirm", digest, "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("approve rotation: %d %s %s", code, out, errs)
	}
	var ar struct {
		ApprovalPath string `json:"approval_path"`
	}
	if err := json.Unmarshal([]byte(out), &ar); err != nil || ar.ApprovalPath == "" {
		t.Fatalf("approve rotation json: %v %s", err, out)
	}
	rawNext, err := delegationpolicy.Sign(&next, f.policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	nextPath := filepath.Join(f.dir, "policy-rotation.json")
	if err := os.WriteFile(nextPath, rawNext, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errs = runCLI(t, "protected", "policy", "install", "--in", nextPath,
		"--reason", "caller_rotation", "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("install caller rotation: %d %s %s", code, out, errs)
	}
	return &rotationFlow{oldFP: fl1.callerFP, callerKey: rr.CallerKey, callerFP: rr.CallerFP,
		approvalPath: ar.ApprovalPath, requestPath: rr.RequestPath,
		requestDigest: rr.RequestDigest, challengeID: rr.ChallengeID}
}

func assertRotationComplete(t *testing.T, f *callerFixture, rf *rotationFlow) {
	t.Helper()
	keys, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	active, err := identity.LoadEd25519(delegationcaller.CallerKeyPath(f.dir, "agent-a"))
	if err != nil {
		t.Fatalf("active caller key: %v", err)
	}
	if identity.SignKeyString(active.Public().(ed25519.PublicKey)) != rf.callerKey {
		t.Fatal("active caller key is not the rotated caller key")
	}
	if _, err := os.Stat(delegationcaller.CallerNextKeyPath(f.dir, "agent-a")); !os.IsNotExist(err) {
		t.Fatalf(".next survived rotation recovery: %v", err)
	}
	if _, err := os.Stat(delegationcaller.RetiredKeyPath(f.dir, rf.oldFP)); err != nil {
		t.Fatalf("old caller key was not retired: %v", err)
	}
	if matches, _ := filepath.Glob(filepath.Join(delegationcaller.CallerRequestsDir(f.dir), "*.json")); len(matches) != 0 {
		t.Fatalf("request survived rotation recovery: %v", matches)
	}
	pending, err := delegationwriteahead.ReadAll(f.dir, keys.Sign)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending after rotation recovery = %d, %v", len(pending), err)
	}
	policy, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	rule := policy.Rules[0]
	loaded, err := delegationcaller.LoadRuleCallerKey(f.dir, "n1", keys.Sign, f.policyPub, policy, &rule)
	if err != nil {
		t.Fatalf("load rotated caller key: %v", err)
	}
	if identity.SignKeyString(loaded.Public().(ed25519.PublicKey)) != rf.callerKey {
		t.Fatal("loaded rotated key is not the new caller key")
	}
	recRaw, err := os.ReadFile(delegationcaller.ActivationRecordPath(f.dir, rf.callerFP))
	if err != nil {
		t.Fatal(err)
	}
	rec, _, _, err := delegationcaller.VerifyActivationRecord(recRaw, keys.Sign, f.policyPub)
	if err != nil {
		t.Fatalf("verify rotated activation record: %v", err)
	}
	recs, err := delegationadminaudit.Inspect(filepath.Join(f.dir, "state", "delegation-admin-audit"),
		filepath.Join(f.dir, "protected", "delegation-admin-audit.head"), keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	rotDetail, err := delegationcaller.KeyRotationDetailDigest("agent-a", rf.oldFP, rf.callerFP, "rule-send")
	if err != nil {
		t.Fatal(err)
	}
	rotations, registration := 0, 0
	for _, r := range recs {
		if r.Event.Kind == "caller_registration" && r.Event.EventID == rec.EventID {
			d, _ := r.Event.Digest()
			if d == rec.EventDigest {
				registration++
			}
		}
		if r.Event.Kind == "key_rotation" && r.Event.DetailDigest == rotDetail {
			rotations++
		}
	}
	if registration != 1 {
		t.Fatalf("caller_registration events = %d, want 1", registration)
	}
	if rotations != 1 {
		t.Fatalf("key_rotation events = %d, want 1", rotations)
	}
}

func TestProtectedCallerApprovalDisplayShowsFullScope(t *testing.T) {
	f := newCallerFixture(t)
	code, out, errs := f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	var rr struct {
		CallerKey   string `json:"caller_key"`
		RequestPath string `json:"request_path"`
	}
	if err := json.Unmarshal([]byte(out), &rr); err != nil {
		t.Fatal(err)
	}
	cand := f.policyWithRule(rr.CallerKey)
	candPath := f.writeCandidate(t, cand)
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--data-dir", f.dir)
	if code == ExitOK {
		t.Fatal("approve without confirm succeeded")
	}
	display := out + errs
	for _, want := range []string{
		"represented_agent: agent-a",
		"destination_agent: agent-b",
		"operation: send.text",
		"message_kind: msg.text",
		"freshness: fresh",
		"max_depth: 0",
		"max_lifetime_seconds: 60",
		"issuer: hub1",
		"audience_node: peer1",
	} {
		if !strings.Contains(display, want) {
			t.Fatalf("approval display missing %q:\n%s", want, display)
		}
	}
}

func TestProtectedCallerActivationRotationCrashEachStepAndRecovery(t *testing.T) {
	steps := []struct {
		name string
		set  func(error) func()
	}{
		{"after pending write", func(crash error) func() {
			return delegationcaller.InjectFaultAfterPendingWrite(func() error { return crash })
		}},
		{"after record write", func(crash error) func() {
			return delegationcaller.InjectFaultAfterRecordWrite(func() error { return crash })
		}},
		{"after retire old key", func(crash error) func() {
			return delegationcaller.InjectFaultAfterRetireOld(func() error { return crash })
		}},
		{"after stage rename", func(crash error) func() {
			return delegationcaller.InjectFaultAfterStageRename(func() error { return crash })
		}},
		{"after first event append", func(crash error) func() {
			n := 0
			return delegationcaller.InjectFaultAfterEventAppend(func() error {
				n++
				if n == 1 {
					return crash
				}
				return nil
			})
		}},
		{"after second event append", func(crash error) func() {
			n := 0
			return delegationcaller.InjectFaultAfterEventAppend(func() error {
				n++
				if n == 2 {
					return crash
				}
				return nil
			})
		}},
	}
	for _, tc := range steps {
		t.Run(tc.name+" rerun", func(t *testing.T) {
			f := newCallerFixture(t)
			rf := f.prepareRotation(t)
			crash := errors.New("injected crash")
			restore := tc.set(crash)
			code, _, errs := runCLI(t, "protected", "caller", "activate",
				"--approval", rf.approvalPath, "--reason", "caller_rotation", "--data-dir", f.dir)
			restore()
			if code == ExitOK || !strings.Contains(errs, "injected crash") {
				t.Fatalf("rotation activate crash: code %d stderr %q", code, errs)
			}
			if tc.name == "after pending write" {
				keys, err := identity.Load(f.dir)
				if err != nil {
					t.Fatal(err)
				}
				pending, err := delegationwriteahead.ReadAll(f.dir, keys.Sign)
				if err != nil || len(pending) != 1 || len(pending[0].Events) != 2 {
					t.Fatalf("pending after rotation pending write = %+v, %v; want one record with two events", pending, err)
				}
			}
			code, out, errs := runCLI(t, "protected", "caller", "activate",
				"--approval", rf.approvalPath, "--reason", "caller_rotation", "--data-dir", f.dir, "--json")
			if code != ExitOK {
				t.Fatalf("rotation activate resume: %d %s %s", code, out, errs)
			}
			assertRotationComplete(t, f, rf)
		})
		t.Run(tc.name+" recover admin", func(t *testing.T) {
			f := newCallerFixture(t)
			rf := f.prepareRotation(t)
			crash := errors.New("injected crash")
			restore := tc.set(crash)
			code, _, errs := runCLI(t, "protected", "caller", "activate",
				"--approval", rf.approvalPath, "--reason", "caller_rotation", "--data-dir", f.dir)
			restore()
			if code == ExitOK || !strings.Contains(errs, "injected crash") {
				t.Fatalf("rotation activate crash: code %d stderr %q", code, errs)
			}
			code, out, errs := runCLI(t, "protected", "recover", "--admin", "--data-dir", f.dir, "--json")
			if code != ExitOK {
				t.Fatalf("recover rotation %s: %d %s %s", tc.name, code, out, errs)
			}
			assertRotationComplete(t, f, rf)
		})
	}
}

func TestProtectedCallerRotationRecoveryRefusesPendingMissingKeyRotation(t *testing.T) {
	f := newCallerFixture(t)
	rf := f.prepareRotation(t)
	crash := errors.New("injected crash")
	restore := delegationcaller.InjectFaultAfterPendingWrite(func() error { return crash })
	code, _, errs := runCLI(t, "protected", "caller", "activate",
		"--approval", rf.approvalPath, "--reason", "caller_rotation", "--data-dir", f.dir)
	restore()
	if code == ExitOK || !strings.Contains(errs, "injected crash") {
		t.Fatalf("rotation activate crash: code %d stderr %q", code, errs)
	}
	keys, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := delegationwriteahead.ReadAll(f.dir, keys.Sign)
	if err != nil || len(pending) != 1 || len(pending[0].Events) != 2 {
		t.Fatalf("pending before hand-build = %+v, %v", pending, err)
	}
	// Hand-build a signed pending record carrying only caller_registration.
	primary := pending[0].Events[0]
	if primary.Event.Kind != "caller_registration" {
		t.Fatalf("primary pending event = %s, want caller_registration", primary.Event.Kind)
	}
	_, handRaw, err := delegationwriteahead.NewRecord(primary.Raw, pending[0].Record.Locator, keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(pending[0].Path); err != nil {
		t.Fatal(err)
	}
	if err := delegationwriteahead.Write(f.dir, primary.Event.EventID, handRaw); err != nil {
		t.Fatal(err)
	}
	activeBefore, err := os.ReadFile(delegationcaller.CallerKeyPath(f.dir, "agent-a"))
	if err != nil {
		t.Fatal(err)
	}
	nextBefore, err := os.ReadFile(delegationcaller.CallerNextKeyPath(f.dir, "agent-a"))
	if err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCLI(t, "protected", "recover", "--admin", "--data-dir", f.dir, "--json")
	if code == ExitOK || !strings.Contains(out+errs, "admin_operation_incomplete") {
		t.Fatalf("recover missing key_rotation: code %d out %q err %q", code, out, errs)
	}
	activeAfter, err := os.ReadFile(delegationcaller.CallerKeyPath(f.dir, "agent-a"))
	if err != nil || !bytes.Equal(activeBefore, activeAfter) {
		t.Fatalf("old active key changed after incomplete rotation refusal: %v", err)
	}
	nextAfter, err := os.ReadFile(delegationcaller.CallerNextKeyPath(f.dir, "agent-a"))
	if err != nil || !bytes.Equal(nextBefore, nextAfter) {
		t.Fatalf("staged key changed after incomplete rotation refusal: %v", err)
	}
	if _, err := os.Stat(delegationcaller.RetiredKeyPath(f.dir, rf.oldFP)); !os.IsNotExist(err) {
		t.Fatalf("old key was retired despite missing key_rotation pending event: %v", err)
	}
	if _, err := os.Stat(delegationcaller.ActivationRecordPath(f.dir, rf.callerFP)); !os.IsNotExist(err) {
		t.Fatalf("activation record written despite incomplete rotation pending record: %v", err)
	}
	handPending, err := delegationwriteahead.ReadAll(f.dir, keys.Sign)
	if err != nil || len(handPending) != 1 || len(handPending[0].Events) != 1 {
		t.Fatalf("pending changed after refusal: %+v, %v", handPending, err)
	}
	recs, err := delegationadminaudit.Inspect(filepath.Join(f.dir, "state", "delegation-admin-audit"),
		filepath.Join(f.dir, "protected", "delegation-admin-audit.head"), keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	rotDetail, err := delegationcaller.KeyRotationDetailDigest("agent-a", rf.oldFP, rf.callerFP, "rule-send")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if r.Event.Kind == "key_rotation" && r.Event.DetailDigest == rotDetail {
			t.Fatal("key_rotation event appended despite incomplete rotation pending record")
		}
	}
}

func TestProtectedCallerAuditFailureLeavesKeyAndPendingUnchanged(t *testing.T) {
	f := newCallerFixture(t)
	rf := f.prepareRotation(t)
	crash := errors.New("injected crash")
	restore := delegationcaller.InjectFaultAfterPendingWrite(func() error { return crash })
	code, _, errs := runCLI(t, "protected", "caller", "activate",
		"--approval", rf.approvalPath, "--reason", "caller_rotation", "--data-dir", f.dir)
	restore()
	if code == ExitOK || !strings.Contains(errs, "injected crash") {
		t.Fatalf("rotation activate crash: code %d stderr %q", code, errs)
	}
	keys, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	pendingBefore, err := delegationwriteahead.ReadAll(f.dir, keys.Sign)
	if err != nil || len(pendingBefore) != 1 {
		t.Fatalf("pending before audit corruption = %d, %v", len(pendingBefore), err)
	}
	pendingBytes, err := os.ReadFile(pendingBefore[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	activeBefore, err := os.ReadFile(delegationcaller.CallerKeyPath(f.dir, "agent-a"))
	if err != nil {
		t.Fatal(err)
	}
	nextBefore, err := os.ReadFile(delegationcaller.CallerNextKeyPath(f.dir, "agent-a"))
	if err != nil {
		t.Fatal(err)
	}
	cp := filepath.Join(f.dir, "protected", "delegation-admin-audit.head")
	if err := os.WriteFile(cp, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	approvalRaw, err := os.ReadFile(rf.approvalPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := delegationcaller.Activate(delegationcaller.ActivationOptions{
		DataDir: f.dir, NodeID: "n1", NodeKey: keys.Sign, PolicyPublicKey: f.policyPub,
		Roster: f.roster, ApprovalRaw: approvalRaw, Reason: "caller_rotation",
	}); err == nil {
		t.Fatal("Activate succeeded with corrupt admin audit")
	}
	activeAfter, err := os.ReadFile(delegationcaller.CallerKeyPath(f.dir, "agent-a"))
	if err != nil || !bytes.Equal(activeBefore, activeAfter) {
		t.Fatalf("active caller key changed on audit failure: %v", err)
	}
	nextAfter, err := os.ReadFile(delegationcaller.CallerNextKeyPath(f.dir, "agent-a"))
	if err != nil || !bytes.Equal(nextBefore, nextAfter) {
		t.Fatalf("staged caller key changed on audit failure: %v", err)
	}
	pendingAfter, err := delegationwriteahead.ReadAll(f.dir, keys.Sign)
	if err != nil || len(pendingAfter) != 1 || pendingAfter[0].Path != pendingBefore[0].Path {
		t.Fatalf("pending state changed on audit failure: %+v, %v", pendingAfter, err)
	}
	pendingBytesAfter, err := os.ReadFile(pendingAfter[0].Path)
	if err != nil || !bytes.Equal(pendingBytes, pendingBytesAfter) {
		t.Fatalf("pending record bytes changed on audit failure: %v", err)
	}
	if _, err := os.Stat(delegationcaller.ActivationRecordPath(f.dir, rf.callerFP)); !os.IsNotExist(err) {
		t.Fatalf("activation record written on audit failure: %v", err)
	}
}

func TestProtectedCallerPolicyInstallRefusesMismatchedActivation(t *testing.T) {
	f := newCallerFixture(t)
	fl := f.fullFlow(t, "agent-a", "rule-send")
	keys, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	next := f.policyWithRule(fl.callerKey)
	next.Seq = 2
	next.Prev = mustPolicyDigest(t, policy)
	next.Rules[0].MaxLifetimeSeconds = 30
	rawNext, err := delegationpolicy.Sign(&next, f.policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	nextPath := filepath.Join(f.dir, "policy-mismatch.json")
	if err := os.WriteFile(nextPath, rawNext, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCLI(t, "protected", "policy", "install", "--in", nextPath,
		"--reason", "scope_change", "--data-dir", f.dir, "--json")
	if code == ExitOK || !strings.Contains(out+errs, "caller_key_not_activated") {
		t.Fatalf("policy install mismatch: code %d out %q err %q", code, out, errs)
	}
	after, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	if after.Seq != policy.Seq {
		t.Fatalf("policy installed after mismatch refusal: seq %d, want %d", after.Seq, policy.Seq)
	}
	pending, err := delegationwriteahead.ReadAll(f.dir, keys.Sign)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending after mismatch refusal = %d, %v", len(pending), err)
	}
}

func TestProtectedCallerPolicyInstallDistinguishesActivationKeyState(t *testing.T) {
	t.Run("pre-activation without record", func(t *testing.T) {
		f := newCallerFixture(t)
		fl := f.prepareFlow(t, "agent-a", "rule-send")
		keys, err := identity.Load(f.dir)
		if err != nil {
			t.Fatal(err)
		}
		policy, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
		if err != nil {
			t.Fatal(err)
		}
		if err := delegationcaller.VerifyInstalledActivations(f.dir, "n1", keys.Sign, f.policyPub, policy); err != nil {
			t.Fatalf("pre-activation absence without record refused: %v", err)
		}
		next := f.policyWithRule(fl.callerKey)
		next.Seq = 2
		next.Prev = mustPolicyDigest(t, policy)
		f.policyInstall(t, next, "operator_update", policy)
		after, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
		if err != nil || after.Seq != 2 {
			t.Fatalf("policy install with pre-activation rule: seq=%v err=%v", after, err)
		}
	})

	t.Run("pre-activation with pending activation", func(t *testing.T) {
		f := newCallerFixture(t)
		fl := f.prepareFlow(t, "agent-a", "rule-send")
		crash := errors.New("injected crash")
		restore := delegationcaller.InjectFaultAfterEventAppend(func() error { return crash })
		code, _, errs := runCLI(t, "protected", "caller", "activate",
			"--approval", fl.approvalPath, "--reason", "register", "--data-dir", f.dir)
		restore()
		if code == ExitOK || !strings.Contains(errs, "injected crash") {
			t.Fatalf("activate crash after event append: code %d stderr %q", code, errs)
		}
		keys, err := identity.Load(f.dir)
		if err != nil {
			t.Fatal(err)
		}
		pending, err := delegationwriteahead.ReadAll(f.dir, keys.Sign)
		if err != nil || len(pending) != 1 {
			t.Fatalf("pending after event append = %+v, %v", pending, err)
		}
		if _, err := os.Stat(delegationcaller.CallerKeyPath(f.dir, "agent-a")); !os.IsNotExist(err) {
			t.Fatalf("active caller key exists before key move: %v", err)
		}
		policy, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
		if err != nil {
			t.Fatal(err)
		}
		if err := delegationcaller.VerifyInstalledActivations(f.dir, "n1", keys.Sign, f.policyPub, policy); err != nil {
			t.Fatalf("pre-activation pending absence refused: %v", err)
		}
		next := f.policyWithRule(fl.callerKey)
		next.Seq = 2
		next.Prev = mustPolicyDigest(t, policy)
		f.policyInstall(t, next, "operator_update", policy)
		after, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
		if err != nil || after.Seq != 2 {
			t.Fatalf("policy install with pending pre-activation: seq=%v err=%v", after, err)
		}
		code, out, errs := runCLI(t, "protected", "caller", "activate",
			"--approval", fl.approvalPath, "--reason", "register", "--data-dir", f.dir, "--json")
		if code != ExitOK {
			t.Fatalf("activate resume after policy install: %d %s %s", code, out, errs)
		}
		if _, err := os.Stat(delegationcaller.CallerKeyPath(f.dir, "agent-a")); err != nil {
			t.Fatalf("active caller key missing after resume: %v", err)
		}
	})

	for _, tc := range []struct {
		name   string
		damage func(t *testing.T, path string)
	}{
		{"established missing active key", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}},
		{"established substituted active key", func(t *testing.T, path string) {
			_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			writePrivKey(t, path, otherPriv)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCallerFixture(t)
			fl := f.fullFlow(t, "agent-a", "rule-send")
			keys, err := identity.Load(f.dir)
			if err != nil {
				t.Fatal(err)
			}
			policy, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
			if err != nil {
				t.Fatal(err)
			}
			activePath := delegationcaller.CallerKeyPath(f.dir, "agent-a")
			tc.damage(t, activePath)
			next := f.policyWithRule(fl.callerKey)
			next.Seq = 2
			next.Prev = mustPolicyDigest(t, policy)
			rawNext, err := delegationpolicy.Sign(&next, f.policyPriv)
			if err != nil {
				t.Fatal(err)
			}
			nextPath := filepath.Join(f.dir, "policy-damaged-activation.json")
			if err := os.WriteFile(nextPath, rawNext, 0o644); err != nil {
				t.Fatal(err)
			}
			code, out, errs := runCLI(t, "protected", "policy", "install", "--in", nextPath,
				"--reason", "operator_update", "--data-dir", f.dir, "--json")
			if code == ExitOK || !strings.Contains(out+errs, "caller_key_not_activated") {
				t.Fatalf("policy install with damaged active key: code %d out %q err %q", code, out, errs)
			}
			after, err := delegationcaller.LoadInstalledPolicy(f.dir, "n1", keys.Sign, f.policyPub)
			if err != nil || after.Seq != policy.Seq {
				t.Fatalf("installed policy changed after refusal: seq=%v err=%v", after, err)
			}
			pending, err := delegationwriteahead.ReadAll(f.dir, keys.Sign)
			if err != nil || len(pending) != 0 {
				t.Fatalf("pending after activation refusal = %+v, %v", pending, err)
			}
		})
	}
}

func TestProtectedCallerStagingExpiredAfterCommittedBeginResumes(t *testing.T) {
	f := newCallerFixture(t)
	code, out, errs := f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	var rr struct {
		CallerKey     string `json:"caller_key"`
		RequestDigest string `json:"request_digest"`
		RequestPath   string `json:"request_path"`
	}
	if err := json.Unmarshal([]byte(out), &rr); err != nil {
		t.Fatal(err)
	}
	cand := f.policyWithRule(rr.CallerKey)
	candPath := f.writeCandidate(t, cand)
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--data-dir", f.dir)
	digest := extractField(out+errs, "approval_digest:")
	code, out, errs = runCLI(t, "protected", "caller", "approve", "--request", rr.RequestPath,
		"--candidate", candPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--policy-key", f.policyKeyPath, "--confirm", digest, "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	if rawApp, rerr := os.ReadFile(filepath.Join(f.dir, "caller-approval.json")); rerr == nil {
		_ = os.WriteFile(filepath.Join(f.approvalsDir, "caller-approval.json"), rawApp, 0o644)
	}
	code, out, errs = f.signPolicy(t, cand, "--approvals", f.approvalsDir, "--out", filepath.Join(f.dir, "policy-signed.json"))
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	kid := identity.Fingerprint(f.policyPub)
	crash := errors.New("injected crash after begin")
	restore := delegationprovisioning.InjectFaultAfterManifestAppend(func(e delegationprovisioning.Entry) error {
		if e.Kind == delegationprovisioning.KindBegin {
			return crash
		}
		return nil
	})
	code, out, errs = runCLI(t, "protected", "init", "--roles", "sender",
		"--expect-policy-kid", kid, "--policy", filepath.Join(f.dir, "policy-signed.json"),
		"--data-dir", f.dir, "--json")
	restore()
	if code == ExitOK || !strings.Contains(errs, "injected crash after begin") {
		t.Fatalf("init crash after begin: code %d out %q err %q", code, out, errs)
	}
	if matches, _ := filepath.Glob(filepath.Join(delegationcaller.StagingDir(f.dir), "*.json")); len(matches) != 1 {
		t.Fatalf("staged requests after begin crash = %v, want 1", matches)
	}
	restoreClock := delegationprovisioning.InjectStagingClock(func() time.Time {
		return time.Now().UTC().Add(2 * time.Hour)
	})
	code, out, errs = runCLI(t, "protected", "init", "--roles", "sender",
		"--expect-policy-kid", kid, "--policy", filepath.Join(f.dir, "policy-signed.json"),
		"--data-dir", f.dir, "--json")
	restoreClock()
	if code != ExitOK {
		t.Fatalf("init resume after expiry: code %d out %q err %q", code, out, errs)
	}
	if matches, _ := filepath.Glob(filepath.Join(delegationcaller.StagingDir(f.dir), "*.json")); len(matches) != 0 {
		t.Fatalf("staged requests after resume = %v, want none", matches)
	}
	published, err := os.ReadDir(delegationcaller.CallerRequestsDir(f.dir))
	if err != nil {
		t.Fatal(err)
	}
	if len(published) != 1 {
		t.Fatalf("published caller requests = %d, want 1", len(published))
	}
	m, err := delegationprovisioning.Open(f.dir, "n1", loadInitNodeKey(t, f.dir))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Begin().StagedRequestDigests) != 1 || m.Begin().StagedRequestDigests[0] != rr.RequestDigest {
		t.Fatalf("begin staged digests = %v want %s", m.Begin().StagedRequestDigests, rr.RequestDigest)
	}
}

func TestProtectedCallerDiscardFailsClosedOnUnreadablePendingRecord(t *testing.T) {
	f := newCallerFixture(t)
	code, out, errs := f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatal(out, errs)
	}
	var rr struct {
		RequestPath string `json:"request_path"`
	}
	if err := json.Unmarshal([]byte(out), &rr); err != nil {
		t.Fatal(err)
	}
	nextBefore, err := os.ReadFile(delegationcaller.CallerNextKeyPath(f.dir, "agent-a"))
	if err != nil {
		t.Fatal(err)
	}
	pendingDir := delegationwriteahead.AdminPendingDir(f.dir)
	if err := os.MkdirAll(pendingDir, 0o700); err != nil {
		t.Fatal(err)
	}
	corruptPath := filepath.Join(pendingDir, "00000000-0000-7000-8000-000000000000.json")
	if err := os.WriteFile(corruptPath, []byte(`{"corrupt":`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs = f.request(t, "agent-a", "rule-send", "--discard-staged")
	if code == ExitOK || !strings.Contains(errs, "storage_integrity_failure") {
		t.Fatalf("discard with unreadable pending: code %d out %q err %q", code, out, errs)
	}
	nextAfter, err := os.ReadFile(delegationcaller.CallerNextKeyPath(f.dir, "agent-a"))
	if err != nil || !bytes.Equal(nextBefore, nextAfter) {
		t.Fatalf(".next key retired despite unreadable pending state: %v", err)
	}
	if _, err := os.Stat(rr.RequestPath); err != nil {
		t.Fatalf("staged request removed despite unreadable pending state: %v", err)
	}
	entries, err := os.ReadDir(delegationcaller.RetiredDir(f.dir))
	if err == nil && len(entries) != 0 {
		t.Fatalf("discard retired keys despite unreadable pending state: %v", entries)
	}
	if raw, err := os.ReadFile(corruptPath); err != nil || string(raw) != `{"corrupt":` {
		t.Fatalf("corrupt pending record changed during failed discard: %s %v", raw, err)
	}
}

func TestProtectedCallerProvisioningRefusesStagingMutations(t *testing.T) {
	f := newCallerFixture(t)
	code, out, errs := f.request(t, "agent-a", "rule-send")
	if code != ExitOK {
		t.Fatalf("caller request: %d %s %s", code, out, errs)
	}
	var rr struct {
		CallerKey   string `json:"caller_key"`
		RequestPath string `json:"request_path"`
	}
	if err := json.Unmarshal([]byte(out), &rr); err != nil {
		t.Fatal(err)
	}
	keys, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	rawReq, err := os.ReadFile(rr.RequestPath)
	if err != nil {
		t.Fatal(err)
	}
	req, err := delegationcaller.VerifyRequest(rawReq, keys.Sign.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	callerPriv, err := identity.LoadEd25519(delegationcaller.CallerNextKeyPath(f.dir, "agent-a"))
	if err != nil {
		t.Fatal(err)
	}
	// Make the committed request already expired relative to the real clock;
	// the begin step runs under a staging clock before expiry so it lists this
	// exact digest, then crashes after begin.
	req.ExpiresAt = formatTime(time.Now().UTC().Add(-30 * time.Minute))
	expiredRaw, err := delegationcaller.SignRequest(req, callerPriv, keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rr.RequestPath, expiredRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	expiredDigest := delegationcaller.RequestDigest(expiredRaw)
	cand := f.policyWithRule(rr.CallerKey)
	rawPolicy, err := delegationpolicy.Sign(&cand, f.policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(f.dir, "policy-signed.json")
	if err := os.WriteFile(policyPath, rawPolicy, 0o644); err != nil {
		t.Fatal(err)
	}
	kid := identity.Fingerprint(f.policyPub)
	crash := errors.New("injected crash after begin")
	restoreFault := delegationprovisioning.InjectFaultAfterManifestAppend(func(e delegationprovisioning.Entry) error {
		if e.Kind == delegationprovisioning.KindBegin {
			return crash
		}
		return nil
	})
	restoreClock := delegationprovisioning.InjectStagingClock(func() time.Time {
		return time.Now().UTC().Add(-time.Hour)
	})
	code, out, errs = runCLI(t, "protected", "init", "--roles", "sender",
		"--expect-policy-kid", kid, "--policy", policyPath, "--data-dir", f.dir, "--json")
	restoreFault()
	restoreClock()
	if code == ExitOK || !strings.Contains(errs, "injected crash after begin") {
		t.Fatalf("init crash after begin: code %d out %q err %q", code, out, errs)
	}
	m, err := delegationprovisioning.Open(f.dir, "n1", keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if m == nil || m.Mode() != delegationprovisioning.ModeProvisioning {
		t.Fatalf("mode after begin crash = %v, want provisioning", m)
	}

	stagedBefore := snapshotFiles(t, delegationcaller.StagingDir(f.dir))
	if len(stagedBefore) != 1 {
		t.Fatalf("staged requests after begin crash = %v, want 1", stagedBefore)
	}
	nextPath := delegationcaller.CallerNextKeyPath(f.dir, "agent-a")
	nextBefore, err := os.ReadFile(nextPath)
	if err != nil {
		t.Fatal(err)
	}
	publishedBefore := snapshotFiles(t, delegationcaller.CallerRequestsDir(f.dir))
	retiredBefore := snapshotFiles(t, delegationcaller.RetiredDir(f.dir))
	manifestPath := delegationprovisioning.ManifestPath(f.dir)
	manifestBefore, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}

	// Renewal request must refuse even though the committed request is expired.
	code, out, errs = f.request(t, "agent-a", "rule-send")
	if code == ExitOK || !strings.Contains(out+errs, "provisioning_incomplete") {
		t.Fatalf("renewal during provisioning: code %d out %q err %q", code, out, errs)
	}
	assertFilesUnchanged(t, "staging during refused renewal", stagedBefore, snapshotFiles(t, delegationcaller.StagingDir(f.dir)))
	assertFilesUnchanged(t, "published requests during refused renewal", publishedBefore, snapshotFiles(t, delegationcaller.CallerRequestsDir(f.dir)))
	assertFilesUnchanged(t, "retired keys during refused renewal", retiredBefore, snapshotFiles(t, delegationcaller.RetiredDir(f.dir)))
	nextAfterRenewal, err := os.ReadFile(nextPath)
	if err != nil || !bytes.Equal(nextBefore, nextAfterRenewal) {
		t.Fatalf(".next key changed during refused renewal: %v", err)
	}
	manifestAfterRenewal, err := os.ReadFile(manifestPath)
	if err != nil || !bytes.Equal(manifestBefore, manifestAfterRenewal) {
		t.Fatalf("manifest changed during refused renewal: %v", err)
	}

	// Discard must refuse and leave the committed request and .next untouched.
	code, out, errs = f.request(t, "agent-a", "rule-send", "--discard-staged")
	if code == ExitOK || !strings.Contains(out+errs, "provisioning_incomplete") {
		t.Fatalf("discard during provisioning: code %d out %q err %q", code, out, errs)
	}
	assertFilesUnchanged(t, "staging during refused discard", stagedBefore, snapshotFiles(t, delegationcaller.StagingDir(f.dir)))
	assertFilesUnchanged(t, "published requests during refused discard", publishedBefore, snapshotFiles(t, delegationcaller.CallerRequestsDir(f.dir)))
	assertFilesUnchanged(t, "retired keys during refused discard", retiredBefore, snapshotFiles(t, delegationcaller.RetiredDir(f.dir)))
	nextAfterDiscard, err := os.ReadFile(nextPath)
	if err != nil || !bytes.Equal(nextBefore, nextAfterDiscard) {
		t.Fatalf(".next key changed during refused discard: %v", err)
	}
	manifestAfterDiscard, err := os.ReadFile(manifestPath)
	if err != nil || !bytes.Equal(manifestBefore, manifestAfterDiscard) {
		t.Fatalf("manifest changed during refused discard: %v", err)
	}

	// Resume then completes and publishes the committed expired request.
	code, out, errs = runCLI(t, "protected", "init", "--roles", "sender",
		"--expect-policy-kid", kid, "--policy", policyPath, "--data-dir", f.dir, "--json")
	if code != ExitOK {
		t.Fatalf("init resume after refused staging mutations: code %d out %q err %q", code, out, errs)
	}
	if staged := snapshotFiles(t, delegationcaller.StagingDir(f.dir)); len(staged) != 0 {
		t.Fatalf("staged requests after resume = %v, want none", staged)
	}
	published := snapshotFiles(t, delegationcaller.CallerRequestsDir(f.dir))
	if len(published) != 1 {
		t.Fatalf("published requests after resume = %d, want 1", len(published))
	}
	for _, raw := range published {
		if raw != string(expiredRaw) {
			t.Fatalf("published request bytes changed during resume")
		}
	}
	m, err = delegationprovisioning.Open(f.dir, "n1", keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if m == nil || m.Mode() != delegationprovisioning.ModeNormal {
		t.Fatalf("mode after resume = %v, want normal", m)
	}
	if got := m.Begin().StagedRequestDigests; len(got) != 1 || got[0] != expiredDigest {
		t.Fatalf("begin staged digests = %v, want [%s]", got, expiredDigest)
	}
}

func TestProtectedCallerRecoveryRefusesMissingReplacementKey(t *testing.T) {
	for _, tc := range []struct {
		name   string
		damage func(t *testing.T, path string)
	}{
		{"missing staged key", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}},
		{"invalid staged key", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("not a private key"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"valid mismatched Ed25519 staged key", func(t *testing.T, path string) {
			_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			writePrivKey(t, path, otherPriv)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCallerFixture(t)
			rf := f.prepareRotation(t)
			crash := errors.New("injected crash")
			restore := delegationcaller.InjectFaultAfterPendingWrite(func() error { return crash })
			code, out, errs := runCLI(t, "protected", "caller", "activate",
				"--approval", rf.approvalPath, "--reason", "caller_rotation", "--data-dir", f.dir)
			restore()
			if code == ExitOK || !strings.Contains(errs, "injected crash") {
				t.Fatalf("rotation activate crash after pending write: code %d out %q err %q", code, out, errs)
			}
			keys, err := identity.Load(f.dir)
			if err != nil {
				t.Fatal(err)
			}
			pendingBefore, err := delegationwriteahead.ReadAll(f.dir, keys.Sign)
			if err != nil || len(pendingBefore) != 1 || len(pendingBefore[0].Events) != 2 {
				t.Fatalf("pending after rotation pending write = %+v, %v", pendingBefore, err)
			}
			pendingPath := pendingBefore[0].Path
			pendingBytes, err := os.ReadFile(pendingPath)
			if err != nil {
				t.Fatal(err)
			}
			activePath := delegationcaller.CallerKeyPath(f.dir, "agent-a")
			activeBefore, err := os.ReadFile(activePath)
			if err != nil {
				t.Fatal(err)
			}
			nextPath := delegationcaller.CallerNextKeyPath(f.dir, "agent-a")
			if _, err := os.Stat(nextPath); err != nil {
				t.Fatalf("staged replacement key missing before damage: %v", err)
			}
			requestsBefore := snapshotFiles(t, delegationcaller.CallerRequestsDir(f.dir))
			retiredBefore := snapshotFiles(t, delegationcaller.RetiredDir(f.dir))
			auditDir := filepath.Join(f.dir, "state", "delegation-admin-audit")
			auditCP := filepath.Join(f.dir, "protected", "delegation-admin-audit.head")
			auditBefore, err := delegationadminaudit.Inspect(auditDir, auditCP, keys.Sign)
			if err != nil {
				t.Fatal(err)
			}
			tc.damage(t, nextPath)

			code, out, errs = runCLI(t, "protected", "recover", "--admin", "--data-dir", f.dir, "--json")
			if code == ExitOK || !strings.Contains(out+errs, "admin_operation_incomplete") {
				t.Fatalf("recover with bad replacement key: code %d out %q err %q", code, out, errs)
			}
			activeAfter, err := os.ReadFile(activePath)
			if err != nil || !bytes.Equal(activeBefore, activeAfter) {
				t.Fatalf("old active key changed after refusal: %v", err)
			}
			if _, err := os.Stat(delegationcaller.RetiredKeyPath(f.dir, rf.oldFP)); !os.IsNotExist(err) {
				t.Fatalf("old active key was retired despite missing replacement: %v", err)
			}
			if _, err := os.Stat(delegationcaller.ActivationRecordPath(f.dir, rf.callerFP)); !os.IsNotExist(err) {
				t.Fatalf("activation record written despite missing replacement: %v", err)
			}
			pendingAfter, err := delegationwriteahead.ReadAll(f.dir, keys.Sign)
			if err != nil || len(pendingAfter) != 1 || pendingAfter[0].Path != pendingPath ||
				len(pendingAfter[0].Events) != 2 {
				t.Fatalf("pending after refusal = %+v, %v", pendingAfter, err)
			}
			pendingBytesAfter, err := os.ReadFile(pendingAfter[0].Path)
			if err != nil || !bytes.Equal(pendingBytes, pendingBytesAfter) {
				t.Fatalf("pending record bytes changed after refusal: %v", err)
			}
			assertFilesUnchanged(t, "published requests after refusal", requestsBefore, snapshotFiles(t, delegationcaller.CallerRequestsDir(f.dir)))
			assertFilesUnchanged(t, "retired keys after refusal", retiredBefore, snapshotFiles(t, delegationcaller.RetiredDir(f.dir)))
			auditAfter, err := delegationadminaudit.Inspect(auditDir, auditCP, keys.Sign)
			if err != nil {
				t.Fatal(err)
			}
			if len(auditAfter) != len(auditBefore) {
				t.Fatalf("admin audit changed after refusal: before %d events, after %d", len(auditBefore), len(auditAfter))
			}
		})
	}
}

func TestProtectedCallerRecoveryRefusesDamagedReplacementAfterRecord(t *testing.T) {
	for _, tc := range []struct {
		name   string
		damage func(t *testing.T, path string)
	}{
		{"missing staged key", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}},
		{"invalid staged key", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("not a private key"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"valid mismatched Ed25519 staged key", func(t *testing.T, path string) {
			_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			writePrivKey(t, path, otherPriv)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCallerFixture(t)
			rf := f.prepareRotation(t)
			crash := errors.New("injected crash")
			restore := delegationcaller.InjectFaultAfterRecordWrite(func() error { return crash })
			code, out, errs := runCLI(t, "protected", "caller", "activate",
				"--approval", rf.approvalPath, "--reason", "caller_rotation", "--data-dir", f.dir)
			restore()
			if code == ExitOK || !strings.Contains(errs, "injected crash") {
				t.Fatalf("rotation activate crash after record write: code %d out %q err %q", code, out, errs)
			}
			keys, err := identity.Load(f.dir)
			if err != nil {
				t.Fatal(err)
			}
			recordPath := delegationcaller.ActivationRecordPath(f.dir, rf.callerFP)
			recordBefore, err := os.ReadFile(recordPath)
			if err != nil {
				t.Fatalf("activation record missing after record-write crash: %v", err)
			}
			pendingBefore, err := delegationwriteahead.ReadAll(f.dir, keys.Sign)
			if err != nil || len(pendingBefore) != 1 || len(pendingBefore[0].Events) != 2 {
				t.Fatalf("pending after record-write crash = %+v, %v", pendingBefore, err)
			}
			pendingPath := pendingBefore[0].Path
			pendingBytes, err := os.ReadFile(pendingPath)
			if err != nil {
				t.Fatal(err)
			}
			activePath := delegationcaller.CallerKeyPath(f.dir, "agent-a")
			activeBefore, err := os.ReadFile(activePath)
			if err != nil {
				t.Fatal(err)
			}
			nextPath := delegationcaller.CallerNextKeyPath(f.dir, "agent-a")
			if _, err := os.Stat(nextPath); err != nil {
				t.Fatalf("staged replacement key missing before damage: %v", err)
			}
			requestsBefore := snapshotFiles(t, delegationcaller.CallerRequestsDir(f.dir))
			retiredBefore := snapshotFiles(t, delegationcaller.RetiredDir(f.dir))
			auditDir := filepath.Join(f.dir, "state", "delegation-admin-audit")
			auditCP := filepath.Join(f.dir, "protected", "delegation-admin-audit.head")
			auditBefore, err := delegationadminaudit.Inspect(auditDir, auditCP, keys.Sign)
			if err != nil {
				t.Fatal(err)
			}
			tc.damage(t, nextPath)

			code, out, errs = runCLI(t, "protected", "recover", "--admin", "--data-dir", f.dir, "--json")
			if code == ExitOK || !strings.Contains(out+errs, "admin_operation_incomplete") {
				t.Fatalf("recover with damaged replacement after record: code %d out %q err %q", code, out, errs)
			}
			// CLI activation rerun must wrap the same refusal code as P4.
			code, out, errs = runCLI(t, "protected", "caller", "activate",
				"--approval", rf.approvalPath, "--reason", "caller_rotation", "--data-dir", f.dir)
			if code == ExitOK || !strings.Contains(out+errs, "admin_operation_incomplete") {
				t.Fatalf("activate rerun with damaged replacement after record: code %d out %q err %q", code, out, errs)
			}
			activeAfter, err := os.ReadFile(activePath)
			if err != nil || !bytes.Equal(activeBefore, activeAfter) {
				t.Fatalf("old active key changed after refusal: %v", err)
			}
			if _, err := os.Stat(delegationcaller.RetiredKeyPath(f.dir, rf.oldFP)); !os.IsNotExist(err) {
				t.Fatalf("old active key was retired despite damaged replacement: %v", err)
			}
			recordAfter, err := os.ReadFile(recordPath)
			if err != nil || !bytes.Equal(recordBefore, recordAfter) {
				t.Fatalf("activation record changed after refusal: %v", err)
			}
			pendingAfter, err := delegationwriteahead.ReadAll(f.dir, keys.Sign)
			if err != nil || len(pendingAfter) != 1 || pendingAfter[0].Path != pendingPath ||
				len(pendingAfter[0].Events) != 2 {
				t.Fatalf("pending after refusal = %+v, %v", pendingAfter, err)
			}
			pendingBytesAfter, err := os.ReadFile(pendingAfter[0].Path)
			if err != nil || !bytes.Equal(pendingBytes, pendingBytesAfter) {
				t.Fatalf("pending record bytes changed after refusal: %v", err)
			}
			assertFilesUnchanged(t, "published requests after refusal", requestsBefore, snapshotFiles(t, delegationcaller.CallerRequestsDir(f.dir)))
			assertFilesUnchanged(t, "retired keys after refusal", retiredBefore, snapshotFiles(t, delegationcaller.RetiredDir(f.dir)))
			auditAfter, err := delegationadminaudit.Inspect(auditDir, auditCP, keys.Sign)
			if err != nil {
				t.Fatal(err)
			}
			if len(auditAfter) != len(auditBefore) {
				t.Fatalf("admin audit changed after refusal: before %d events, after %d", len(auditBefore), len(auditAfter))
			}
		})
	}
}

func TestProtectedCallerLifecycleReadUnderDaemonLock(t *testing.T) {
	f := newCallerFixture(t)
	fl := f.prepareFlow(t, "agent-a", "rule-send")
	keys, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	m, err := delegationprovisioning.Open(f.dir, "n1", keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Append(delegationprovisioning.Entry{Kind: delegationprovisioning.KindRetired}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(f.dir, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	lock, err := config.AcquireLock(filepath.Join(f.dir, "run", "daemon.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	policyPath := filepath.Join(f.dir, "policy-lock.json")
	rawPolicy, err := delegationpolicy.Sign(&fl.candidate, f.policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policyPath, rawPolicy, 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		args []string
	}{
		{"caller request", []string{"protected", "caller", "request", "--agent", "agent-a", "--rule", "rule-send",
			"--reason", "register", "--data-dir", f.dir}},
		{"caller activate", []string{"protected", "caller", "activate", "--approval", fl.approvalPath,
			"--reason", "register", "--data-dir", f.dir}},
		{"policy install", []string{"protected", "policy", "install", "--in", policyPath,
			"--reason", "operator_update", "--data-dir", f.dir}},
	}
	for _, tc := range cases {
		code, out, errs := runCLI(t, tc.args...)
		if code == ExitOK || !strings.Contains(out+errs, "lock") {
			t.Fatalf("%s read lifecycle without holding daemon lock: code %d out %q err %q",
				tc.name, code, out, errs)
		}
		if strings.Contains(out+errs, "mode") {
			t.Fatalf("%s reported lifecycle refusal before lock refusal: %q", tc.name, out+errs)
		}
	}
}
