package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/delegationfirstprofile"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/roster"
)

type protectedFixture struct {
	dir           string
	policyPriv    ed25519.PrivateKey
	policyPub     ed25519.PublicKey
	policyKeyPath string
	policyPubPath string
	rosterPath    string
	trustPath     string
	roster        *roster.Roster
	candidate     delegationpolicy.Policy
	candidatePath string
	secondRule    delegationpolicy.Rule
	nodeAKey      string
	agentAKey     string
}

func protectedNewFixture(t *testing.T) *protectedFixture {
	t.Helper()
	dir := t.TempDir()
	f := &protectedFixture{dir: dir}
	f.policyPub, f.policyPriv = signKey(t)
	f.policyKeyPath = filepath.Join(dir, "delegation-policy.ed25519")
	f.policyPubPath = filepath.Join(dir, "delegation-policy.ed25519.pub")
	writePrivKey(t, f.policyKeyPath, f.policyPriv)
	if err := os.WriteFile(f.policyPubPath, []byte(identity.SignKeyString(f.policyPub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	capPub, capPriv := signKey(t)
	matePub, matePriv := signKey(t)
	issuerPub, issuerPriv := signKey(t)
	callerPub, callerPriv := signKey(t)
	statusPub, statusPriv := signKey(t)
	_ = issuerPriv
	_ = callerPriv
	_ = statusPriv
	issuer2Pub, _ := signKey(t)
	caller2Pub, _ := signKey(t)
	status2Pub, _ := signKey(t)
	nodeAPub, _ := signKey(t)
	nodeBPub, _ := signKey(t)
	hubPub, _ := signKey(t)
	hub2Pub, _ := signKey(t)
	agentAPub, _ := signKey(t)
	agentBPub, _ := signKey(t)
	f.nodeAKey = identity.SignKeyString(nodeAPub)
	f.agentAKey = identity.SignKeyString(agentAPub)

	nodes := []roster.Node{
		{ID: "node-a", SignKey: f.nodeAKey, EncKey: encKeyString(t),
			TLSSPKI: "sha256:" + strings.Repeat("11", 32), Listen: []string{},
			Agents:    []string{"agent-a", "agent-a2"},
			AgentKeys: map[string]string{"agent-a": f.agentAKey}},
		{ID: "node-b", SignKey: identity.SignKeyString(nodeBPub), EncKey: encKeyString(t),
			TLSSPKI: "sha256:" + strings.Repeat("22", 32), Listen: []string{},
			Agents:    []string{"agent-b", "agent-b2"},
			AgentKeys: map[string]string{"agent-b": identity.SignKeyString(agentBPub)}},
		{ID: "hub", SignKey: identity.SignKeyString(hubPub), EncKey: encKeyString(t),
			TLSSPKI: "sha256:" + strings.Repeat("33", 32), Listen: []string{}},
		{ID: "hub2", SignKey: identity.SignKeyString(hub2Pub), EncKey: encKeyString(t),
			TLSSPKI: "sha256:" + strings.Repeat("44", 32), Listen: []string{}},
	}
	raw, err := roster.Sign(&roster.Roster{Nodes: nodes}, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: capPriv},
		{KeyID: roster.KeyMate, Key: matePriv},
	}, nil, nil)
	if err != nil {
		t.Fatalf("sign roster: %v", err)
	}
	f.rosterPath = filepath.Join(dir, "roster.json")
	if err := os.WriteFile(f.rosterPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	trustRaw, err := json.MarshalIndent(map[string]string{
		"coordinator_key": identity.SignKeyString(capPub),
		"mate_key":        identity.SignKeyString(matePub),
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	f.trustPath = filepath.Join(dir, "roster-trust.json")
	if err := os.WriteFile(f.trustPath, append(trustRaw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := roster.Verify(raw, roster.Keyring{Captain: capPub, Mate: matePub})
	if err != nil {
		t.Fatalf("verify fixture roster: %v", err)
	}
	f.roster = r
	rosterDigest, err := roster.Hash(raw)
	if err != nil {
		t.Fatal(err)
	}
	f.candidate = delegationpolicy.Policy{
		V:            delegationpolicy.Version,
		Type:         delegationpolicy.DocType,
		Domain:       "example.test",
		Seq:          1,
		Prev:         "",
		RosterSeq:    int64(r.Seq),
		RosterDigest: rosterDigest,
		IssuedAt:     "2026-12-20T10:00:00.000Z",
		NotAfter:     "2026-12-21T10:00:00.000Z",
		KeyID:        identity.Fingerprint(f.policyPub),
		Rules: []delegationpolicy.Rule{{
			RuleID:             "rule-text",
			Enabled:            true,
			Issuer:             "hub",
			IssuerKey:          identity.SignKeyString(issuerPub),
			SubjectNode:        "node-a",
			SubjectAgent:       "agent-a",
			CallerKey:          identity.SignKeyString(callerPub),
			RepresentedAgent:   "agent-a",
			AudienceNode:       "node-b",
			DestinationAgent:   "agent-b",
			Operation:          "send.text",
			MessageKind:        "msg.text",
			MaxLifetimeSeconds: 60,
			Freshness:          "fresh",
			StatusNode:         "hub",
			StatusKey:          identity.SignKeyString(statusPub),
			MaxDepth:           0,
		}},
	}
	f.secondRule = delegationpolicy.Rule{
		RuleID:             "rule-two",
		Enabled:            true,
		Issuer:             "hub2",
		IssuerKey:          identity.SignKeyString(issuer2Pub),
		SubjectNode:        "node-a",
		SubjectAgent:       "agent-a2",
		CallerKey:          identity.SignKeyString(caller2Pub),
		RepresentedAgent:   "agent-a2",
		AudienceNode:       "node-b",
		DestinationAgent:   "agent-b2",
		Operation:          "send.text",
		MessageKind:        "msg.text",
		MaxLifetimeSeconds: 60,
		Freshness:          "fresh",
		StatusNode:         "hub2",
		StatusKey:          identity.SignKeyString(status2Pub),
		MaxDepth:           0,
	}
	f.candidatePath = filepath.Join(dir, "candidate.json")
	protectedWriteCandidate(t, f.candidatePath, f.candidate)
	return f
}

func protectedPolicyCopy(p delegationpolicy.Policy) delegationpolicy.Policy {
	out := p
	out.Rules = append([]delegationpolicy.Rule(nil), p.Rules...)
	return out
}

func protectedWriteCandidate(t *testing.T, path string, p delegationpolicy.Policy) {
	t.Helper()
	raw, err := json.MarshalIndent(&p, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func protectedNewApproval(t *testing.T, priv ed25519.PrivateKey, p *delegationpolicy.Policy, rule delegationpolicy.Rule, candidateDigest, challengeID string) (*delegationfirstprofile.Approval, []byte) {
	t.Helper()
	scope, err := delegationfirstprofile.ScopeDigest(p, rule)
	if err != nil {
		t.Fatal(err)
	}
	a := &delegationfirstprofile.Approval{
		ChallengeID:     challengeID,
		RequestDigest:   "sha256:" + strings.Repeat("11", 32),
		Agent:           rule.SubjectAgent,
		CallerKey:       rule.CallerKey,
		RuleID:          rule.RuleID,
		ScopeDigest:     scope,
		CandidateDigest: candidateDigest,
		RosterSeq:       p.RosterSeq,
		RosterDigest:    p.RosterDigest,
	}
	raw, err := delegationfirstprofile.SignApproval(a, priv)
	if err != nil {
		t.Fatalf("sign approval: %v", err)
	}
	return a, raw
}

func protectedWriteFile(t *testing.T, path string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func protectedRunSign(t *testing.T, f *protectedFixture, p delegationpolicy.Policy, extra ...string) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	in := filepath.Join(dir, "candidate.json")
	protectedWriteCandidate(t, in, p)
	args := []string{"protected", "policy", "sign", "--in", in,
		"--key", f.policyKeyPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath}
	args = append(args, extra...)
	return runCLI(t, args...)
}

func TestProtectedKeygenNamesAndModes(t *testing.T) {
	dir := t.TempDir()
	code, out, errs := runCLI(t, "protected", "keygen", "--purpose", "policy", "--dir", dir, "--json")
	if code != ExitOK {
		t.Fatalf("keygen policy: exit %d, stderr %q", code, errs)
	}
	var res struct {
		Purpose     string `json:"purpose"`
		KeyID       string `json:"key_id"`
		SignKey     string `json:"sign_key"`
		PrivatePath string `json:"private_path"`
		PublicPath  string `json:"public_path"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("keygen JSON: %v\n%s", err, out)
	}
	if res.Purpose != "policy" || res.PrivatePath != filepath.Join(dir, "delegation-policy.ed25519") ||
		res.PublicPath != filepath.Join(dir, "delegation-policy.ed25519.pub") {
		t.Fatalf("keygen result = %+v", res)
	}
	pub, err := identity.ParseSignKey(res.SignKey)
	if err != nil {
		t.Fatalf("sign_key does not parse: %v", err)
	}
	if res.KeyID != identity.Fingerprint(pub) {
		t.Fatalf("key_id %q != fingerprint %q", res.KeyID, identity.Fingerprint(pub))
	}
	privInfo, err := os.Stat(res.PrivatePath)
	if err != nil {
		t.Fatal(err)
	}
	if privInfo.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode = %o, want 600", privInfo.Mode().Perm())
	}
	pubInfo, err := os.Stat(res.PublicPath)
	if err != nil {
		t.Fatal(err)
	}
	if pubInfo.Mode().Perm() != 0o644 {
		t.Fatalf("public key mode = %o, want 644", pubInfo.Mode().Perm())
	}
	pubRaw, err := os.ReadFile(res.PublicPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(pubRaw)) != res.SignKey {
		t.Fatalf("public key file = %q, want %q", strings.TrimSpace(string(pubRaw)), res.SignKey)
	}
	privBefore, err := os.ReadFile(res.PrivatePath)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := identity.LoadEd25519(res.PrivatePath)
	if err != nil {
		t.Fatalf("load generated key: %v", err)
	}
	if identity.SignKeyString(loaded.Public().(ed25519.PublicKey)) != res.SignKey {
		t.Fatal("generated private key does not match public key")
	}
	if code, _, _ := runCLI(t, "protected", "keygen", "--purpose", "policy", "--dir", dir); code == ExitOK {
		t.Fatal("keygen overwrote an existing policy key")
	}
	privAfter, err := os.ReadFile(res.PrivatePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(privBefore, privAfter) {
		t.Fatal("refused keygen modified the existing private key")
	}
	// Public-only existing file must refuse without leaving a new private key.
	blockedDir := t.TempDir()
	existingPub := filepath.Join(blockedDir, "delegation-status.ed25519.pub")
	if err := os.WriteFile(existingPub, []byte("existing\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, "protected", "keygen", "--purpose", "status", "--dir", blockedDir); code == ExitOK {
		t.Fatal("keygen overwrote an existing public key")
	}
	if _, err := os.Stat(filepath.Join(blockedDir, "delegation-status.ed25519")); !os.IsNotExist(err) {
		t.Fatalf("refused keygen left a private key behind: %v", err)
	}

	cases := []struct {
		name     string
		args     []string
		wantPriv string
		wantPub  string
	}{
		{"issuer", []string{"--purpose", "issuer"}, "delegation-issuer.ed25519", "delegation-issuer.ed25519.pub"},
		{"issuer stage", []string{"--purpose", "issuer", "--stage"}, "delegation-issuer.next.ed25519", "delegation-issuer.next.pub"},
		{"status", []string{"--purpose", "status"}, "delegation-status.ed25519", "delegation-status.ed25519.pub"},
		{"caller", []string{"--purpose", "caller", "--agent", "agent-a"}, "delegation-caller-agent-a.ed25519", "delegation-caller-agent-a.ed25519.pub"},
		{"caller stage", []string{"--purpose", "caller", "--agent", "agent-a", "--stage"}, "delegation-caller-agent-a.next.ed25519", "delegation-caller-agent-a.next.pub"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			caseDir := t.TempDir()
			args := []string{"protected", "keygen"}
			args = append(args, tc.args...)
			args = append(args, "--dir", caseDir)
			code, out, errs := runCLI(t, args...)
			if code != ExitOK {
				t.Fatalf("keygen: exit %d, stderr %q", code, errs)
			}
			if !strings.Contains(out, "key_id: sha256:") {
				t.Fatalf("output lacks key_id: %q", out)
			}
			privPath := filepath.Join(caseDir, tc.wantPriv)
			pubPath := filepath.Join(caseDir, tc.wantPub)
			if !strings.Contains(out, privPath) || !strings.Contains(out, pubPath) {
				t.Fatalf("output lacks paths %s / %s: %q", privPath, pubPath, out)
			}
			pi, err := os.Stat(privPath)
			if err != nil {
				t.Fatal(err)
			}
			ui, err := os.Stat(pubPath)
			if err != nil {
				t.Fatal(err)
			}
			if pi.Mode().Perm() != 0o600 || ui.Mode().Perm() != 0o644 {
				t.Fatalf("modes = %o/%o, want 600/644", pi.Mode().Perm(), ui.Mode().Perm())
			}
		})
	}
	for _, args := range [][]string{
		{"protected", "keygen", "--dir", dir},
		{"protected", "keygen", "--purpose", "caller", "--dir", dir},
		{"protected", "keygen", "--purpose", "status", "--stage", "--dir", dir},
		{"protected", "keygen", "--purpose", "policy", "--dir", dir, "--stage"},
	} {
		if code, _, _ := runCLI(t, args...); code != ExitUsage {
			t.Errorf("keygen %v exit = %d, want usage", args, code)
		}
	}
}

func TestProtectedPolicyCandidateCanonical(t *testing.T) {
	f := protectedNewFixture(t)
	input, err := os.ReadFile(f.candidatePath)
	if err != nil {
		t.Fatal(err)
	}
	_, want, err := delegationpolicy.ParseCandidate(input)
	if err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(t.TempDir(), "canonical.json")
	code, _, errs := runCLI(t, "protected", "policy", "candidate", "--in", f.candidatePath, "--out", outPath)
	if code != ExitOK {
		t.Fatalf("candidate: exit %d, stderr %q", code, errs)
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("candidate output differs from canonical unsigned JCS:\ngot  %s\nwant %s", got, want)
	}
	code, stdout, errs := runCLI(t, "protected", "policy", "candidate", "--in", f.candidatePath)
	if code != ExitOK {
		t.Fatalf("candidate stdout: exit %d, stderr %q", code, errs)
	}
	if !bytes.Equal([]byte(stdout), want) {
		t.Fatalf("candidate stdout differs:\ngot  %q\nwant %q", stdout, want)
	}
	canonicalIn := filepath.Join(t.TempDir(), "canonical-in.json")
	protectedWriteFile(t, canonicalIn, want)
	code, stdout, errs = runCLI(t, "protected", "policy", "candidate", "--in", canonicalIn)
	if code != ExitOK || !bytes.Equal([]byte(stdout), want) {
		t.Fatalf("canonical candidate changed: exit %d stderr %q", code, errs)
	}
	signedPolicy := protectedPolicyCopy(f.candidate)
	signedRaw, err := delegationpolicy.Sign(&signedPolicy, f.policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	signedPath := filepath.Join(t.TempDir(), "signed.json")
	protectedWriteFile(t, signedPath, signedRaw)
	if code, _, _ := runCLI(t, "protected", "policy", "candidate", "--in", signedPath); code == ExitOK {
		t.Fatal("candidate accepted a signed policy document")
	}
}

func TestProtectedRuleScopeDigest(t *testing.T) {
	f := protectedNewFixture(t)
	want, err := delegationfirstprofile.ScopeDigest(&f.candidate, f.candidate.Rules[0])
	if err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCLI(t, "protected", "rule", "scope-digest",
		"--policy", f.candidatePath, "--rule", "rule-text", "--json")
	if code != ExitOK {
		t.Fatalf("scope-digest: exit %d, stderr %q", code, errs)
	}
	var res struct {
		RuleID      string `json:"rule_id"`
		ScopeDigest string `json:"scope_digest"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("scope-digest JSON: %v\n%s", err, out)
	}
	if res.RuleID != "rule-text" || res.ScopeDigest != want {
		t.Fatalf("scope-digest = %+v, want %s", res, want)
	}
	code, out, errs = runCLI(t, "protected", "rule", "scope-digest",
		"--policy", f.candidatePath, "--rule", "rule-text")
	if code != ExitOK || strings.TrimSpace(out) != want {
		t.Fatalf("scope-digest plain = %q (exit %d stderr %q), want %s", out, code, errs, want)
	}
	signedPolicy := protectedPolicyCopy(f.candidate)
	signedRaw, err := delegationpolicy.Sign(&signedPolicy, f.policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	signedPath := filepath.Join(t.TempDir(), "signed.json")
	protectedWriteFile(t, signedPath, signedRaw)
	code, out, errs = runCLI(t, "protected", "rule", "scope-digest",
		"--policy", signedPath, "--rule", "rule-text")
	if code != ExitOK || strings.TrimSpace(out) != want {
		t.Fatalf("scope-digest signed = %q (exit %d stderr %q), want %s", out, code, errs, want)
	}
	if code, _, _ := runCLI(t, "protected", "rule", "scope-digest",
		"--policy", f.candidatePath, "--rule", "missing"); code == ExitOK {
		t.Fatal("scope-digest accepted an unknown rule")
	}
}

func TestProtectedPolicySignVerifyHappyPath(t *testing.T) {
	f := protectedNewFixture(t)
	digest, err := f.candidate.Digest()
	if err != nil {
		t.Fatal(err)
	}
	approvalsDir := t.TempDir()
	_, rawApproval := protectedNewApproval(t, f.policyPriv, &f.candidate, f.candidate.Rules[0], digest, "challenge-1")
	protectedWriteFile(t, filepath.Join(approvalsDir, "caller-approval.json"), rawApproval)
	work := t.TempDir()
	signedPath := filepath.Join(work, "policy.json")
	code, out, errs := runCLI(t, "protected", "policy", "sign",
		"--in", f.candidatePath, "--key", f.policyKeyPath,
		"--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--approvals", approvalsDir, "--out", signedPath)
	if code != ExitOK {
		t.Fatalf("policy sign: exit %d, stdout %q, stderr %q", code, out, errs)
	}
	raw, err := os.ReadFile(signedPath)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := delegationpolicy.Verify(raw, f.policyPub)
	if err != nil {
		t.Fatalf("signed policy does not verify: %v", err)
	}
	gotDigest, err := signed.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if gotDigest != digest {
		t.Fatalf("signed digest %s != candidate digest %s", gotDigest, digest)
	}
	if err := delegationfirstprofile.CheckPolicy(signed, f.roster); err != nil {
		t.Fatalf("signed policy fails CheckPolicy: %v", err)
	}
	code, stdout, errs := runCLI(t, "protected", "policy", "sign",
		"--in", f.candidatePath, "--key", f.policyKeyPath,
		"--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--approvals", approvalsDir)
	if code != ExitOK {
		t.Fatalf("policy sign stdout: exit %d, stderr %q", code, errs)
	}
	if !bytes.Equal([]byte(stdout), raw) {
		t.Fatal("policy sign output differs between --out and stdout")
	}

	code, out, errs = runCLI(t, "protected", "policy", "verify",
		"--in", signedPath, "--policy-key", f.policyPubPath,
		"--roster", f.rosterPath, "--roster-trust", f.trustPath, "--json")
	if code != ExitOK {
		t.Fatalf("policy verify: exit %d, stderr %q", code, errs)
	}
	var res struct {
		Verified bool   `json:"verified"`
		Seq      int64  `json:"seq"`
		Digest   string `json:"digest"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("verify JSON: %v\n%s", err, out)
	}
	if !res.Verified || res.Seq != 1 || res.Digest != digest {
		t.Fatalf("verify result = %+v", res)
	}
	code, out, errs = runCLI(t, "protected", "policy", "verify",
		"--in", signedPath, "--policy-key", identity.SignKeyString(f.policyPub))
	if code != ExitOK || !strings.Contains(out, "OK seq=1") {
		t.Fatalf("policy verify inline key: exit %d, out %q, stderr %q", code, out, errs)
	}
	wrongPub, _ := signKey(t)
	if code, _, _ := runCLI(t, "protected", "policy", "verify",
		"--in", signedPath, "--policy-key", identity.SignKeyString(wrongPub)); code == ExitOK {
		t.Fatal("policy verify accepted a wrong policy key")
	}
	code, out, errs = runCLI(t, "protected", "policy", "verify",
		"--in", signedPath, "--policy-key", f.policyPubPath,
		"--roster", f.rosterPath, "--roster-trust", filepath.Join(t.TempDir(), "missing-trust.json"))
	if code == ExitOK {
		t.Fatal("policy verify accepted a missing trust file")
	}
	if !strings.Contains(errs, "missing-trust") && !strings.Contains(errs, "no such file") {
		t.Fatalf("verify missing trust refusal unclear: %q", errs)
	}
}

func TestProtectedPolicySignRefusals(t *testing.T) {
	f := protectedNewFixture(t)
	emptyApprovals := t.TempDir()

	ruleCases := []struct {
		name   string
		want   string
		mutate func(*delegationpolicy.Rule)
	}{
		{"bounded freshness", "freshness", func(r *delegationpolicy.Rule) { r.Freshness = "bounded" }},
		{"send.task", "operation", func(r *delegationpolicy.Rule) {
			r.Operation = "send.task"
			r.MessageKind = "msg.task"
		}},
		{"depth above zero", "max_depth", func(r *delegationpolicy.Rule) { r.MaxDepth = 1 }},
		{"lifetime above 120", "max_lifetime_seconds", func(r *delegationpolicy.Rule) { r.MaxLifetimeSeconds = 121 }},
		{"bad rule id", "rule_id", func(r *delegationpolicy.Rule) { r.RuleID = "rule-\u00e9" }},
		{"key reuse policy key", "policy key_id", func(r *delegationpolicy.Rule) {
			r.CallerKey = identity.SignKeyString(f.policyPub)
		}},
		{"key reuse roster node", "sign_key", func(r *delegationpolicy.Rule) { r.IssuerKey = f.nodeAKey }},
		{"key reuse agent key", "agent_keys", func(r *delegationpolicy.Rule) { r.CallerKey = f.agentAKey }},
	}
	for _, tc := range ruleCases {
		t.Run(tc.name, func(t *testing.T) {
			p := protectedPolicyCopy(f.candidate)
			tc.mutate(&p.Rules[0])
			code, _, errs := protectedRunSign(t, f, p, "--approvals", emptyApprovals)
			if code == ExitOK {
				t.Fatalf("%s accepted", tc.name)
			}
			if tc.want != "" && !strings.Contains(errs, tc.want) {
				t.Fatalf("%s refusal %q does not mention %q", tc.name, errs, tc.want)
			}
		})
	}

	t.Run("scope collision", func(t *testing.T) {
		p := protectedPolicyCopy(f.candidate)
		r2 := f.secondRule
		r2.RuleID = "rule-collide"
		r2.SubjectNode = "node-c"
		r2.SubjectAgent = "agent-a"
		r2.RepresentedAgent = "agent-a"
		r2.DestinationAgent = "agent-b"
		p.Rules = append(p.Rules, r2)
		code, _, errs := protectedRunSign(t, f, p, "--approvals", emptyApprovals)
		if code == ExitOK || !strings.Contains(errs, "selector scope") {
			t.Fatalf("scope collision: exit %d stderr %q", code, errs)
		}
	})

	t.Run("unauthenticated roster", func(t *testing.T) {
		wrongCapPub, _ := signKey(t)
		wrongMatePub, _ := signKey(t)
		trustRaw, err := json.Marshal(map[string]string{
			"coordinator_key": identity.SignKeyString(wrongCapPub),
			"mate_key":        identity.SignKeyString(wrongMatePub),
		})
		if err != nil {
			t.Fatal(err)
		}
		trustPath := filepath.Join(t.TempDir(), "wrong-trust.json")
		protectedWriteFile(t, trustPath, trustRaw)
		code, _, errs := runCLI(t, "protected", "policy", "sign",
			"--in", f.candidatePath, "--key", f.policyKeyPath,
			"--roster", f.rosterPath, "--roster-trust", trustPath,
			"--approvals", emptyApprovals)
		if code == ExitOK || !strings.Contains(errs, "unauthenticated roster") {
			t.Fatalf("unauthenticated roster: exit %d stderr %q", code, errs)
		}
	})

	t.Run("genesis with empty approvals", func(t *testing.T) {
		code, _, errs := protectedRunSign(t, f, f.candidate, "--approvals", emptyApprovals)
		if code == ExitOK || !strings.Contains(errs, "genesis") {
			t.Fatalf("genesis empty approvals: exit %d stderr %q", code, errs)
		}
	})

	t.Run("omitted approval", func(t *testing.T) {
		p := protectedPolicyCopy(f.candidate)
		p.Rules = append(p.Rules, f.secondRule)
		digest, err := p.Digest()
		if err != nil {
			t.Fatal(err)
		}
		approvalsDir := t.TempDir()
		_, raw := protectedNewApproval(t, f.policyPriv, &p, p.Rules[0], digest, "challenge-1")
		protectedWriteFile(t, filepath.Join(approvalsDir, "rule-text.json"), raw)
		code, _, errs := protectedRunSign(t, f, p, "--approvals", approvalsDir)
		if code == ExitOK || !strings.Contains(errs, "rule-two") {
			t.Fatalf("omitted approval: exit %d stderr %q", code, errs)
		}
	})

	t.Run("scope change without approval", func(t *testing.T) {
		prev := protectedPolicyCopy(f.candidate)
		prevRaw, err := delegationpolicy.Sign(&prev, f.policyPriv)
		if err != nil {
			t.Fatal(err)
		}
		prevPath := filepath.Join(t.TempDir(), "prev.json")
		protectedWriteFile(t, prevPath, prevRaw)
		prevDigest, err := prev.Digest()
		if err != nil {
			t.Fatal(err)
		}
		_, ledgerRaw := protectedNewApproval(t, f.policyPriv, &prev, prev.Rules[0], prevDigest, "challenge-prev")
		ledgerPath := filepath.Join(t.TempDir(), "ledger.jsonl")
		protectedWriteFile(t, ledgerPath, append(append([]byte{}, ledgerRaw...), '\n'))
		next := protectedPolicyCopy(f.candidate)
		next.Seq = 2
		next.Prev = prevDigest
		next.Rules[0].MaxLifetimeSeconds = 90
		code, _, errs := protectedRunSign(t, f, next,
			"--prev", prevPath, "--ledger", ledgerPath, "--approvals", emptyApprovals)
		if code == ExitOK || !strings.Contains(errs, "not covered") {
			t.Fatalf("scope change without approval: exit %d stderr %q", code, errs)
		}
	})

	t.Run("unused approval", func(t *testing.T) {
		p := protectedPolicyCopy(f.candidate)
		digest, err := p.Digest()
		if err != nil {
			t.Fatal(err)
		}
		approvalsDir := t.TempDir()
		_, good := protectedNewApproval(t, f.policyPriv, &p, p.Rules[0], digest, "challenge-1")
		protectedWriteFile(t, filepath.Join(approvalsDir, "good.json"), good)
		other := p.Rules[0]
		other.RuleID = "rule-other"
		_, extra := protectedNewApproval(t, f.policyPriv, &p, other, digest, "challenge-2")
		protectedWriteFile(t, filepath.Join(approvalsDir, "extra.json"), extra)
		code, _, errs := protectedRunSign(t, f, p, "--approvals", approvalsDir)
		if code == ExitOK || !strings.Contains(errs, "unused") {
			t.Fatalf("unused approval: exit %d stderr %q", code, errs)
		}
	})
}

func TestProtectedPolicyIssuerRotationLedgerAndSuccessorVerify(t *testing.T) {
	f := protectedNewFixture(t)
	work := t.TempDir()
	prev := protectedPolicyCopy(f.candidate)
	prevRaw, err := delegationpolicy.Sign(&prev, f.policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	prevPath := filepath.Join(work, "prev.json")
	protectedWriteFile(t, prevPath, prevRaw)
	prevDigest, err := prev.Digest()
	if err != nil {
		t.Fatal(err)
	}
	prevScope, err := delegationfirstprofile.ScopeDigest(&prev, prev.Rules[0])
	if err != nil {
		t.Fatal(err)
	}
	_, ledgerRaw := protectedNewApproval(t, f.policyPriv, &prev, prev.Rules[0], prevDigest, "challenge-prev")
	ledgerPath := filepath.Join(work, "ledger.jsonl")
	protectedWriteFile(t, ledgerPath, append(append([]byte{}, ledgerRaw...), '\n'))

	newIssuerPub, _ := signKey(t)
	succ := protectedPolicyCopy(f.candidate)
	succ.Seq = 2
	succ.Prev = prevDigest
	succ.Rules[0].IssuerKey = identity.SignKeyString(newIssuerPub)
	succPath := filepath.Join(work, "succ.json")
	protectedWriteCandidate(t, succPath, succ)
	emptyApprovals := t.TempDir()
	signedPath := filepath.Join(work, "succ.signed.json")
	code, out, errs := runCLI(t, "protected", "policy", "sign",
		"--in", succPath, "--key", f.policyKeyPath,
		"--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--approvals", emptyApprovals, "--prev", prevPath,
		"--ledger", ledgerPath, "--out", signedPath)
	if code != ExitOK {
		t.Fatalf("issuer rotation successor sign: exit %d, stdout %q, stderr %q", code, out, errs)
	}
	signedRaw, err := os.ReadFile(signedPath)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := delegationpolicy.Verify(signedRaw, f.policyPub)
	if err != nil {
		t.Fatalf("successor does not verify: %v", err)
	}
	verifiedPrev, err := delegationpolicy.Verify(prevRaw, f.policyPub)
	if err != nil {
		t.Fatal(err)
	}
	if err := delegationpolicy.CheckSuccessor(verifiedPrev, signed); err != nil {
		t.Fatalf("successor chain: %v", err)
	}
	if err := delegationfirstprofile.CheckPolicy(signed, f.roster); err != nil {
		t.Fatalf("successor fails CheckPolicy: %v", err)
	}
	if signed.Rules[0].IssuerKey != identity.SignKeyString(newIssuerPub) {
		t.Fatalf("successor did not carry the rotated issuer key: %s", signed.Rules[0].IssuerKey)
	}
	succScope, err := delegationfirstprofile.ScopeDigest(signed, signed.Rules[0])
	if err != nil {
		t.Fatal(err)
	}
	if succScope != prevScope {
		t.Fatalf("issuer rotation changed scope digest: %s != %s", succScope, prevScope)
	}
	succDigest, err := signed.Digest()
	if err != nil {
		t.Fatal(err)
	}

	code, out, errs = runCLI(t, "protected", "policy", "verify",
		"--in", signedPath, "--policy-key", f.policyPubPath,
		"--prev", prevPath, "--roster", f.rosterPath,
		"--roster-trust", f.trustPath, "--json")
	if code != ExitOK {
		t.Fatalf("successor verify: exit %d, stderr %q", code, errs)
	}
	var res struct {
		Verified bool   `json:"verified"`
		Seq      int64  `json:"seq"`
		Digest   string `json:"digest"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("successor verify JSON: %v\n%s", err, out)
	}
	if !res.Verified || res.Seq != 2 || res.Digest != succDigest {
		t.Fatalf("successor verify result = %+v, want seq 2 digest %s", res, succDigest)
	}
	code, out, errs = runCLI(t, "protected", "policy", "verify",
		"--in", signedPath, "--policy-key", f.policyPubPath)
	if code != ExitOK || !strings.Contains(out, "OK seq=2") {
		t.Fatalf("verify successor without optional flags: exit %d out %q stderr %q", code, out, errs)
	}
	if code, _, _ := runCLI(t, "protected", "policy", "sign",
		"--in", succPath, "--key", f.policyKeyPath,
		"--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--approvals", emptyApprovals, "--ledger", ledgerPath); code == ExitOK {
		t.Fatal("successor signed without --prev")
	}
}

func TestProtectedPolicySuccessorWithNewApproval(t *testing.T) {
	f := protectedNewFixture(t)
	work := t.TempDir()
	prev := protectedPolicyCopy(f.candidate)
	prevRaw, err := delegationpolicy.Sign(&prev, f.policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	prevPath := filepath.Join(work, "prev.json")
	protectedWriteFile(t, prevPath, prevRaw)
	prevDigest, err := prev.Digest()
	if err != nil {
		t.Fatal(err)
	}
	next := protectedPolicyCopy(f.candidate)
	next.Seq = 2
	next.Prev = prevDigest
	next.Rules[0].MaxLifetimeSeconds = 90
	nextDigest, err := next.Digest()
	if err != nil {
		t.Fatal(err)
	}
	approvalsDir := t.TempDir()
	_, rawApproval := protectedNewApproval(t, f.policyPriv, &next, next.Rules[0], nextDigest, "challenge-next")
	protectedWriteFile(t, filepath.Join(approvalsDir, "approval.json"), rawApproval)
	nextPath := filepath.Join(work, "next.json")
	protectedWriteCandidate(t, nextPath, next)
	signedPath := filepath.Join(work, "next.signed.json")
	code, out, errs := runCLI(t, "protected", "policy", "sign",
		"--in", nextPath, "--key", f.policyKeyPath,
		"--roster", f.rosterPath, "--roster-trust", f.trustPath,
		"--approvals", approvalsDir, "--prev", prevPath, "--out", signedPath)
	if code != ExitOK {
		t.Fatalf("successor with new approval sign: exit %d stdout %q stderr %q", code, out, errs)
	}
	code, out, errs = runCLI(t, "protected", "policy", "verify",
		"--in", signedPath, "--policy-key", f.policyPubPath,
		"--prev", prevPath, "--roster", f.rosterPath, "--roster-trust", f.trustPath)
	if code != ExitOK || !strings.Contains(out, "OK seq=2") {
		t.Fatalf("successor with new approval verify: exit %d out %q stderr %q", code, out, errs)
	}
}
