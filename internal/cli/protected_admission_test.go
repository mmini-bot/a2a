package cli

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationattestation"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
)

type attCLIFixture struct {
	dir          string
	policy       delegationpolicy.Policy
	policyDigest string
	issuerPriv   ed25519.PrivateKey
	issuerPub    ed25519.PublicKey
	callerPub    ed25519.PublicKey
	senderPriv   ed25519.PrivateKey
	senderPub    ed25519.PublicKey
	rosterSeq    uint64
	rosterDigest string
}

func newAttCLIFixture(t *testing.T) *attCLIFixture {
	t.Helper()
	dir := t.TempDir()
	code, _, errs := runCLI(t, "init", "--data-dir", dir, "--node", "n1", "--api", freeAPIAddr(t))
	if code != ExitOK {
		t.Fatalf("a2a init: exit %d stderr %q", code, errs)
	}
	keys, err := identity.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	capPub, capPriv := signKey(t)
	matePub, matePriv := signKey(t)
	cfg.CoordinatorKey = identity.SignKeyString(capPub)
	cfg.MateKey = identity.SignKeyString(matePub)
	cfg.DelegationDomain = "example.test"
	cfg.DelegationIssuerRuleID = "rule-text"
	cfg.DelegationStatusRuleID = "rule-text"
	cfg.DelegationClockUncertaintyMS = 2000
	senderPub, senderPriv := signKey(t)
	hubPub, _ := signKey(t)
	issuerPub, issuerPriv := signKey(t)
	callerPub, _ := signKey(t)
	statusPub, _ := signKey(t)
	pub := keys.Public()
	rawRoster, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{
		{ID: "n1", SignKey: pub.SignKey, EncKey: pub.EncKey, TLSSPKI: pub.TLSSPKI, Agents: []string{"dest-r"}},
		{ID: "sender1", SignKey: identity.SignKeyString(senderPub), EncKey: encKeyString(t),
			TLSSPKI: "sha256:" + strings.Repeat("44", 32), Agents: []string{"agent-a"}},
		{ID: "hub1", SignKey: identity.SignKeyString(hubPub), EncKey: encKeyString(t),
			TLSSPKI: "sha256:" + strings.Repeat("55", 32)},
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
	rs, err := roster.OpenStore(dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := rs.Install(rawRoster, nil); err != nil || !ok {
		t.Fatalf("install roster: %v %v", ok, err)
	}
	r, _ := rs.Current()
	rosterDigest, err := roster.Hash(rawRoster)
	if err != nil {
		t.Fatal(err)
	}
	policyPub, policyPriv := signKey(t)
	now := time.Now().UTC()
	policy := delegationpolicy.Policy{
		V: delegationpolicy.Version, Type: delegationpolicy.DocType, Domain: "example.test",
		Seq: 1, Prev: "", RosterSeq: int64(r.Seq), RosterDigest: rosterDigest,
		IssuedAt: ids.Format(now.Add(-2 * time.Hour)), NotAfter: ids.Format(now.Add(24 * time.Hour)),
		KeyID: identity.Fingerprint(policyPub),
		Rules: []delegationpolicy.Rule{{
			RuleID: "rule-text", Enabled: true, Issuer: "hub1", IssuerKey: identity.SignKeyString(issuerPub),
			SubjectNode: "sender1", SubjectAgent: "agent-a", CallerKey: identity.SignKeyString(callerPub),
			RepresentedAgent: "agent-a", AudienceNode: "n1", DestinationAgent: "dest-r",
			Operation: "send.text", MessageKind: "msg.text", MaxLifetimeSeconds: 60, Freshness: "fresh",
			StatusNode: "hub1", StatusKey: identity.SignKeyString(statusPub), MaxDepth: 0,
		}},
	}
	rawPolicy, err := delegationpolicy.Sign(&policy, policyPriv)
	if err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(policyPath, rawPolicy, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.DelegationPolicyKey = identity.SignKeyString(policyPub)
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(dir, "config.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCLI(t, "protected", "init", "--roles", "receiver",
		"--expect-policy-kid", identity.Fingerprint(policyPub), "--policy", policyPath,
		"--data-dir", dir, "--json")
	if code != ExitOK {
		t.Fatalf("protected init: exit %d out %q err %q", code, out, errs)
	}
	digest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return &attCLIFixture{dir: dir, policy: policy, policyDigest: digest,
		issuerPriv: issuerPriv, issuerPub: issuerPub, callerPub: callerPub,
		senderPriv: senderPriv, senderPub: senderPub,
		rosterSeq: r.Seq, rosterDigest: rosterDigest}
}

type attCLIRequest struct {
	raw           []byte
	req           *delegationattestation.Request
	cred          *credential.CredentialV2
	credDigest    string
	requestDigest string
}

func (f *attCLIFixture) newRequest(t *testing.T, mutate func(*delegationattestation.Request, *credential.CredentialV2), wrongSigner bool) attCLIRequest {
	t.Helper()
	now := time.Now().UTC()
	doc := &credential.CredentialV2{
		V: 2, Type: "delegation.credential", ID: ids.UUIDv7(), Issuer: "hub1",
		IssuerKID: identity.Fingerprint(f.issuerPub), Domain: "example.test",
		RuleID: "rule-text", RosterSeq: f.rosterSeq, RosterDigest: f.rosterDigest,
		PolicySeq: uint64(f.policy.Seq), PolicyDigest: f.policyDigest,
		SubjectNode: "sender1", SubjectAgent: "agent-a", CallerKID: identity.Fingerprint(f.callerPub),
		RepresentedAgent: "agent-a", AudienceNode: "n1", DestinationNode: "n1",
		DestinationAgent: "dest-r", Scope: []string{"send.text"}, Operation: "send.text",
		MessageKind: "msg.text", RequestID: ids.UUIDv7(),
		ActionDigest: "sha256:" + strings.Repeat("ab", 32), SingleUse: true,
		IssuedAt: ids.Format(now.Add(-60 * time.Second)), NotBefore: ids.Format(now.Add(-60 * time.Second)),
		NotAfter: ids.Format(now.Add(-20 * time.Second)),
	}
	req := &delegationattestation.Request{
		V: delegationattestation.Version, Type: delegationattestation.RequestType,
		Domain: "example.test", SubjectNode: "sender1", AudienceNode: "n1",
		RequestID: doc.RequestID, MsgID: ids.UUIDv7(), RuleID: "rule-text",
		ActionDigest: doc.ActionDigest, Nonce: ids.Random(32),
	}
	if mutate != nil {
		mutate(req, doc)
	}
	priv := f.issuerPriv
	if wrongSigner {
		priv = f.senderPriv
		doc.IssuerKID = identity.Fingerprint(f.senderPub)
	}
	credRaw, err := credential.SignV2(doc, priv)
	if err != nil {
		t.Fatal(err)
	}
	req.Credential = json.RawMessage(credRaw)
	raw, err := delegationattestation.SignRequest(req, f.senderPriv)
	if err != nil {
		t.Fatal(err)
	}
	return attCLIRequest{raw: raw, req: req, cred: doc, credDigest: delegationattestation.ReceiptDigest(credRaw),
		requestDigest: delegationattestation.ReceiptDigest(raw)}
}

func (f *attCLIFixture) writeRequest(t *testing.T, name string, raw []byte) string {
	t.Helper()
	path := filepath.Join(f.dir, name)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func (f *attCLIFixture) expected(r attCLIRequest) delegationattestation.Expected {
	return delegationattestation.Expected{
		Domain: "example.test", SubjectNode: "sender1", AudienceNode: "n1",
		RequestID: r.req.RequestID, MsgID: r.req.MsgID, RuleID: "rule-text",
		ActionDigest: r.req.ActionDigest, RequestDigest: r.requestDigest,
		CredentialID: r.cred.ID, CredentialIssuer: "hub1",
		CredentialDigest: r.credDigest, CredentialNotAfter: r.cred.NotAfter,
		CredentialPolicySeq: uint64(f.policy.Seq),
		PolicyDigestAt: func(seq uint64) (string, bool) {
			if seq == uint64(f.policy.Seq) {
				return f.policyDigest, true
			}
			return "", false
		},
		Now: time.Now().UTC().Add(2 * time.Second),
	}
}

func (f *attCLIFixture) roster(t *testing.T) *roster.Roster {
	t.Helper()
	cfg, err := config.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := cfg.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := roster.OpenStoreReadOnly(f.dir, kr)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := rs.Current()
	if r == nil {
		t.Fatal("no roster")
	}
	return r
}

func TestProtectedAdmissionAttestCLI(t *testing.T) {
	f := newAttCLIFixture(t)
	restoreClock := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) { return 0, 0, nil }, true)
	defer restoreClock()

	// --help documents the exact syntax.
	_, helpOut, helpErr := runCLI(t, "protected", "admission", "attest", "--help")
	if !strings.Contains(helpOut+helpErr, "a2a protected admission attest --in F --reason CODE") {
		t.Fatalf("attest --help lacks syntax: out=%q err=%q", helpOut, helpErr)
	}
	if _, _, errs := runCLI(t, "protected", "admission"); !strings.Contains(errs, "a2a protected admission attest --in F --reason CODE") {
		t.Fatalf("admission usage = %q", errs)
	}

	r1 := f.newRequest(t, nil, false)
	reqPath := f.writeRequest(t, "request1.json", r1.raw)
	code, out, errs := runCLI(t, "protected", "admission", "attest", "--in", reqPath, "--reason", "revoked", "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("attest: exit %d out %q err %q", code, out, errs)
	}
	a, err := delegationattestation.ParseAttestation([]byte(out))
	if err != nil {
		t.Fatalf("attestation output: %v\n%s", err, out)
	}
	if a.Result != "not_admitted" || a.EvidenceSeq != 1 || a.Heads.Admission.Seq != 0 ||
		a.Heads.Fence.Seq != 1 || a.Heads.Admission.Digest != delegationattestation.EmptyJournalDigest {
		t.Fatalf("attestation = %+v", a)
	}
	if _, err := delegationattestation.VerifyAttestation([]byte(out), f.roster(t), f.expected(r1)); err != nil {
		t.Fatalf("S verification = %v", err)
	}
	// Repeated request keeps the same fence seq and one fence line.
	code, out2, errs := runCLI(t, "protected", "admission", "attest", "--in", reqPath, "--reason", "revoked", "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("repeat attest: exit %d out %q err %q", code, out2, errs)
	}
	a2, _ := delegationattestation.ParseAttestation([]byte(out2))
	if a2.EvidenceSeq != 1 {
		t.Fatalf("repeat evidence seq = %d", a2.EvidenceSeq)
	}
	fenceFile := filepath.Join(f.dir, "state", "delegation-admission", "admission.fences")
	lines, err := os.ReadFile(fenceFile)
	if err != nil || strings.Count(string(lines), "\n") != 1 {
		t.Fatalf("fence lines = %q, err %v", lines, err)
	}

	// Wrong request signature, credential, receiver and nonce are refused without a fence.
	rBadSig := f.newRequest(t, nil, false)
	rawBad := append([]byte(nil), rBadSig.raw...)
	rawBad[len(rawBad)-3] ^= 1
	if code, _, _ := runCLI(t, "protected", "admission", "attest", "--in", f.writeRequest(t, "bad-sig.json", rawBad), "--reason", "revoked", "--data-dir", f.dir); code == ExitOK {
		t.Fatal("wrong request signature accepted")
	}
	rBadCred := f.newRequest(t, nil, true)
	if code, _, _ := runCLI(t, "protected", "admission", "attest", "--in", f.writeRequest(t, "bad-cred.json", rBadCred.raw), "--reason", "revoked", "--data-dir", f.dir); code == ExitOK {
		t.Fatal("wrong credential signer accepted")
	}
	rBadRecv := f.newRequest(t, func(req *delegationattestation.Request, _ *credential.CredentialV2) {
		req.AudienceNode = "hub1"
	}, false)
	if code, _, _ := runCLI(t, "protected", "admission", "attest", "--in", f.writeRequest(t, "bad-recv.json", rBadRecv.raw), "--reason", "revoked", "--data-dir", f.dir); code == ExitOK {
		t.Fatal("wrong receiver accepted")
	}
	rBadNonce := f.newRequest(t, nil, false)
	nonceRaw := append([]byte(nil), rBadNonce.raw...)
	idx := strings.Index(string(nonceRaw), rBadNonce.req.Nonce)
	if idx < 0 {
		t.Fatal("nonce not found")
	}
	nonceRaw[idx] = '0'
	if nonceRaw[idx] == rBadNonce.req.Nonce[0] {
		nonceRaw[idx] = '1'
	}
	if code, _, _ := runCLI(t, "protected", "admission", "attest", "--in", f.writeRequest(t, "bad-nonce.json", nonceRaw), "--reason", "revoked", "--data-dir", f.dir); code == ExitOK {
		t.Fatal("wrong nonce accepted")
	}
	if got, _ := os.ReadFile(fenceFile); string(got) != string(lines) {
		t.Fatal("refused requests changed the fence journal")
	}

	// Reader failure blocks attestation with admission_history_incomplete.
	r2 := f.newRequest(t, nil, false)
	req2 := f.writeRequest(t, "request2.json", r2.raw)
	restoreFail := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) {
		return 0, 0, errors.New("injected clock reader failure")
	}, true)
	code, _, errs = runCLI(t, "protected", "admission", "attest", "--in", req2, "--reason", "revoked", "--data-dir", f.dir)
	restoreFail()
	if code == ExitOK || !strings.Contains(errs, "admission_history_incomplete") {
		t.Fatalf("reader failure attestation exit=%d stderr=%q", code, errs)
	}
	if got, _ := os.ReadFile(fenceFile); string(got) != string(lines) {
		t.Fatal("clock failure changed the fence journal")
	}
	// After reader recovery the request attests as fence seq 2.
	code, out, errs = runCLI(t, "protected", "admission", "attest", "--in", req2, "--reason", "revoked", "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("attest after reader recovery: exit %d out %q err %q", code, out, errs)
	}
	a3, _ := delegationattestation.ParseAttestation([]byte(out))
	if a3.EvidenceSeq != 2 || a3.Heads.Fence.Seq != 2 {
		t.Fatalf("second fence = %+v", a3)
	}

	// Corrupt admission history is admission_history_incomplete and mutates nothing.
	goodFence, _ := os.ReadFile(fenceFile)
	if err := os.WriteFile(fenceFile, append(append([]byte(nil), goodFence...), []byte("{\"seq\":3}\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	corrupted, _ := os.ReadFile(fenceFile)
	r3 := f.newRequest(t, nil, false)
	req3 := f.writeRequest(t, "request3.json", r3.raw)
	code, _, errs = runCLI(t, "protected", "admission", "attest", "--in", req3, "--reason", "revoked", "--data-dir", f.dir)
	if code == ExitOK || !strings.Contains(errs, "admission_history_incomplete") {
		t.Fatalf("corrupt store attestation exit=%d stderr=%q", code, errs)
	}
	if got, _ := os.ReadFile(fenceFile); string(got) != string(corrupted) {
		t.Fatal("corrupt attestation mutated fence journal")
	}
	// Restore the torn tail; replay truncates it and the request attests.
	if err := os.WriteFile(fenceFile, goodFence, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs = runCLI(t, "protected", "admission", "attest", "--in", req3, "--reason", "revoked", "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("attest after restore: exit %d out %q err %q", code, out, errs)
	}
	a4, _ := delegationattestation.ParseAttestation([]byte(out))
	if a4.EvidenceSeq != 3 {
		t.Fatalf("third fence seq = %d", a4.EvidenceSeq)
	}
}
