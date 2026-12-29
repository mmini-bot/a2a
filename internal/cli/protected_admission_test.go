package cli

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationattestation"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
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

func (f *attCLIFixture) attestInput(r attCLIRequest) delegationadmission.AttestInput {
	return delegationadmission.AttestInput{
		Domain: "example.test", SubjectNode: "sender1", ReceiverNode: "n1",
		RequestID: r.req.RequestID, MsgID: r.req.MsgID, RuleID: "rule-text",
		ActionDigest: r.req.ActionDigest, CredentialID: r.cred.ID,
		CredentialIssuer: "hub1", CredentialDigest: r.credDigest,
		CredentialNotAfter:       r.cred.NotAfter,
		AttestationRequestDigest: r.requestDigest, Reason: "revoked",
	}
}

func TestProtectedAdmissionAttestCLIRecoversFenceAheadOfCheckpoint(t *testing.T) {
	f := newAttCLIFixture(t)
	restoreClock := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) { return 0, 0, nil }, true)
	defer restoreClock()
	r := f.newRequest(t, nil, false)
	keys, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	fenceFile := filepath.Join(f.dir, "state", "delegation-admission", "admission.fences")
	fenceCP := filepath.Join(f.dir, "protected", "delegation-admission.head.fences")
	genesisCP, err := os.ReadFile(fenceCP)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := delegationaudit.Open(filepath.Join(f.dir, "state", "delegation-audit"),
		filepath.Join(f.dir, "protected", "delegation-audit.head"), keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	adm, err := delegationadmission.OpenWithOptions(
		filepath.Join(f.dir, "state", "delegation-admission"),
		filepath.Join(f.dir, "protected", "delegation-admission.head"), keys.Sign, audit,
		delegationadmission.WithLocalNode("n1"), delegationadmission.WithProfile("first"))
	if err != nil {
		_ = audit.Close()
		t.Fatal(err)
	}
	clock := func() (delegationclock.TrustedTime, error) {
		return delegationclock.NewTrusted(time.Now().UTC(), time.Second)
	}
	if err := adm.Attest(f.attestInput(r), clock, func(delegationadmission.AttestOutcome) error { return nil }); err != nil {
		_ = adm.Close()
		_ = audit.Close()
		t.Fatal(err)
	}
	if err := adm.Close(); err != nil {
		_ = audit.Close()
		t.Fatal(err)
	}
	if err := audit.Close(); err != nil {
		t.Fatal(err)
	}
	fenceJournal, err := os.ReadFile(fenceFile)
	if err != nil {
		t.Fatal(err)
	}
	fenceDigest := "sha256:" + hex.EncodeToString(func() []byte {
		s := sha256.Sum256(fenceJournal)
		return s[:]
	}())
	// Leave the committed fence line ahead of its signed checkpoint.
	if err := os.WriteFile(fenceCP, genesisCP, 0o600); err != nil {
		t.Fatal(err)
	}
	reqPath := f.writeRequest(t, "ahead.json", r.raw)
	code, out, errs := runCLI(t, "protected", "admission", "attest", "--in", reqPath, "--reason", "revoked", "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("attest with fence ahead of checkpoint: exit %d out %q err %q", code, out, errs)
	}
	a, err := delegationattestation.ParseAttestation([]byte(out))
	if err != nil {
		t.Fatalf("attestation output: %v", err)
	}
	if a.Result != "not_admitted" || a.EvidenceSeq != 1 || a.Heads.Fence.Seq != 1 || a.Heads.Admission.Seq != 0 {
		t.Fatalf("attestation = %+v", a)
	}
	recs, err := delegationadminaudit.Inspect(
		filepath.Join(f.dir, "state", "delegation-admin-audit"),
		filepath.Join(f.dir, "protected", "delegation-admin-audit.head"), keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	foundRecovery := false
	for _, rec := range recs {
		if rec.Event.Kind == "storage_recovery" && rec.Event.DetailDigest == fenceDigest {
			foundRecovery = true
		}
	}
	if !foundRecovery {
		t.Fatalf("CLI recovery did not record storage_recovery for fence head %s", fenceDigest)
	}
	pending, err := delegationwriteahead.ReadAll(f.dir, keys.Sign)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending after CLI recovery = %+v, %v", pending, err)
	}
}

func TestProtectedAdmissionAttestCLIClockFloorAndPendingJump(t *testing.T) {
	f := newAttCLIFixture(t)
	restoreClock := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) { return 0, 0, nil }, true)
	defer restoreClock()
	keys, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	m, err := delegationclock.Open(filepath.Join(f.dir, "state", "delegation-clock"),
		filepath.Join(f.dir, "protected", "delegation-clock.head"), keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	// Raise the durable floor and leave the pending jump flag ahead of the OS
	// wall clock, as a compromised/spoofed clock sample would.
	if _, err := m.Observe(delegationclock.Sample{
		Wall: time.Now().UTC().Add(time.Hour), Monotonic: time.Second,
		Uncertainty: delegationclock.MaxUncertainty, Synchronized: true,
	}); !errors.Is(err, delegationclock.ErrClockJump) {
		_ = m.Close()
		t.Fatalf("raising future floor = %v, want ErrClockJump", err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(f.dir, "state", "delegation-admission", "admission.fences"))
	if err != nil {
		t.Fatal(err)
	}
	r := f.newRequest(t, nil, false)
	reqPath := f.writeRequest(t, "clock-future.json", r.raw)
	code, out, errs := runCLI(t, "protected", "admission", "attest", "--in", reqPath, "--reason", "revoked", "--data-dir", f.dir)
	if code == ExitOK || !strings.Contains(errs, "admission_history_incomplete") {
		t.Fatalf("attest with future floor: exit %d out %q err %q", code, out, errs)
	}
	if out != "" {
		t.Fatalf("refused attestation wrote output: %q", out)
	}
	after, err := os.ReadFile(filepath.Join(f.dir, "state", "delegation-admission", "admission.fences"))
	if err != nil || string(after) != string(before) {
		t.Fatalf("refused clock floor changed fence journal: %v", err)
	}
}

func TestProtectedAdmissionAttestCLIContainedStillUsesReceiverClock(t *testing.T) {
	f := newAttCLIFixture(t)
	restoreClock := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) { return 0, 0, nil }, true)
	defer restoreClock()
	cfg, err := config.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DelegationReceiverEnabled = false
	cfg.DelegationClockEnabled = true
	cfg.DelegationPolicyEnabled = true
	cfg.ProtectionEnabled = true
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(f.dir, "config.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCLI(t, "protected", "contain", "--rule", "rule-text", "--reason", "compromise", "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("contain: exit %d out %q err %q", code, out, errs)
	}
	r1 := f.newRequest(t, nil, false)
	req1 := f.writeRequest(t, "contained1.json", r1.raw)
	code, out, errs = runCLI(t, "protected", "admission", "attest", "--in", req1, "--reason", "revoked", "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("contained attest: exit %d out %q err %q", code, out, errs)
	}
	a, err := delegationattestation.ParseAttestation([]byte(out))
	if err != nil || a.Result != "not_admitted" || a.EvidenceSeq != 1 {
		t.Fatalf("contained attestation = %+v, %v", a, err)
	}
	keys, err := identity.Load(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	m, err := delegationclock.Open(filepath.Join(f.dir, "state", "delegation-clock"),
		filepath.Join(f.dir, "protected", "delegation-clock.head"), keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Observe(delegationclock.Sample{
		Wall: time.Now().UTC().Add(time.Hour), Monotonic: time.Second,
		Uncertainty: delegationclock.MaxUncertainty, Synchronized: true,
	}); !errors.Is(err, delegationclock.ErrClockJump) {
		_ = m.Close()
		t.Fatalf("raising contained future floor = %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(f.dir, "state", "delegation-admission", "admission.fences"))
	if err != nil {
		t.Fatal(err)
	}
	r2 := f.newRequest(t, nil, false)
	req2 := f.writeRequest(t, "contained2.json", r2.raw)
	code, out, errs = runCLI(t, "protected", "admission", "attest", "--in", req2, "--reason", "revoked", "--data-dir", f.dir)
	if code == ExitOK || !strings.Contains(errs, "admission_history_incomplete") {
		t.Fatalf("contained attest with future floor: exit %d out %q err %q", code, out, errs)
	}
	if out != "" {
		t.Fatalf("contained refused attestation wrote output: %q", out)
	}
	after, err := os.ReadFile(filepath.Join(f.dir, "state", "delegation-admission", "admission.fences"))
	if err != nil || string(after) != string(before) {
		t.Fatal("contained refused clock floor changed fence journal")
	}
}

func TestProtectedAdmissionAttestCLIMalformedSentinelSanitized(t *testing.T) {
	f := newAttCLIFixture(t)
	restoreClock := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) { return 0, 0, nil }, true)
	defer restoreClock()
	const sentinel = "SECRET_MEMBER_SENTINEL_9f3a"
	r := f.newRequest(t, nil, false)
	credRaw, err := credential.SignV2(r.cred, f.issuerPriv)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := jcs.Decode(credRaw)
	if err != nil {
		t.Fatal(err)
	}
	obj, ok := decoded.(map[string]any)
	if !ok {
		t.Fatal("credential is not an object")
	}
	obj[sentinel] = "secret credential content " + sentinel
	malformedCred, err := jcs.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	req := *r.req
	req.Credential = json.RawMessage(malformedCred)
	req.Sig = ""
	body, err := jcs.Marshal(&req)
	if err != nil {
		t.Fatal(err)
	}
	req.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(f.senderPriv, append([]byte(delegationattestation.RequestSignDomain+"\n"), body...)))
	malformedRaw, err := jcs.Marshal(&req)
	if err != nil {
		t.Fatal(err)
	}
	reqPath := f.writeRequest(t, "sentinel.json", malformedRaw)
	code, out, errs := runCLI(t, "protected", "admission", "attest", "--in", reqPath, "--reason", "revoked", "--data-dir", f.dir)
	if code == ExitOK {
		t.Fatal("malformed credential request accepted")
	}
	if strings.Contains(out, sentinel) || strings.Contains(errs, sentinel) {
		t.Fatalf("operator output leaked sentinel %q: stdout %q stderr %q", sentinel, out, errs)
	}
}

func TestProtectedAdmissionAttestCLIRequestFileBoundsAndProtection(t *testing.T) {
	f := newAttCLIFixture(t)
	restoreClock := delegationclock.SetOSClockForTest(func() (int, time.Duration, error) { return 0, 0, nil }, true)
	defer restoreClock()
	r := f.newRequest(t, nil, false)
	big := filepath.Join(f.dir, "big.json")
	if err := os.WriteFile(big, []byte(strings.Repeat(" ", delegationattestation.MaxRequestBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCLI(t, "protected", "admission", "attest", "--in", big, "--reason", "revoked", "--data-dir", f.dir)
	if code == ExitOK || !strings.Contains(errs, "exceeds") {
		t.Fatalf("oversized request: exit %d out %q err %q", code, out, errs)
	}
	if out != "" {
		t.Fatalf("oversized request wrote output: %q", out)
	}
	reqPath := f.writeRequest(t, "wide.json", r.raw)
	if err := os.Chmod(reqPath, 0o644); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(f.dir, "state", "delegation-admission", "admission.fences"))
	if err != nil {
		t.Fatal(err)
	}
	code, out, errs = runCLI(t, "protected", "admission", "attest", "--in", reqPath, "--reason", "revoked", "--data-dir", f.dir)
	if code == ExitOK || !strings.Contains(errs, "0644") {
		t.Fatalf("unprotected request file: exit %d out %q err %q", code, out, errs)
	}
	after, err := os.ReadFile(filepath.Join(f.dir, "state", "delegation-admission", "admission.fences"))
	if err != nil || string(after) != string(before) {
		t.Fatal("refused unprotected request changed fence journal")
	}
	if err := os.Chmod(reqPath, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs = runCLI(t, "protected", "admission", "attest", "--in", reqPath, "--reason", "revoked", "--data-dir", f.dir)
	if code != ExitOK {
		t.Fatalf("protected request file: exit %d out %q err %q", code, out, errs)
	}
}
