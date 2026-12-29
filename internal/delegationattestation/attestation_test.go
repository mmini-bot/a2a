package delegationattestation

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
)

type attFixture struct {
	t            *testing.T
	dir          string
	roster       *roster.Roster
	policy       *delegationpolicy.Policy
	policyDigest string
	rule         delegationpolicy.Rule
	sPriv        ed25519.PrivateKey
	rPriv        ed25519.PrivateKey
	issuerPriv   ed25519.PrivateKey
	callerPub    ed25519.PublicKey
	now          time.Time
	audit        *delegationaudit.Stream
	store        *delegationadmission.Store
}

func newAttFixture(t *testing.T) *attFixture {
	t.Helper()
	dir := t.TempDir()
	capPub, capPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	matePub, matePriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	gen := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		p, k, e := ed25519.GenerateKey(nil)
		if e != nil {
			t.Fatal(e)
		}
		return p, k
	}
	sPub, sPriv := gen()
	rPub, rPriv := gen()
	hubPub, _ := gen()
	issuerPub, issuerPriv := gen()
	callerPub, _ := gen()
	statusPub, _ := gen()
	pubKeyString := func(p ed25519.PublicKey) string { return identity.SignKeyString(p) }
	encKey := func() string {
		k, e := ecdh.X25519().GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		return "x25519:" + hex.EncodeToString(k.PublicKey().Bytes())
	}
	nodes := []roster.Node{
		{ID: "s1", SignKey: pubKeyString(sPub), EncKey: encKey(), TLSSPKI: "sha256:" + strings.Repeat("11", 32), Agents: []string{"agent-a"}},
		{ID: "r1", SignKey: pubKeyString(rPub), EncKey: encKey(), TLSSPKI: "sha256:" + strings.Repeat("22", 32), Agents: []string{"dest-r"}},
		{ID: "hub1", SignKey: pubKeyString(hubPub), EncKey: encKey(), TLSSPKI: "sha256:" + strings.Repeat("33", 32)},
	}
	rawRoster, err := roster.Sign(&roster.Roster{Nodes: nodes}, []roster.Signer{
		{KeyID: roster.KeyCaptain, Key: capPriv}, {KeyID: roster.KeyMate, Key: matePriv},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := roster.Verify(rawRoster, roster.Keyring{Captain: capPub, Mate: matePub})
	if err != nil {
		t.Fatal(err)
	}
	rosterDigest, err := roster.Hash(rawRoster)
	if err != nil {
		t.Fatal(err)
	}
	policyPub, policyPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rule := delegationpolicy.Rule{
		RuleID: "rule-text", Enabled: true, Issuer: "hub1", IssuerKey: pubKeyString(issuerPub),
		SubjectNode: "s1", SubjectAgent: "agent-a", CallerKey: pubKeyString(callerPub),
		RepresentedAgent: "agent-a", AudienceNode: "r1", DestinationAgent: "dest-r",
		Operation: "send.text", MessageKind: "msg.text", MaxLifetimeSeconds: 60,
		Freshness: "fresh", StatusNode: "hub1", StatusKey: pubKeyString(statusPub), MaxDepth: 0,
	}
	policy := &delegationpolicy.Policy{
		V: delegationpolicy.Version, Type: delegationpolicy.DocType, Domain: "example.test",
		Seq: 1, Prev: "", RosterSeq: int64(r.Seq), RosterDigest: rosterDigest,
		IssuedAt: "2026-12-20T09:00:00.000Z", NotAfter: "2026-12-20T11:00:00.000Z",
		KeyID: identity.Fingerprint(policyPub), Rules: []delegationpolicy.Rule{rule},
	}
	if _, err := delegationpolicy.Sign(policy, policyPriv); err != nil {
		t.Fatal(err)
	}
	policyDigest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	protected := filepath.Join(dir, "protected")
	if err := os.Mkdir(protected, 0o700); err != nil {
		t.Fatal(err)
	}
	audit, err := delegationaudit.Create(filepath.Join(dir, "audit"), filepath.Join(protected, "audit.head"), rPriv)
	if err != nil {
		t.Fatal(err)
	}
	store, err := delegationadmission.CreateWithOptions(filepath.Join(dir, "admission"), filepath.Join(protected, "admission.head"), rPriv, audit,
		delegationadmission.WithLocalNode("r1"), delegationadmission.WithProfile("first"),
		delegationadmission.WithClock(fixedClock(time.Date(2026, 12, 20, 10, 0, 30, 0, time.UTC), 0)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = store.Close()
		_ = audit.Close()
	})
	return &attFixture{t: t, dir: dir, roster: r, policy: policy, policyDigest: policyDigest,
		rule: rule, sPriv: sPriv, rPriv: rPriv, issuerPriv: issuerPriv, callerPub: callerPub,
		now: time.Date(2026, 12, 20, 10, 2, 0, 0, time.UTC), audit: audit, store: store}
}

type requestParts struct {
	raw        []byte
	req        *Request
	cred       *credential.CredentialV2
	credRaw    []byte
	credDigest string
	reqDigest  string
	notAfter   string
}

func (f *attFixture) newRequest(requestID, actionDigest string, mutate func(*Request, *credential.CredentialV2)) requestParts {
	f.t.Helper()
	if requestID == "" {
		requestID = ids.UUIDv7()
	}
	if actionDigest == "" {
		actionDigest = "sha256:" + strings.Repeat("ab", 32)
	}
	msgID := ids.UUIDv7()
	issuerFP := identity.Fingerprint(f.issuerPriv.Public().(ed25519.PublicKey))
	callerFP := identity.Fingerprint(f.callerPub)
	cred := &credential.CredentialV2{
		V: 2, Type: "delegation.credential", ID: ids.UUIDv7(), Issuer: "hub1", IssuerKID: issuerFP,
		Domain: f.policy.Domain, RuleID: f.rule.RuleID, RosterSeq: uint64(f.policy.RosterSeq),
		RosterDigest: f.policy.RosterDigest, PolicySeq: uint64(f.policy.Seq), PolicyDigest: f.policyDigest,
		SubjectNode: "s1", SubjectAgent: "agent-a", CallerKID: callerFP, RepresentedAgent: "agent-a",
		AudienceNode: "r1", DestinationNode: "r1", DestinationAgent: "dest-r",
		Scope: []string{"send.text"}, Operation: "send.text", MessageKind: "msg.text",
		RequestID: requestID, ActionDigest: actionDigest, SingleUse: true,
		IssuedAt: "2026-12-20T10:00:00.000Z", NotBefore: "2026-12-20T10:00:00.000Z", NotAfter: "2026-12-20T10:01:00.000Z",
	}
	req := &Request{
		V: Version, Type: RequestType, Domain: f.policy.Domain, SubjectNode: "s1",
		AudienceNode: "r1", RequestID: requestID, MsgID: msgID, RuleID: f.rule.RuleID,
		ActionDigest: actionDigest, Nonce: ids.Random(32),
	}
	if mutate != nil {
		mutate(req, cred)
	}
	credRaw, err := credential.SignV2(cred, f.issuerPriv)
	if err != nil {
		f.t.Fatal(err)
	}
	req.Credential = json.RawMessage(credRaw)
	raw, err := SignRequest(req, f.sPriv)
	if err != nil {
		f.t.Fatal(err)
	}
	parts := requestParts{raw: raw, req: req, cred: cred, credRaw: credRaw,
		credDigest: digestBytes(credRaw), reqDigest: digestBytes(raw), notAfter: cred.NotAfter}
	return parts
}

func (f *attFixture) receiver(clock func() (delegationclock.TrustedTime, error), reason string) Receiver {
	return Receiver{
		LocalNode: "r1", NodeKey: f.rPriv, Roster: f.roster, CurrentPolicy: f.policy,
		PolicyAt: func(seq int64) (*delegationpolicy.Policy, error) {
			if seq == 1 {
				return f.policy, nil
			}
			return nil, nil
		},
		Clock: clock, Reason: reason,
	}
}

func fixedClock(now time.Time, u time.Duration) func() (delegationclock.TrustedTime, error) {
	return func() (delegationclock.TrustedTime, error) { return delegationclock.NewTrusted(now, u) }
}

func (f *attFixture) expected(p requestParts, now time.Time) Expected {
	return Expected{
		Domain: f.policy.Domain, SubjectNode: "s1", AudienceNode: "r1",
		RequestID: p.req.RequestID, MsgID: p.req.MsgID, RuleID: p.req.RuleID,
		ActionDigest: p.req.ActionDigest, RequestDigest: p.reqDigest,
		CredentialID: p.cred.ID, CredentialIssuer: p.cred.Issuer,
		CredentialDigest: p.credDigest, CredentialNotAfter: p.cred.NotAfter,
		CredentialPolicySeq: p.cred.PolicySeq,
		PolicyDigestAt: func(seq uint64) (string, bool) {
			if seq == uint64(f.policy.Seq) {
				return f.policyDigest, true
			}
			return "", false
		},
		Now: now,
	}
}

func (f *attFixture) attest(p requestParts, reason string) *Attestation {
	f.t.Helper()
	raw, err := f.receiver(fixedClock(f.now, time.Second), reason).Attest(f.store, p.raw)
	if err != nil {
		f.t.Fatal(err)
	}
	a, err := ParseAttestation(raw)
	if err != nil {
		f.t.Fatal(err)
	}
	return a
}

func (f *attFixture) admitRecord(p requestParts, admittedAt string) delegationadmission.Record {
	f.t.Helper()
	ref, err := delegationaudit.CredentialReference(p.cred.Domain, p.cred.Issuer, p.cred.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	issuerFP := identity.Fingerprint(f.issuerPriv.Public().(ed25519.PublicKey))
	callerFP := identity.Fingerprint(f.callerPub)
	ev := &delegationaudit.Event{
		EventTime: admittedAt, EventID: ids.UUIDv7(), ReceiverNode: "r1", AuthenticatedNode: "s1",
		AuthenticatedCaller: "agent-a", CallerKID: callerFP, Issuer: "hub1", IssuerKID: issuerFP,
		RepresentedAgent: "agent-a", DestinationAgent: "dest-r", Operation: "send.text", MessageKind: "msg.text",
		RequestID: p.cred.RequestID, MsgID: p.req.MsgID, ActionDigest: p.cred.ActionDigest,
		CredentialReference: ref, RuleID: f.rule.RuleID, RosterSeq: p.cred.RosterSeq,
		RosterDigest: p.cred.RosterDigest, PolicySeq: p.cred.PolicySeq, PolicyDigest: p.cred.PolicyDigest,
		RevocationSequence: 0, FreshnessClass: "fresh", Decision: "admission", Reason: "allowed", VerificationStage: "commit",
	}
	return delegationadmission.Record{
		Domain: p.cred.Domain, OriginNode: "s1", ReceiverNode: "r1", RequestID: p.cred.RequestID,
		SubjectNode: "s1", Agent: p.cred.RepresentedAgent, Destination: p.cred.DestinationAgent,
		CredentialID: p.cred.ID, CredentialIssuer: p.cred.Issuer, CredentialDigest: p.credDigest,
		CredentialNotAfter: p.cred.NotAfter, ProofID: ids.UUIDv7(), CallerKey: callerFP,
		MsgID: p.req.MsgID, From: "s1", IdempotencyKey: p.cred.RequestID, ActionDigest: p.cred.ActionDigest,
		EnvelopeDigest: "sha256:" + strings.Repeat("cd", 32),
		Heads: delegationadmission.Heads{RosterSeq: p.cred.RosterSeq, RosterDigest: p.cred.RosterDigest,
			PolicySeq: p.cred.PolicySeq, PolicyDigest: p.cred.PolicyDigest},
		Receipt: json.RawMessage(`{"receipt":"admitted"}`), AdmittedAt: admittedAt, Audit: ev,
		ProofDeadline: p.cred.NotAfter,
	}
}

func TestNotAdmittedRepeatedZeroAdmissionsAndMoreFences(t *testing.T) {
	f := newAttFixture(t)
	p := f.newRequest("", "", nil)
	a := f.attest(p, "revoked")
	if a.Result != "not_admitted" || a.EvidenceJournal != "fence" || a.EvidenceSeq != 1 {
		t.Fatalf("attestation = %+v", a)
	}
	if a.Heads.Admission.Seq != 0 || a.Heads.Admission.Digest != EmptyJournalDigest {
		t.Fatalf("zero admission head = %+v", a.Heads.Admission)
	}
	if a.Heads.Fence.Seq != 1 || a.Heads.Fence.Digest == EmptyJournalDigest {
		t.Fatalf("fence head = %+v", a.Heads.Fence)
	}
	raw, err := f.receiver(fixedClock(f.now, time.Second), "revoked").Attest(f.store, p.raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAttestation(raw, f.roster, f.expected(p, f.now.Add(5*time.Second))); err != nil {
		t.Fatalf("S verify not_admitted = %v", err)
	}
	fence, ok, err := f.store.LookupFence(f.policy.Domain, "s1", p.req.RequestID)
	if err != nil || !ok || fence.Seq != 1 || fence.AttestationRequestDigest != p.reqDigest ||
		fence.Audit.Decision != "fence" || fence.Audit.RuleID != f.rule.RuleID {
		t.Fatalf("fence = %+v %v %v", fence, ok, err)
	}
	// Repeated request keeps the fence seq and does not add a fence or audit event.
	repeat := f.attest(p, "revoked")
	if repeat.EvidenceSeq != 1 || repeat.Heads.Fence.Seq != 1 {
		t.Fatalf("repeat = %+v", repeat)
	}
	// More fences than admissions: create two more distinct requests.
	p2 := f.newRequest("", "", nil)
	a2 := f.attest(p2, "revoked")
	if a2.EvidenceSeq != 2 || a2.Heads.Fence.Seq != 2 || a2.Heads.Admission.Seq != 0 {
		t.Fatalf("second fence = %+v", a2)
	}
	p3 := f.newRequest("", "", nil)
	a3 := f.attest(p3, "revoked")
	if a3.EvidenceSeq != 3 {
		t.Fatalf("third fence = %+v", a3)
	}
	raw2, err := f.receiver(fixedClock(f.now, time.Second), "revoked").Attest(f.store, p2.raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAttestation(raw2, f.roster, f.expected(p2, f.now.Add(5*time.Second))); err != nil {
		t.Fatalf("S verify fence 2 with fence head 3 = %v", err)
	}
	if h, ok, err := f.audit.Head(); err != nil || !ok || h.Seq != 3 || h.Event.Decision != "fence" {
		t.Fatalf("audit head = %+v %v %v", h, ok, err)
	}
}

func TestAdmittedAttestationAndInconsistentAdmission(t *testing.T) {
	f := newAttFixture(t)
	p := f.newRequest("", "", nil)
	rec := f.admitRecord(p, "2026-12-20T10:00:30.000Z")
	if _, created, err := f.store.Admit(rec, time.Time{}); err != nil || !created {
		t.Fatal(created, err)
	}
	a := f.attest(p, "revoked")
	if a.Result != "admitted" || a.EvidenceJournal != "admission" || a.EvidenceSeq != 1 ||
		a.Heads.Admission.Seq != 1 || a.Heads.Fence != (Head{0, EmptyJournalDigest}) {
		t.Fatalf("admitted attestation = %+v", a)
	}
	if a.ReceiptDigest != ReceiptDigest(rec.Receipt) {
		t.Fatalf("receipt digest = %s", a.ReceiptDigest)
	}
	raw, err := f.receiver(fixedClock(f.now, time.Second), "revoked").Attest(f.store, p.raw)
	if err != nil {
		t.Fatal(err)
	}
	exp := f.expected(p, f.now.Add(5*time.Second))
	exp.ReceiptDigests = []string{ReceiptDigest(rec.Receipt)}
	if _, err := VerifyAttestation(raw, f.roster, exp); err != nil {
		t.Fatalf("S verify admitted = %v", err)
	}
	wrongReceipt := exp
	wrongReceipt.ReceiptDigests = []string{"sha256:" + strings.Repeat("ff", 64)}
	if _, err := VerifyAttestation(raw, f.roster, wrongReceipt); err == nil {
		t.Fatal("S accepted admission with a differing held receipt digest")
	}
	// A request with the same key but a different msg_id is inconsistent.
	p2 := f.newRequest(p.req.RequestID, p.cred.ActionDigest, func(req *Request, cred *credential.CredentialV2) {
		req.MsgID = ids.UUIDv7()
	})
	// The credential cannot be signed twice with different contents? use same cred ID
	// by reusing the original credential document.
	p2.cred = p.cred
	p2.credRaw = p.credRaw
	p2.credDigest = p.credDigest
	p2.req.Credential = json.RawMessage(p.credRaw)
	p2.raw, _ = SignRequest(p2.req, f.sPriv)
	p2.reqDigest = digestBytes(p2.raw)
	beforeAdmission, _ := os.ReadFile(filepath.Join(f.dir, "admission", "admission.journal"))
	rawInconsistent, err := f.receiver(fixedClock(f.now, time.Second), "revoked").Attest(f.store, p2.raw)
	if err != nil {
		t.Fatal(err)
	}
	ia, err := ParseAttestation(rawInconsistent)
	if err != nil {
		t.Fatal(err)
	}
	if ia.Result != "inconsistent" || ia.EvidenceJournal != "admission" || ia.EvidenceSeq != 1 ||
		len(ia.DifferingFields) != 1 || ia.DifferingFields[0] != "msg_id" {
		t.Fatalf("inconsistent admission = %+v", ia)
	}
	afterAdmission, _ := os.ReadFile(filepath.Join(f.dir, "admission", "admission.journal"))
	if !bytes.Equal(beforeAdmission, afterAdmission) {
		t.Fatal("inconsistent admission mutated evidence")
	}
	if _, err := VerifyAttestation(rawInconsistent, f.roster, f.expected(p2, f.now.Add(5*time.Second))); err != nil {
		t.Fatalf("S verify inconsistent admission = %v", err)
	}
}

func TestInconsistentFenceAndWrongBindings(t *testing.T) {
	f := newAttFixture(t)
	p := f.newRequest("", "", nil)
	f.attest(p, "revoked")
	p2 := f.newRequest(p.req.RequestID, p.cred.ActionDigest, func(req *Request, cred *credential.CredentialV2) {
		req.MsgID = ids.UUIDv7()
	})
	p2.cred, p2.credRaw, p2.credDigest = p.cred, p.credRaw, p.credDigest
	p2.req.Credential = json.RawMessage(p.credRaw)
	p2.raw, _ = SignRequest(p2.req, f.sPriv)
	p2.reqDigest = digestBytes(p2.raw)
	raw, err := f.receiver(fixedClock(f.now, time.Second), "revoked").Attest(f.store, p2.raw)
	if err != nil {
		t.Fatal(err)
	}
	ia, _ := ParseAttestation(raw)
	if ia.Result != "inconsistent" || ia.EvidenceJournal != "fence" || ia.EvidenceSeq != 1 ||
		len(ia.DifferingFields) != 1 || ia.DifferingFields[0] != "msg_id" || ia.Heads.Fence.Seq != 1 {
		t.Fatalf("inconsistent fence = %+v", ia)
	}
	if _, err := VerifyAttestation(raw, f.roster, f.expected(p2, f.now.Add(5*time.Second))); err != nil {
		t.Fatalf("S verify inconsistent fence = %v", err)
	}
	// Wrong receiver and wrong signature.
	r := f.receiver(fixedClock(f.now, time.Second), "revoked")
	r.LocalNode = "r2"
	if _, err := r.Attest(f.store, p.raw); err == nil {
		t.Fatal("wrong receiver accepted")
	}
	_, otherNodePriv, _ := ed25519.GenerateKey(nil)
	otherR := f.receiver(fixedClock(f.now, time.Second), "revoked")
	otherR.NodeKey = otherNodePriv
	if rawWrongSigner, err := otherR.Attest(f.store, p.raw); err == nil {
		if _, err := VerifyAttestation(rawWrongSigner, f.roster, f.expected(p, f.now.Add(5*time.Second))); err == nil {
			f.t.Fatal("wrong receiver signer accepted")
		}
	}
	// Wrong request signature.
	badRaw := append([]byte(nil), p.raw...)
	badRaw[len(badRaw)-3] ^= 1
	if _, err := f.receiver(fixedClock(f.now, time.Second), "revoked").Attest(f.store, badRaw); err == nil {
		t.Fatal("tampered request accepted")
	}
	// A new nonce re-signed by S is a new request digest; an attestation for
	// it does not match S's original expected request digest.
	pNew := f.newRequest(p.req.RequestID, p.cred.ActionDigest, func(req *Request, cred *credential.CredentialV2) {
		req.MsgID = p.req.MsgID
		req.Nonce = ids.Random(32)
	})
	pNew.cred, pNew.credRaw, pNew.credDigest = p.cred, p.credRaw, p.credDigest
	pNew.req.Credential = json.RawMessage(p.credRaw)
	pNew.raw, _ = SignRequest(pNew.req, f.sPriv)
	pNew.reqDigest = digestBytes(pNew.raw)
	rawNew, err := f.receiver(fixedClock(f.now, time.Second), "revoked").Attest(f.store, pNew.raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAttestation(rawNew, f.roster, f.expected(p, f.now.Add(5*time.Second))); err == nil {
		t.Fatal("attestation with wrong nonce/request digest accepted")
	}
}

func TestReceiverRefusesWrongCredentialAndClockFailure(t *testing.T) {
	f := newAttFixture(t)
	// Credential signed by the wrong key (the subject node key instead of the
	// rule's issuer key).
	p := f.newRequest("", "", nil)
	badCred := *p.cred
	badCred.IssuerKID = identity.Fingerprint(f.sPriv.Public().(ed25519.PublicKey))
	credRaw, err := credential.SignV2(&badCred, f.sPriv)
	if err != nil {
		t.Fatal(err)
	}
	p.req.Credential = json.RawMessage(credRaw)
	p.raw, err = SignRequest(p.req, f.sPriv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.receiver(fixedClock(f.now, time.Second), "revoked").Attest(f.store, p.raw); err == nil {
		t.Fatal("credential signed by the wrong issuer accepted")
	}
	// Clock failure yields admission_history_incomplete and creates no fence.
	p2 := f.newRequest("", "", nil)
	failClock := func() (delegationclock.TrustedTime, error) {
		return delegationclock.TrustedTime{}, errors.New("clock reader failed")
	}
	if _, err := f.receiver(failClock, "revoked").Attest(f.store, p2.raw); !errors.Is(err, delegationadmission.ErrHistoryIncomplete) {
		t.Fatalf("clock failure = %v, want ErrHistoryIncomplete", err)
	}
	if seq, digest, err := f.store.FenceHead(); err != nil || seq != 0 || digest != EmptyJournalDigest {
		t.Fatalf("clock failure created evidence: %d %s %v", seq, digest, err)
	}
	// Credential has not passed not_after under uncertainty.
	early := f.receiver(fixedClock(time.Date(2026, 12, 20, 10, 0, 59, 0, time.UTC), time.Second), "revoked")
	if _, err := early.Attest(f.store, p2.raw); !errors.Is(err, delegationadmission.ErrHistoryIncomplete) {
		t.Fatalf("early attestation = %v, want ErrHistoryIncomplete", err)
	}
	// Incomplete/corrupt store access reports admission_history_incomplete.
	_ = f.store.Close()
	if _, err := f.receiver(fixedClock(f.now, time.Second), "revoked").Attest(f.store, p2.raw); !errors.Is(err, delegationadmission.ErrHistoryIncomplete) {
		t.Fatalf("closed store = %v, want ErrHistoryIncomplete", err)
	}
}

func reSign(t *testing.T, a *Attestation, priv ed25519.PrivateKey) []byte {
	t.Helper()
	a.Sig = ""
	raw, err := signAttestation(a, priv)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestSVerifierResultRulesAndNegativeCases(t *testing.T) {
	f := newAttFixture(t)
	p := f.newRequest("", "", nil)
	rec := f.admitRecord(p, "2026-12-20T10:00:30.000Z")
	if _, created, err := f.store.Admit(rec, time.Time{}); err != nil || !created {
		t.Fatal(created, err)
	}
	baseRaw, err := f.receiver(fixedClock(f.now, time.Second), "revoked").Attest(f.store, p.raw)
	if err != nil {
		t.Fatal(err)
	}
	base, err := ParseAttestation(baseRaw)
	if err != nil {
		t.Fatal(err)
	}
	exp := f.expected(p, f.now.Add(5*time.Second))
	exp.ReceiptDigests = []string{ReceiptDigest(rec.Receipt)}
	if _, err := VerifyAttestation(reSign(t, cloneAtt(base), f.rPriv), f.roster, exp); err != nil {
		t.Fatal(err)
	}
	// not_admitted base too.
	pn := f.newRequest("", "", nil)
	notRaw, err := f.receiver(fixedClock(f.now, time.Second), "revoked").Attest(f.store, pn.raw)
	if err != nil {
		t.Fatal(err)
	}
	notBase, err := ParseAttestation(notRaw)
	if err != nil {
		t.Fatal(err)
	}
	notExp := f.expected(pn, f.now.Add(5*time.Second))
	if _, err := VerifyAttestation(reSign(t, cloneAtt(notBase), f.rPriv), f.roster, notExp); err != nil {
		t.Fatal(err)
	}

	// seq above head.
	a := cloneAtt(base)
	a.EvidenceSeq = a.Heads.Admission.Seq + 1
	if _, err := VerifyAttestation(reSign(t, a, f.rPriv), f.roster, exp); err == nil {
		t.Fatal("admitted seq above head accepted")
	}
	a = cloneAtt(notBase)
	a.EvidenceSeq = a.Heads.Fence.Seq + 1
	if _, err := VerifyAttestation(reSign(t, a, f.rPriv), f.roster, notExp); err == nil {
		t.Fatal("not_admitted seq above head accepted")
	}
	// seq 0 with another digest on a head.
	a = cloneAtt(base)
	a.Heads.Admission = Head{0, "sha256:" + strings.Repeat("11", 32)}
	if _, err := VerifyAttestation(reSign(t, a, f.rPriv), f.roster, exp); err == nil {
		t.Fatal("seq 0 head with another digest accepted")
	}
	// Positive head sequences must not carry the empty journal digest.
	a = cloneAtt(base)
	a.Heads.Admission = Head{1, EmptyJournalDigest}
	if _, err := VerifyAttestation(reSign(t, a, f.rPriv), f.roster, exp); err == nil {
		t.Fatal("positive admission head with empty digest accepted")
	}
	a = cloneAtt(notBase)
	a.Heads.Fence = Head{1, EmptyJournalDigest}
	if _, err := VerifyAttestation(reSign(t, a, f.rPriv), f.roster, notExp); err == nil {
		t.Fatal("positive fence head with empty digest accepted")
	}
	// seq 0 evidence itself.
	a = cloneAtt(base)
	a.EvidenceSeq = 0
	if _, err := VerifyAttestation(reSign(t, a, f.rPriv), f.roster, exp); err == nil {
		t.Fatal("evidence seq 0 accepted")
	}
	// extra seq member in the document.
	raw := reSign(t, cloneAtt(base), f.rPriv)
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	obj["admission_seq"] = float64(1)
	withExtra, _ := json.Marshal(obj)
	if _, err := VerifyAttestation(withExtra, f.roster, exp); err == nil {
		t.Fatal("extra seq member accepted")
	}
	// different seq member name.
	delete(obj, "admission_seq")
	obj["seq"] = float64(1)
	withExtra, _ = json.Marshal(obj)
	if _, err := VerifyAttestation(withExtra, f.roster, exp); err == nil {
		t.Fatal("extra seq member accepted")
	}
	// inconsistent with seq above its evidence head and with bad fields.
	fenceOnly := cloneAtt(notBase)
	fenceOnly.Result = "inconsistent"
	fenceOnly.EvidenceJournal = "fence"
	fenceOnly.EvidenceSeq = 1
	fenceOnly.DifferingFields = []string{"msg_id"}
	if _, err := VerifyAttestation(reSign(t, fenceOnly, f.rPriv), f.roster, notExp); err != nil {
		t.Fatalf("valid inconsistent rejected: %v", err)
	}
	bad := cloneAtt(fenceOnly)
	bad.DifferingFields = nil
	if _, err := VerifyAttestation(reSign(t, bad, f.rPriv), f.roster, notExp); err == nil {
		t.Fatal("inconsistent without differing fields accepted")
	}
	bad = cloneAtt(fenceOnly)
	bad.DifferingFields = []string{"unknown_field"}
	if _, err := VerifyAttestation(reSign(t, bad, f.rPriv), f.roster, notExp); err == nil {
		t.Fatal("inconsistent with unknown differing field accepted")
	}
	bad = cloneAtt(fenceOnly)
	bad.EvidenceSeq = bad.Heads.Fence.Seq + 1
	if _, err := VerifyAttestation(reSign(t, bad, f.rPriv), f.roster, notExp); err == nil {
		t.Fatal("inconsistent seq above head accepted")
	}
	// Policy sequence/digest, uncertainty and timing.
	bad = cloneAtt(base)
	bad.PolicySeq = 0
	if _, err := VerifyAttestation(reSign(t, bad, f.rPriv), f.roster, exp); err == nil {
		t.Fatal("policy seq behind credential accepted")
	}
	bad = cloneAtt(base)
	bad.PolicyDigest = "sha256:" + strings.Repeat("12", 32)
	if _, err := VerifyAttestation(reSign(t, bad, f.rPriv), f.roster, exp); err == nil {
		t.Fatal("held policy digest mismatch accepted")
	}
	bad = cloneAtt(base)
	bad.UncertaintyMS = 2001
	if _, err := VerifyAttestation(reSign(t, bad, f.rPriv), f.roster, exp); err == nil {
		t.Fatal("uncertainty > 2000 accepted")
	}
	bad = cloneAtt(base)
	bad.AttestedAt = "2026-12-20T10:01:01.000Z"
	if _, err := VerifyAttestation(reSign(t, bad, f.rPriv), f.roster, exp); err == nil {
		t.Fatal("late attestation accepted")
	}
	bad = cloneAtt(base)
	bad.AttestedAt = "2026-12-20T10:02:00.000Z"
	// S now 10:02:00 with uncertainty 1s allows this; move S now earlier.
	earlyExp := exp
	earlyExp.Now = time.Date(2026, 12, 20, 10, 1, 50, 0, time.UTC)
	if _, err := VerifyAttestation(reSign(t, bad, f.rPriv), f.roster, earlyExp); err == nil {
		t.Fatal("future attestation accepted")
	}
	// Wrong request fields, credential, request digest and receiver signature.
	badExp := exp
	badExp.RequestDigest = "sha256:" + strings.Repeat("13", 32)
	if _, err := VerifyAttestation(reSign(t, cloneAtt(base), f.rPriv), f.roster, badExp); err == nil {
		t.Fatal("request digest mismatch accepted")
	}
	badExp = exp
	badExp.CredentialDigest = "sha256:" + strings.Repeat("14", 32)
	if _, err := VerifyAttestation(reSign(t, cloneAtt(base), f.rPriv), f.roster, badExp); err == nil {
		t.Fatal("credential digest mismatch accepted")
	}
	_, otherPriv, _ := ed25519.GenerateKey(nil)
	if _, err := VerifyAttestation(reSign(t, cloneAtt(base), otherPriv), f.roster, exp); err == nil {
		t.Fatal("wrong receiver signature accepted")
	}
}

func TestAttestationExpiryBoundaryUsesSignedMillisecondPrecision(t *testing.T) {
	f := newAttFixture(t)
	p := f.newRequest("", "", nil)
	notAfter, err := canonicalTime(p.cred.NotAfter)
	if err != nil {
		t.Fatal(err)
	}
	// 500 microseconds past not_after + uncertainty at nanosecond resolution,
	// which ids.Format truncates back to exactly not_after + uncertainty.
	badNow := notAfter.Add(time.Second + 500*time.Microsecond)
	badRaw, err := f.receiver(fixedClock(badNow, time.Second), "revoked").Attest(f.store, p.raw)
	if !errors.Is(err, delegationadmission.ErrHistoryIncomplete) {
		t.Fatalf("boundary attestation err = %v, want ErrHistoryIncomplete (raw=%d bytes)", err, len(badRaw))
	}
	if seq, digest, err := f.store.FenceHead(); err != nil || seq != 0 || digest != EmptyJournalDigest {
		t.Fatalf("boundary attestation created evidence: %d %s %v", seq, digest, err)
	}
	// One millisecond past the rounded boundary is signable and passes S.
	goodNow := notAfter.Add(time.Second + time.Millisecond)
	raw, err := f.receiver(fixedClock(goodNow, time.Second), "revoked").Attest(f.store, p.raw)
	if err != nil {
		t.Fatalf("attestation above boundary: %v", err)
	}
	a, err := ParseAttestation(raw)
	if err != nil {
		t.Fatal(err)
	}
	if a.AttestedAt != "2026-12-20T10:01:01.001Z" || a.UncertaintyMS != 1000 {
		t.Fatalf("signed boundary fields = attested_at %s uncertainty_ms %d", a.AttestedAt, a.UncertaintyMS)
	}
	if _, err := VerifyAttestation(raw, f.roster, f.expected(p, goodNow)); err != nil {
		t.Fatalf("S rejected boundary attestation R signed: %v", err)
	}
}

func TestMalformedCredentialErrorsDoNotEchoSentinel(t *testing.T) {
	f := newAttFixture(t)
	p := f.newRequest("", "", nil)
	const sentinel = "SECRET_CREDENTIAL_SENTINEL_7c1d"
	credRaw, err := credential.SignV2(p.cred, f.issuerPriv)
	if err != nil {
		t.Fatal(err)
	}
	credMap, err := jcs.Decode(credRaw)
	if err != nil {
		t.Fatal(err)
	}
	obj, ok := credMap.(map[string]any)
	if !ok {
		t.Fatal("credential is not an object")
	}
	obj[sentinel] = "secret-credential-content"
	malformed, err := jcs.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	req := *p.req
	req.Credential = json.RawMessage(malformed)
	req.Sig = ""
	body, err := jcs.Marshal(&req)
	if err != nil {
		t.Fatal(err)
	}
	req.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(f.sPriv, append([]byte(RequestSignDomain+"\n"), body...)))
	raw, err := jcs.Marshal(&req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRequest(raw); err == nil || strings.Contains(err.Error(), sentinel) {
		t.Fatalf("ParseRequest error leaked/echoed sentinel: %v", err)
	}
	if _, err := VerifyRequest(raw, f.sPriv.Public().(ed25519.PublicKey)); err == nil || strings.Contains(err.Error(), sentinel) {
		t.Fatalf("VerifyRequest error leaked/echoed sentinel: %v", err)
	}
	policyAt := func(seq int64) (*delegationpolicy.Policy, error) {
		if seq == 1 {
			return f.policy, nil
		}
		return nil, nil
	}
	if _, err := VerifyRequestForReceiver(raw, "r1", f.roster, f.policy, policyAt); err == nil || strings.Contains(err.Error(), sentinel) {
		t.Fatalf("VerifyRequestForReceiver error leaked/echoed sentinel: %v", err)
	}
}

func cloneAtt(a *Attestation) *Attestation {
	b := *a
	if a.DifferingFields == nil {
		b.DifferingFields = []string{}
	} else {
		b.DifferingFields = append([]string{}, a.DifferingFields...)
	}
	return &b
}

var _ = jcs.Marshal
