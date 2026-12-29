package delegationintents

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationattestation"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

type s11Fixture struct {
	t      *testing.T
	dir    string
	nodeID string
	key    ed25519.PrivateKey
	mgr    *Manager
	now    time.Time
}

func newS11Fixture(t *testing.T) *s11Fixture {
	t.Helper()
	dir := t.TempDir()
	nodeKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	// admin audit is created on demand by the manager for conflict events
	audit, err := delegationadminaudit.Create(filepath.Join(dir, "state", "delegation-admin-audit"),
		filepath.Join(dir, "protected", "delegation-admin-audit.head"), nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := audit.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "state", "delegation-intents"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "protected"), 0o700); err != nil {
		t.Fatal(err)
	}
	ij, err := Create(filepath.Join(dir, "state", "delegation-intents"),
		filepath.Join(dir, "protected", "delegation-intents.head"), nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := ij.Close(); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	f := &s11Fixture{t: t, dir: dir, nodeID: "s1", key: nodeKey, now: now}
	mgr, err := OpenManager(Options{
		DataDir: dir, NodeID: "s1", NodeKey: nodeKey, Outbox: st,
		Now: func() (time.Time, error) { return f.now, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	f.mgr = mgr
	return f
}

func (f *s11Fixture) bindings(requestID, logical string) Bindings {
	return Bindings{
		RequestID: requestID, ActionDigest: "sha256:" + string(bytes.Repeat([]byte("a"), 64)),
		Domain: "example.test", RuleID: "rule-send", Issuer: "i1",
		SubjectNode: "s1", SubjectAgent: "agent-a", RepresentedAgent: "agent-a",
		AudienceNode: "r1", DestinationAgent: "dest-r", Operation: "send.text",
		MessageKind: "msg.text", Peer: "r1", FromAgent: "agent-a", ToAgent: "dest-r",
		LogicalDigest: logical, MaxLifetimeSeconds: 60,
	}
}

func TestS11ExclusionOrderAndOlderConflict(t *testing.T) {
	f := newS11Fixture(t)
	logical := "sha256:" + string(bytes.Repeat([]byte("b"), 64))
	// A refused, B later preparing: retry A is superseded, never prior_attempt_unresolved.
	aid, bid := ids.UUIDv7(), ids.UUIDv7()
	if _, err := f.mgr.StartNew(f.bindings(aid, logical), ids.UUIDv7(), f.now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.RecordRefused(aid, 1, "revoked"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.mgr.StartNew(f.bindings(bid, logical), ids.UUIDv7(), f.now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	err := f.mgr.CheckExclusion(aid, logical, true)
	var re *RefusalError
	if !errors.As(err, &re) || re.Code != RefusalSuperseded || re.Newer != bid {
		t.Fatalf("retry A = %#v, want superseded by B", err)
	}
	// New distinct id is blocked by B non-final.
	cid := ids.UUIDv7()
	if err := f.mgr.CheckExclusion(cid, logical, false); !errors.As(err, &re) || re.Code != RefusalPriorAttemptUnresolved {
		t.Fatalf("new id with unresolved B = %v", err)
	}
	// Make B queued then rejected, then turn the OLDER A into conflict.
	if err := f.mgr.RecordQueued(bid, 1, ids.UUIDv7(), "sha256:"+string(bytes.Repeat([]byte("c"), 64)), f.now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	f.mgr.intentMu.Lock()
	bcur, _ := f.mgr.journal.Intent(bid)
	err = receiptStateTransitionLocked(f.mgr, bcur, StateRejected, "sha256:"+string(bytes.Repeat([]byte("d"), 64)))
	f.mgr.intentMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	// Add a row for A? Conflict transition requires A final; make A fail via
	// retry? A is refused (final) and gets contradicting accepted receipt.
	if err := f.mgr.RecordRefused(aid, 1, "again"); err == nil {
		// same state no-op accepted
	}
	f.mgr.intentMu.Lock()
	ch, err := f.mgr.applyEvidenceLocked(aid, "sha256:"+string(bytes.Repeat([]byte("e"), 64)), "receipt", "accepted", f.now)
	f.mgr.intentMu.Unlock()
	if err != nil || !ch {
		t.Fatalf("A conflict evidence: changed=%v err=%v", ch, err)
	}
	acur, _ := f.mgr.journal.Intent(aid)
	if acur.State != StateConflict {
		t.Fatalf("A state = %s", acur.State)
	}
	// A's conflict entry was appended after B's entries, but A is the OLDER
	// intent: retrying B must be prior_attempt_unresolved, not superseded.
	if err := f.mgr.CheckExclusion(bid, logical, true); !errors.As(err, &re) || re.Code != RefusalPriorAttemptUnresolved {
		t.Fatalf("retry B with older A conflict = %v", err)
	}
}

func TestS11AbandonWindowAndResolutionEvent(t *testing.T) {
	f := newS11Fixture(t)
	logical := "sha256:" + string(bytes.Repeat([]byte("f"), 64))
	rid := ids.UUIDv7()
	if _, err := f.mgr.StartNew(f.bindings(rid, logical), ids.UUIDv7(), f.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Early abandon of a non-unknown intent refused.
	if _, err := f.mgr.Abandon(rid, "abandoned"); err == nil {
		t.Fatal("abandon of not_sent state succeeded")
	}
	// Move to issuance_outcome_unknown with challenge_not_after now.
	chNotAfter := f.now
	if err := f.mgr.RecordRequested(rid, 1, "challenge", "sha256:"+string(bytes.Repeat([]byte("1"), 64)), chNotAfter, "sha256:"+string(bytes.Repeat([]byte("2"), 64))); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.RecordIssuanceUnknown(rid, 1, "unsigned 503"); err != nil {
		t.Fatal(err)
	}
	// Window is challenge_not_after + 60s + 5s + 2s = now + 7s.
	early := f.now
	var earlyRef *RefusalError
	if _, err := f.mgr.Abandon(rid, "abandoned"); !errors.As(err, &earlyRef) || earlyRef.Code != RefusalAbandonWindow {
		_ = early
		t.Fatalf("early abandon = %v", err)
	}
	f.now = chNotAfter.Add(60*time.Second + 5*time.Second + 2*time.Second + time.Millisecond)
	it, err := f.mgr.Abandon(rid, "abandoned")
	if err != nil {
		t.Fatal(err)
	}
	if it.State != StateAbandoned {
		t.Fatalf("abandoned state = %s", it.State)
	}
	recs, err := delegationadminaudit.Inspect(filepath.Join(f.dir, "state", "delegation-admin-audit"),
		filepath.Join(f.dir, "protected", "delegation-admin-audit.head"), f.key)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range recs {
		if r.Event.Kind == "send_resolution" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("send_resolution events = %d", n)
	}
}

func TestS11ConflictEventPublishAndBytesConflict(t *testing.T) {
	f := newS11Fixture(t)
	logical := "sha256:" + string(bytes.Repeat([]byte("9"), 64))
	rid := ids.UUIDv7()
	if _, err := f.mgr.StartNew(f.bindings(rid, logical), ids.UUIDv7(), f.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.RecordQueued(rid, 1, ids.UUIDv7(), "sha256:"+string(bytes.Repeat([]byte("3"), 64)), f.now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	f.mgr.intentMu.Lock()
	cur, _ := f.mgr.journal.Intent(rid)
	err := receiptStateTransitionLocked(f.mgr, cur, StateRejected, "sha256:"+string(bytes.Repeat([]byte("4"), 64)))
	f.mgr.intentMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	// Conflict entry written WITHOUT event publication (simulated crash between):
	// write directly to journal; then E publishes exactly one event.
	conflictDigest := "sha256:" + string(bytes.Repeat([]byte("5"), 64))
	body := ConflictBody{RequestID: rid, Digest: conflictDigest, PriorState: StateRejected, EventTime: ids.Format(f.now)}
	payload, err := buildConflictPayload(rid, 1, body, "s1", f.key)
	if err != nil {
		t.Fatal(err)
	}
	f.mgr.intentMu.Lock()
	if _, err := f.mgr.journal.Append(KindConflict, payload); err != nil {
		f.mgr.intentMu.Unlock()
		t.Fatal(err)
	}
	f.mgr.intentMu.Unlock()
	// restart-like E pass publishes event once
	if out, err := f.mgr.ReconcileEvidence(); err != nil || out {
		t.Fatalf("E pass = out:%v err:%v", out, err)
	}
	// second E pass adds no duplicate
	if _, err := f.mgr.ReconcileEvidence(); err != nil {
		t.Fatal(err)
	}
	recs, _ := delegationadminaudit.Inspect(filepath.Join(f.dir, "state", "delegation-admin-audit"),
		filepath.Join(f.dir, "protected", "delegation-admin-audit.head"), f.key)
	integ := 0
	for _, r := range recs {
		if r.Event.Kind == "integrity_failure" && r.Event.Reason == "evidence_conflict" {
			integ++
		}
	}
	if integ != 1 {
		t.Fatalf("integrity_failure events = %d", integ)
	}
	// conflicting event bytes refuse start/E
	rid2 := ids.UUIDv7()
	if _, err := f.mgr.StartNew(f.bindings(rid2, logical), ids.UUIDv7(), f.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.RecordQueued(rid2, 1, ids.UUIDv7(), "sha256:"+string(bytes.Repeat([]byte("6"), 64)), f.now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	f.mgr.intentMu.Lock()
	cur2, _ := f.mgr.journal.Intent(rid2)
	err = receiptStateTransitionLocked(f.mgr, cur2, StateRejected, "sha256:"+string(bytes.Repeat([]byte("7"), 64)))
	f.mgr.intentMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	badDigest := "sha256:" + string(bytes.Repeat([]byte("8"), 64))
	badBody := ConflictBody{RequestID: rid2, Digest: badDigest, PriorState: StateRejected, EventTime: ids.Format(f.now)}
	badPayload, err := buildConflictPayload(rid2, 1, badBody, "s1", f.key)
	if err != nil {
		t.Fatal(err)
	}
	var cp conflictPayload
	if err := jcs.Unmarshal(mustJSON(badPayload), &cp); err != nil {
		t.Fatal(err)
	}
	wantEv, _, err := delegationadminaudit.NewIntentConflictEvent("s1", identity.Fingerprint(f.key.Public().(ed25519.PublicKey)), badBody)
	if err != nil {
		t.Fatal(err)
	}
	// Append a DIFFERENT canonical event with the same ID to the audit stream.
	conflictEv, err := delegationadminaudit.NewIntegrityFailureEventAt("s1", identity.Fingerprint(f.key.Public().(ed25519.PublicKey)),
		"protected-delegation", "different_reason", "sha256:"+string(bytes.Repeat([]byte("0"), 64)), ids.Format(f.now), wantEv.EventID)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := delegationadminaudit.Open(filepath.Join(f.dir, "state", "delegation-admin-audit"),
		filepath.Join(f.dir, "protected", "delegation-admin-audit.head"), f.key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Append(*conflictEv); err != nil {
		t.Fatal(err)
	}
	_ = stream.Close()
	f.mgr.intentMu.Lock()
	if _, err := f.mgr.journal.Append(KindConflict, badPayload); err != nil {
		f.mgr.intentMu.Unlock()
		t.Fatal(err)
	}
	f.mgr.intentMu.Unlock()
	if _, err := f.mgr.ReconcileEvidence(); err == nil || !errors.Is(err, ErrConflict) && !errors.Is(err, ErrStorageIntegrityFailure) {
		t.Fatalf("conflicting event bytes = %v", err)
	}
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func TestS11ResolveAttestationMismatchAndNotAdmitted(t *testing.T) {
	f := newS11Fixture(t)
	_, policyPriv, _ := ed25519.GenerateKey(nil)
	policyPub := policyPriv.Public().(ed25519.PublicKey)
	_, issuerPriv, _ := ed25519.GenerateKey(nil)
	rule := delegationpolicy.Rule{RuleID: "rule-send", Enabled: true, Issuer: "i1", SubjectNode: "s1",
		SubjectAgent: "agent-a", RepresentedAgent: "agent-a", AudienceNode: "r1", DestinationAgent: "dest-r",
		Operation: "send.text", MessageKind: "msg.text", MaxLifetimeSeconds: 60, Freshness: "fresh",
		StatusNode: "i1", MaxDepth: 0}
	policy := &delegationpolicy.Policy{V: 1, Type: delegationpolicy.DocType, Domain: "example.test", Seq: 1,
		RosterSeq: 1, RosterDigest: "sha256:" + string(bytes.Repeat([]byte("a"), 64)),
		IssuedAt: ids.Format(f.now.Add(-time.Hour)), NotAfter: ids.Format(f.now.Add(time.Hour)),
		KeyID: identity.Fingerprint(policyPub), Rules: []delegationpolicy.Rule{rule}}
	f.mgr.policy = policy
	// Roster with R node key for VerifyAttestation.
	_, rPriv, _ := ed25519.GenerateKey(nil)
	rPub := rPriv.Public().(ed25519.PublicKey)
	f.mgr.SetRoster(&roster.Roster{Nodes: []roster.Node{{ID: "s1", SignKey: identity.SignKeyString(f.key.Public().(ed25519.PublicKey))}, {ID: "r1", SignKey: identity.SignKeyString(rPub)}}})
	logical := "sha256:" + string(bytes.Repeat([]byte("b"), 64))
	rid := ids.UUIDv7()
	msgID := ids.UUIDv7()
	b := f.bindings(rid, logical)
	b.Issuer = "i1"
	if _, err := f.mgr.StartNew(b, msgID, f.now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	credID := ids.UUIDv7()
	notAfter := f.now.Add(-10 * time.Second)
	credDoc := &credential.CredentialV2{
		V: 2, Type: "delegation.credential", ID: credID, Issuer: "i1",
		IssuerKID: identity.Fingerprint(issuerPriv.Public().(ed25519.PublicKey)),
		Domain:    "example.test", RuleID: "rule-send", RosterSeq: 1,
		RosterDigest: "sha256:" + string(bytes.Repeat([]byte("a"), 64)),
		PolicySeq:    1, PolicyDigest: "sha256:" + string(bytes.Repeat([]byte("c"), 64)),
		SubjectNode: "s1", SubjectAgent: "agent-a", CallerKID: "sha256:" + string(bytes.Repeat([]byte("d"), 32)),
		RepresentedAgent: "agent-a", AudienceNode: "r1", DestinationNode: "r1", DestinationAgent: "dest-r",
		Scope: []string{"send.text"}, Operation: "send.text", MessageKind: "msg.text",
		RequestID: rid, ActionDigest: b.ActionDigest, SingleUse: true,
		IssuedAt: ids.Format(f.now.Add(-60 * time.Second)), NotBefore: ids.Format(f.now.Add(-60 * time.Second)),
		NotAfter: ids.Format(notAfter),
	}
	credRaw, err := credential.SignV2(credDoc, issuerPriv)
	if err != nil {
		t.Fatal(err)
	}
	credDigest := ReceiptDigest(credRaw)
	row := &store.OutRecord{MsgID: msgID, Peer: "r1", Kind: envelope.KindProtected, IdempotencyKey: rid,
		Protected: &store.ProtectedBinding{Domain: "example.test", RuleID: "rule-send", Issuer: "i1",
			SubjectAgent: "agent-a", Operation: "send.text", MessageKind: "msg.text", ActionDigest: b.ActionDigest,
			CredentialDigest: credDigest, CredentialID: credID, PolicySeq: 1, CredentialExpiry: notAfter,
			CredentialRaw: credRaw}}
	if err := f.mgr.Outbox().PutOut(row); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.RecordQueued(rid, 1, credID, credDigest, notAfter); err != nil {
		t.Fatal(err)
	}
	f.mgr.intentMu.Lock()
	cur, _ := f.mgr.journal.Intent(rid)
	p := simplePayload{V: 1, RequestID: rid, Attempt: 1, State: StateAdmissionUnresolved}
	_, err = f.mgr.journal.Append(KindUnresolved, p)
	f.mgr.intentMu.Unlock()
	if err != nil || cur == nil {
		t.Fatal(err)
	}
	rawReq, reqDigest, err := f.mgr.AttestRequest(rid)
	if err != nil {
		t.Fatal(err)
	}
	req, err := delegationattestation.VerifyRequest(rawReq, f.key.Public().(ed25519.PublicKey))
	if err != nil || req.RequestID != rid {
		t.Fatalf("request verify: %v", err)
	}
	fmtTime := ids.Format(f.now)
	pd, _ := policy.Digest()
	signAtt := func(mutate func(*delegationattestation.Attestation)) []byte {
		a := &delegationattestation.Attestation{
			V: delegationattestation.Version, Type: delegationattestation.AttestationType,
			Domain: "example.test", SubjectNode: "s1", AudienceNode: "r1",
			RequestID: rid, MsgID: msgID, RuleID: "rule-send", ActionDigest: b.ActionDigest,
			RequestDigest: reqDigest, CredentialID: credID, CredentialIssuer: "i1",
			CredentialDigest: credDigest, CredentialNotAfter: ids.Format(notAfter),
			Result: "not_admitted", EvidenceJournal: "fence", EvidenceSeq: 1,
			DifferingFields: []string{},
			Heads: delegationattestation.Heads{
				Admission: delegationattestation.Head{Seq: 0, Digest: delegationattestation.EmptyJournalDigest},
				Fence:     delegationattestation.Head{Seq: 1, Digest: "sha256:" + string(bytes.Repeat([]byte("e"), 64))},
			},
			PolicySeq: 1, PolicyDigest: pd, ReceiptDigest: "", AttestedAt: fmtTime, UncertaintyMS: 1000,
		}
		if mutate != nil {
			mutate(a)
		}
		u := *a
		u.Sig = ""
		body, _ := jcs.Marshal(&u)
		sig := ed25519.Sign(rPriv, append([]byte(delegationattestation.AttestationDomain+"\n"), body...))
		a.Sig = base64.StdEncoding.EncodeToString(sig)
		raw, err := jcs.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	// mismatched attestation changes nothing
	bad := signAtt(func(a *delegationattestation.Attestation) { a.MsgID = ids.UUIDv7() })
	if _, err := f.mgr.ResolveAttestation(rid, bad, "reviewed"); err == nil {
		t.Fatal("mismatched attestation accepted")
	}
	if cur2, _ := f.mgr.LookupByRequestID(rid); cur2.State != StateAdmissionUnresolved {
		t.Fatalf("mismatch changed state to %s", cur2.State)
	}
	// good not_admitted resolves and appends send_resolution
	good := signAtt(nil)
	it, err := f.mgr.ResolveAttestation(rid, good, "reviewed")
	if err != nil {
		t.Fatal(err)
	}
	if it.State != StateResolvedNotAdmitted || it.AttestationDigest == "" {
		t.Fatalf("resolved = %+v", it)
	}
	recs, err := delegationadminaudit.Inspect(filepath.Join(f.dir, "state", "delegation-admin-audit"),
		filepath.Join(f.dir, "protected", "delegation-admin-audit.head"), f.key)
	if err != nil {
		t.Fatal(err)
	}
	res := 0
	for _, r := range recs {
		if r.Event.Kind == "send_resolution" {
			res++
		}
	}
	if res != 1 {
		t.Fatalf("send_resolution events = %d", res)
	}
}

func TestS11ReceiptDigestStable(t *testing.T) {
	raw := []byte("receipt")
	sum := sha256.Sum256(raw)
	if ReceiptDigest(raw) != "sha256:"+string(hexBytes(sum[:])) {
		t.Fatal("receipt digest mismatch")
	}
}

func hexBytes(b []byte) []byte {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, hexdigits[c>>4], hexdigits[c&0xf])
	}
	return out
}
