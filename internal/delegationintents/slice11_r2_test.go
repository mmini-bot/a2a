package delegationintents

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationattestation"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

func r2ProtectedEnvelope(t *testing.T, key ed25519.PrivateKey, rid, msgID string, created, deadline time.Time) json.RawMessage {
	t.Helper()
	e := &envelope.Envelope{
		V: envelope.Version, MsgID: msgID, From: "s1", FromAgent: "agent-a",
		To: "r1", ToAgent: "dest-r", Kind: envelope.KindProtected, IdempotencyKey: rid,
		CreatedAt: ids.Format(created), Deadline: ids.Format(deadline), RosterSeq: 1,
		Payload: &envelope.Payload{Enc: envelope.EncScheme, RcptKey: "test-rcpt-key",
			CT: "dGVzdA==", Size: 4, ContentType: "application/vnd.a2a.delegation.v1+json"},
		PayloadHash: envelope.PayloadHash([]byte("test")), KeyID: "test-key",
	}
	raw, err := envelope.Sign(e, key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func r2ReceiptRaw(t *testing.T, key ed25519.PrivateKey, msgID, stage string, at time.Time) json.RawMessage {
	t.Helper()
	e := &envelope.Envelope{
		V: envelope.Version, MsgID: ids.UUIDv7(), From: "r1", To: "s1", Kind: envelope.KindReceipt,
		CorrelationID: stage, InReplyTo: msgID,
		CreatedAt: ids.Format(at.UTC()), Deadline: ids.Format(at.UTC().Add(time.Hour)),
		RosterSeq: 1, KeyID: "test-key",
	}
	raw, err := envelope.Sign(e, key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func r2ProtectedRow(t *testing.T, f *s11Fixture, rid, msgID string, created, deadline, credExpiry time.Time) *store.OutRecord {
	t.Helper()
	raw := r2ProtectedEnvelope(t, f.key, rid, msgID, created, deadline)
	b := f.bindings(rid, "sha256:"+string(bytes.Repeat([]byte("b"), 64)))
	return &store.OutRecord{
		MsgID: msgID, Peer: "r1", Kind: envelope.KindProtected,
		FromAgent: "agent-a", ToAgent: "dest-r", IdempotencyKey: rid,
		CreatedAt: ids.Format(created), Deadline: deadline,
		State: envelope.Queued, Attempts: 1,
		Protected: &store.ProtectedBinding{
			Domain: "example.test", RuleID: "rule-send", Issuer: "i1",
			SubjectAgent: "agent-a", Operation: "send.text", MessageKind: "msg.text",
			ActionDigest: b.ActionDigest, CredentialID: ids.UUIDv7(),
			CredentialDigest: r1Digest('2'), PolicySeq: 1, CredentialExpiry: credExpiry,
		},
		Envelope: raw,
	}
}

func r2AcceptedReceiptCommit(r *store.OutRecord, acc json.RawMessage, at time.Time) error {
	r.Receipts = append(r.Receipts, append(json.RawMessage(nil), acc...))
	r.ReceiptStages = append(r.ReceiptStages, envelope.StageAccepted)
	r.NextAttempt = time.Time{}
	r.AcceptedAt, r.Reason = ids.Format(at.UTC()), ""
	r.SetState(envelope.Accepted, "verified protected admission")
	return nil
}

// r2ExpiredAcceptedSetup builds a real expired protected row whose intent is
// admission_unresolved, plus a pre-deadline accepted receipt ready to apply.
func r2ExpiredAcceptedSetup(t *testing.T, f *s11Fixture) (rid, msgID string, deadline, at time.Time, acc json.RawMessage) {
	t.Helper()
	base := f.now
	rid, msgID = ids.UUIDv7(), ids.UUIDv7()
	deadline = base.Add(-time.Minute)
	credNotAfter := base.Add(time.Hour)
	if _, err := f.mgr.StartNew(f.bindings(rid, r1Digest('1')), msgID, deadline); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.RecordQueued(rid, 1, ids.UUIDv7(), r1Digest('2'), credNotAfter); err != nil {
		t.Fatal(err)
	}
	row := r2ProtectedRow(t, f, rid, msgID, base.Add(-2*time.Minute), deadline, credNotAfter)
	row.State = envelope.Expired
	row.Reason = "protected deadline passed without an admission receipt"
	row.SetState(envelope.Expired, row.Reason)
	if err := f.mgr.Outbox().PutOut(row); err != nil {
		t.Fatal(err)
	}
	if _, err := f.mgr.ReconcileRow(msgID); err != nil {
		t.Fatal(err)
	}
	if it, _ := f.mgr.LookupByRequestID(rid); it == nil || it.State != StateAdmissionUnresolved {
		t.Fatalf("setup intent = %+v, want admission_unresolved", it)
	}
	at = deadline.Add(-10 * time.Second)
	acc = r2ReceiptRaw(t, f.key, msgID, envelope.StageAccepted, at)
	return rid, msgID, deadline, at, acc
}

func TestR2LiveAuditOpenDoesNotAdvanceCheckpoint(t *testing.T) {
	f := newS11Fixture(t)
	rid := r1MakeFinal(t, f, StateRejected, r1Digest('9'))
	conflictDigest := r1Digest('a')
	body := ConflictBody{RequestID: rid, Digest: conflictDigest, PriorState: StateRejected, EventTime: ids.Format(f.now)}
	payload, err := buildConflictPayload(rid, 1, body, "s1", f.key)
	if err != nil {
		t.Fatal(err)
	}
	f.mgr.intentMu.Lock()
	_, err = f.mgr.journal.Append(KindConflict, payload)
	f.mgr.intentMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	adminDir := filepath.Join(f.dir, "state", "delegation-admin-audit")
	adminCP := filepath.Join(f.dir, "protected", "delegation-admin-audit.head")
	// Produce a verified admin audit journal ahead of its checkpoint.
	stream, err := delegationadminaudit.Open(adminDir, adminCP, f.key)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := delegationadminaudit.NewStorageRecoveryEvent("s1", identityFingerprint(f.key.Public().(ed25519.PublicKey)),
		"admin-audit", 0, delegationadminaudit.GenesisLink, ids.Format(f.now), "startup_recovery")
	if err != nil {
		_ = stream.Close()
		t.Fatal(err)
	}
	restoreFault := delegationadminaudit.InjectFaultAfterJournalSync(func(delegationadminaudit.Record) error {
		return errors.New("injected crash after journal sync")
	})
	_, aerr := stream.Append(*ev)
	restoreFault()
	_ = stream.Close()
	if aerr == nil {
		t.Fatal("admin audit append with injected fault succeeded")
	}
	before, err := delegationadminaudit.InspectAllowAhead(adminDir, adminCP, f.key)
	if err != nil || !before.Ahead || before.CheckpointSeq != 0 {
		t.Fatalf("setup admin audit inspection = %+v err=%v", before, err)
	}
	// Live evidence processing must refuse and must not advance the checkpoint.
	out, err := f.mgr.ReconcileEvidence()
	if err == nil {
		t.Fatalf("live evidence processing with journal-ahead checkpoint = out:%v err:nil", out)
	}
	if !errors.Is(err, delegationadminaudit.ErrJournalAhead) {
		t.Fatalf("live evidence error = %v, want journal ahead", err)
	}
	after, err := delegationadminaudit.InspectAllowAhead(adminDir, adminCP, f.key)
	if err != nil || !after.Ahead || after.CheckpointSeq != before.CheckpointSeq || after.HeadSeq != before.HeadSeq {
		t.Fatalf("live evidence changed recovery evidence: before=%+v after=%+v err=%v", before, after, err)
	}
	// Ordered recovery has a separate recovery-capable open which publishes the
	// checkpoint; live evidence processing then publishes the conflict event.
	rec, err := delegationadminaudit.Open(adminDir, adminCP, f.key)
	if err != nil {
		t.Fatal(err)
	}
	_ = rec.Close()
	recovered, err := delegationadminaudit.InspectAllowAhead(adminDir, adminCP, f.key)
	if err != nil || recovered.Ahead || recovered.CheckpointSeq != recovered.HeadSeq {
		t.Fatalf("recovery open did not advance checkpoint: %+v err=%v", recovered, err)
	}
	if out, err := f.mgr.ReconcileEvidence(); err != nil || out {
		t.Fatalf("live evidence after recovery = out:%v err=%v", out, err)
	}
	recs, err := delegationadminaudit.Inspect(adminDir, adminCP, f.key)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range recs {
		if r.Event.Kind == "integrity_failure" && r.Event.Reason == "evidence_conflict" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("conflict events = %d, want 1", n)
	}
}

func r2AttestationFixture(t *testing.T) (f *s11Fixture, rid, msgID string, signAtt func(string) []byte) {
	t.Helper()
	f = newS11Fixture(t)
	_, policyPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	policyPub := policyPriv.Public().(ed25519.PublicKey)
	_, issuerPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rule := delegationpolicy.Rule{RuleID: "rule-send", Enabled: true, Issuer: "i1", SubjectNode: "s1",
		SubjectAgent: "agent-a", RepresentedAgent: "agent-a", AudienceNode: "r1", DestinationAgent: "dest-r",
		Operation: "send.text", MessageKind: "msg.text", MaxLifetimeSeconds: 60, Freshness: "fresh",
		StatusNode: "i1", MaxDepth: 0}
	policy := &delegationpolicy.Policy{V: 1, Type: delegationpolicy.DocType, Domain: "example.test", Seq: 1,
		RosterSeq: 1, RosterDigest: "sha256:" + string(bytes.Repeat([]byte("a"), 64)),
		IssuedAt: ids.Format(f.now.Add(-time.Hour)), NotAfter: ids.Format(f.now.Add(time.Hour)),
		KeyID: identity.Fingerprint(policyPub), Rules: []delegationpolicy.Rule{rule}}
	f.mgr.policy = policy
	_, rPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rPub := rPriv.Public().(ed25519.PublicKey)
	f.mgr.SetRoster(&roster.Roster{Nodes: []roster.Node{
		{ID: "s1", SignKey: identity.SignKeyString(f.key.Public().(ed25519.PublicKey))},
		{ID: "r1", SignKey: identity.SignKeyString(rPub)},
	}})
	logical := "sha256:" + string(bytes.Repeat([]byte("b"), 64))
	rid, msgID = ids.UUIDv7(), ids.UUIDv7()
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
	row := r2ProtectedRow(t, f, rid, msgID, f.now.Add(-time.Minute), f.now.Add(time.Hour), notAfter)
	row.Protected.CredentialDigest, row.Protected.CredentialID = credDigest, credID
	row.Protected.CredentialRaw = credRaw
	row.Protected.CredentialExpiry = notAfter
	row.State = envelope.Expired
	if err := f.mgr.Outbox().PutOut(row); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.RecordQueued(rid, 1, credID, credDigest, notAfter); err != nil {
		t.Fatal(err)
	}
	f.mgr.intentMu.Lock()
	_, err = f.mgr.journal.Append(KindUnresolved, simplePayload{V: 1, RequestID: rid, Attempt: 1, State: StateAdmissionUnresolved})
	f.mgr.intentMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.mgr.AttestRequest(rid); err != nil {
		t.Fatal(err)
	}
	it, _ := f.mgr.LookupByRequestID(rid)
	pd, _ := policy.Digest()
	headDigest := "sha256:" + string(bytes.Repeat([]byte("aa"), 32))
	signAtt = func(result string) []byte {
		att := &delegationattestation.Attestation{
			V: delegationattestation.Version, Type: delegationattestation.AttestationType,
			Domain: it.Domain, SubjectNode: it.SubjectNode, AudienceNode: it.AudienceNode,
			RequestID: rid, MsgID: it.MsgID, RuleID: it.RuleID, ActionDigest: it.ActionDigest,
			RequestDigest: it.AttestationRequestDigest, CredentialID: it.CredentialID,
			CredentialIssuer: it.Issuer, CredentialDigest: it.CredentialDigest,
			CredentialNotAfter: it.CredentialNotAfter, Result: result,
			DifferingFields: []string{}, PolicySeq: 1, PolicyDigest: pd,
			ReceiptDigest: "sha256:" + string(bytes.Repeat([]byte("bb"), 32)),
			AttestedAt:    ids.Format(f.now.UTC()), UncertaintyMS: 1000,
		}
		switch result {
		case "inconsistent":
			att.EvidenceJournal, att.EvidenceSeq, att.ReceiptDigest = "admission", 1, ""
			att.DifferingFields = []string{"msg_id"}
			att.Heads = delegationattestation.Heads{
				Admission: delegationattestation.Head{Seq: 1, Digest: headDigest},
				Fence:     delegationattestation.Head{Seq: 0, Digest: delegationattestation.EmptyJournalDigest},
			}
		case "not_admitted":
			att.EvidenceJournal, att.EvidenceSeq, att.ReceiptDigest = "fence", 1, ""
			att.Heads = delegationattestation.Heads{
				Admission: delegationattestation.Head{Seq: 0, Digest: delegationattestation.EmptyJournalDigest},
				Fence:     delegationattestation.Head{Seq: 1, Digest: headDigest},
			}
		}
		u := *att
		u.Sig = ""
		body, err := jcs.Marshal(&u)
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(rPriv, append([]byte(delegationattestation.AttestationDomain+"\n"), body...))
		att.Sig = base64.StdEncoding.EncodeToString(sig)
		raw, err := jcs.Marshal(att)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	return f, rid, msgID, signAtt
}

func TestR2InconsistentAttestationReplayAfterCloseAndRestart(t *testing.T) {
	f, rid, _, signAtt := r2AttestationFixture(t)
	raw := signAtt("inconsistent")
	it, err := f.mgr.ResolveAttestation(rid, raw, "reviewed")
	if err != nil || it.State != StateConflict || len(it.ConflictDigests) != 1 {
		t.Fatalf("resolve inconsistent = %+v err=%v", it, err)
	}
	// Duplicate while conflict is already open is suppressed too.
	it, err = f.mgr.ResolveAttestation(rid, raw, "reviewed")
	if err != nil || it.State != StateConflict || len(it.ConflictDigests) != 1 || len(it.EvidenceDigests) != 0 {
		t.Fatalf("duplicate inconsistent in conflict = %+v err=%v", it, err)
	}
	if _, err := f.mgr.CloseConflict(rid, "reviewed"); err != nil {
		t.Fatal(err)
	}
	before, _ := f.mgr.LookupByRequestID(rid)
	if before.State != StateConflictClosed || len(before.ConflictDigests) != 1 || len(before.Resolutions) != 2 {
		t.Fatalf("before replay = %+v", before)
	}
	eventsBefore := r2AuditCounts(t, f, "evidence_conflict")
	resBefore := r2AuditCounts(t, f, "")
	it, err = f.mgr.ResolveAttestation(rid, raw, "reviewed")
	if err != nil || it.State != StateConflictClosed || len(it.ConflictDigests) != 1 ||
		len(it.EvidenceDigests) != len(before.EvidenceDigests) || len(it.Resolutions) != len(before.Resolutions) {
		t.Fatalf("replay after close = %+v err=%v", it, err)
	}
	// Restart the manager from disk and replay the same attestation again.
	dir, key := f.dir, f.key
	rosterBefore, policyBefore := f.mgr.roster, f.mgr.policy
	_ = f.mgr.Close()
	mgr, err := OpenManager(Options{DataDir: dir, NodeID: "s1", NodeKey: key, Outbox: f.mgr.Outbox(),
		Now: func() (time.Time, error) { return f.now, nil }})
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetRoster(rosterBefore)
	mgr.policy = policyBefore
	defer mgr.Close()
	f.mgr = mgr
	it, err = mgr.ResolveAttestation(rid, raw, "reviewed")
	if err != nil || it.State != StateConflictClosed || len(it.ConflictDigests) != 1 || len(it.Resolutions) != 2 {
		t.Fatalf("replay after restart = %+v err=%v", it, err)
	}
	// Reopen once more for the "after reopening" replay.
	_ = mgr.Close()
	mgr2, err := OpenManager(Options{DataDir: dir, NodeID: "s1", NodeKey: key, Outbox: f.mgr.Outbox(),
		Now: func() (time.Time, error) { return f.now, nil }})
	if err != nil {
		t.Fatal(err)
	}
	mgr2.SetRoster(rosterBefore)
	mgr2.policy = policyBefore
	defer mgr2.Close()
	f.mgr = mgr2
	it, err = mgr2.ResolveAttestation(rid, raw, "reviewed")
	if err != nil || it.State != StateConflictClosed || len(it.ConflictDigests) != 1 || len(it.Resolutions) != 2 {
		t.Fatalf("replay after reopen = %+v err=%v", it, err)
	}
	if got := r2AuditCounts(t, f, "evidence_conflict"); got != eventsBefore {
		t.Fatalf("evidence_conflict events after replays = %d, want %d", got, eventsBefore)
	}
	if got := r2AuditCounts(t, f, ""); got != resBefore {
		t.Fatalf("admin audit events after replays = %d, want %d", got, resBefore)
	}
}

func r2AuditCounts(t *testing.T, f *s11Fixture, reason string) int {
	t.Helper()
	recs, err := delegationadminaudit.Inspect(filepath.Join(f.dir, "state", "delegation-admin-audit"),
		filepath.Join(f.dir, "protected", "delegation-admin-audit.head"), f.key)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range recs {
		if reason == "" {
			n++
		} else if r.Event.Kind == "integrity_failure" && r.Event.Reason == reason {
			n++
		}
	}
	return n
}

func TestR2ResolutionSurvivesRestartAndActualPurgeWithRealRows(t *testing.T) {
	f := newS11Fixture(t)
	base := f.now
	rid, msgID := ids.UUIDv7(), ids.UUIDv7()
	deadline, credNotAfter := base.Add(time.Hour), base.Add(2*time.Hour)
	if _, err := f.mgr.StartNew(f.bindings(rid, r1Digest('1')), msgID, deadline); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.RecordQueued(rid, 1, ids.UUIDv7(), r1Digest('2'), credNotAfter); err != nil {
		t.Fatal(err)
	}
	row := r2ProtectedRow(t, f, rid, msgID, base.Add(-time.Minute), deadline, credNotAfter)
	rej := r2ReceiptRaw(t, f.key, msgID, envelope.StageRejected, base.Add(10*time.Millisecond))
	acc := r2ReceiptRaw(t, f.key, msgID, envelope.StageAccepted, base.Add(20*time.Millisecond))
	row.State = envelope.Rejected
	row.Reason = "primary rejection"
	row.Receipts = []json.RawMessage{rej}
	row.ReceiptStages = []string{envelope.StageRejected}
	if err := f.mgr.Outbox().PutOut(row); err != nil {
		t.Fatal(err)
	}
	if _, err := f.mgr.ReconcileRow(msgID); err != nil {
		t.Fatal(err)
	}
	if it, _ := f.mgr.LookupByRequestID(rid); it == nil || it.State != StateRejected {
		t.Fatalf("real row primary rejection = %+v", it)
	}
	if _, err := f.mgr.UpdateProtectedRow(msgID, func(r *store.OutRecord) error {
		r.Evidence = append(r.Evidence, append(json.RawMessage(nil), acc...))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.mgr.ReconcileRow(msgID); err != nil {
		t.Fatal(err)
	}
	if it, _ := f.mgr.LookupByRequestID(rid); it == nil || it.State != StateConflict {
		t.Fatalf("contradictory receipt state = %+v", it)
	}
	if _, err := f.mgr.CloseConflict(rid, "reviewed"); err != nil {
		t.Fatal(err)
	}
	// An abandon resolution with no row remains alongside the real-row one.
	aid := ids.UUIDv7()
	if _, err := f.mgr.StartNew(f.bindings(aid, r1Digest('3')), ids.UUIDv7(), base.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.RecordRequested(aid, 1, "ch", r1Digest('4'), base.Add(-time.Hour), r1Digest('5')); err != nil {
		t.Fatal(err)
	}
	if err := f.mgr.RecordIssuanceUnknown(aid, 1, "crash after requested"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.mgr.Abandon(aid, "abandoned"); err != nil {
		t.Fatal(err)
	}
	dir, key := f.dir, f.key
	_ = f.mgr.Close()
	// Restart from disk with a fresh outbox store, then purge the real row.
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := OpenManager(Options{DataDir: dir, NodeID: "s1", NodeKey: key, Outbox: st,
		Now: func() (time.Time, error) { return f.now, nil }})
	if err != nil {
		t.Fatal(err)
	}
	mgr.Outbox().SetOutboxPurgeGate(mgr.PurgeAllowed)
	if out, err := mgr.ReconcileEvidence(); err != nil || out {
		t.Fatalf("E before purge = out:%v err=%v", out, err)
	}
	if _, ok := st.GetOut(msgID); !ok {
		t.Fatal("real outbox row missing before purge")
	}
	purgeAt := deadline.Add(LateEvidenceRetention + time.Hour)
	res := mgr.Outbox().Purge(purgeAt)
	if res.Outbox != 1 {
		t.Fatalf("purge removed %d rows, want 1 (real protected row)", res.Outbox)
	}
	if _, ok := st.GetOut(msgID); ok {
		t.Fatal("real protected row survived purge")
	}
	_ = mgr.Close()
	// Restart again after the actual purge and verify both resolutions remain.
	st2, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mgr2, err := OpenManager(Options{DataDir: dir, NodeID: "s1", NodeKey: key, Outbox: st2,
		Now: func() (time.Time, error) { return f.now, nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr2.Close()
	cit, err := mgr2.LookupByRequestID(rid)
	if err != nil || cit == nil || cit.State != StateConflictClosed || len(cit.Resolutions) != 1 {
		t.Fatalf("close resolution after restart/purge = %+v err=%v", cit, err)
	}
	ait, err := mgr2.LookupByRequestID(aid)
	if err != nil || ait == nil || ait.State != StateAbandoned || len(ait.Resolutions) != 1 {
		t.Fatalf("abandon resolution after restart/purge = %+v err=%v", ait, err)
	}
	recs, err := delegationadminaudit.Inspect(filepath.Join(dir, "state", "delegation-admin-audit"),
		filepath.Join(dir, "protected", "delegation-admin-audit.head"), key)
	if err != nil {
		t.Fatal(err)
	}
	resolutions := 0
	for _, r := range recs {
		if r.Event.Kind == "send_resolution" {
			resolutions++
		}
	}
	if resolutions != 2 {
		t.Fatalf("send_resolution events = %d, want 2", resolutions)
	}
}

func TestR2DurabilityReopenLostVersusSurvivingReceipt(t *testing.T) {
	for _, tc := range []struct {
		name string
		lost bool
	}{
		{"lost_before_rename", true},
		{"survived_after_rename", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newS11Fixture(t)
			rid, msgID, _, at, acc := r2ExpiredAcceptedSetup(t, f)
			commit := func(r *store.OutRecord) error { return r2AcceptedReceiptCommit(r, acc, at) }
			if tc.lost {
				restore := fsutil.InjectRenameFailures(1000, errors.New("injected outbox rename failure"))
				_, err := f.mgr.UpdateProtectedRow(msgID, commit)
				restore()
				if err == nil {
					t.Fatal("lost receipt write returned nil error")
				}
				if f.mgr.HasUnsynced(msgID) {
					t.Fatal("lost receipt registered an unconfirmed marker")
				}
			} else {
				restore := fsutil.InjectDirSyncFailure(filepath.Join(f.dir, "state", "outbox"),
					errors.New("injected outbox dir sync failure"))
				cleared, err := f.mgr.UpdateProtectedRow(msgID, commit)
				restore()
				if err != nil || cleared || !f.mgr.HasUnsynced(msgID) {
					t.Fatalf("surviving receipt write = cleared:%v err:%v marker:%v", cleared, err, f.mgr.HasUnsynced(msgID))
				}
			}
			dir, key := f.dir, f.key
			_ = f.mgr.Close()
			st, err := store.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			mgr, err := OpenManager(Options{DataDir: dir, NodeID: "s1", NodeKey: key, Outbox: st,
				Now: func() (time.Time, error) { return f.now, nil }})
			if err != nil {
				t.Fatal(err)
			}
			defer mgr.Close()
			row, ok := st.GetOut(msgID)
			if !ok {
				t.Fatal("row missing after reopen")
			}
			if tc.lost {
				if row.State != envelope.Expired || len(row.Receipts) != 0 || len(row.Evidence) != 0 {
					t.Fatalf("lost receipt reopened row = %s receipts=%d evidence=%d", row.State, len(row.Receipts), len(row.Evidence))
				}
				if err := mgr.EnsureDurability(); err != nil {
					t.Fatal(err)
				}
				if _, err := mgr.Reconcile(); err != nil {
					t.Fatal(err)
				}
				if it, _ := mgr.LookupByRequestID(rid); it == nil || it.State != StateAdmissionUnresolved {
					t.Fatalf("lost receipt intent after recovery = %+v, want admission_unresolved", it)
				}
				return
			}
			if row.State != envelope.Accepted || len(row.Receipts) != 1 {
				t.Fatalf("survived receipt reopened row = %s receipts=%d", row.State, len(row.Receipts))
			}
			restore := fsutil.InjectDirSyncFailure(filepath.Join(dir, "state", "outbox"),
				errors.New("injected confirmation failure"))
			derr := mgr.EnsureDurability()
			restore()
			if !errors.Is(derr, ErrStorageIntegrityFailure) {
				t.Fatalf("EnsureDurability with failed confirmation = %v, want storage_integrity_failure", derr)
			}
			if it, _ := mgr.LookupByRequestID(rid); it == nil || it.State != StateAdmissionUnresolved {
				t.Fatalf("failed durability confirmation consumed receipt: %+v", it)
			}
			if err := mgr.EnsureDurability(); err != nil {
				t.Fatal(err)
			}
			if _, err := mgr.Reconcile(); err != nil {
				t.Fatal(err)
			}
			if it, _ := mgr.LookupByRequestID(rid); it == nil || it.State != StateAccepted {
				t.Fatalf("survived receipt intent after confirmation = %+v, want accepted", it)
			}
		})
	}
}

func TestR2ForcedInterleavingsUnsyncedWrites(t *testing.T) {
	t.Run("concurrent_E_during_unconfirmed_write", func(t *testing.T) {
		f := newS11Fixture(t)
		rid, msgID, _, at, acc := r2ExpiredAcceptedSetup(t, f)
		var notifications atomic.Int32
		f.mgr.SetOnDurable(func(id string) {
			notifications.Add(1)
			if _, err := f.mgr.ReconcileRow(id); err != nil {
				t.Errorf("reconcile after durable retry: %v", err)
			}
		})
		restore := fsutil.InjectDirSyncFailure(filepath.Join(f.dir, "state", "outbox"),
			errors.New("injected unconfirmed write"))
		entered := make(chan struct{})
		release := make(chan struct{})
		writeDone := make(chan error, 1)
		go func() {
			_, err := f.mgr.UpdateProtectedRow(msgID, func(r *store.OutRecord) error {
				close(entered)
				<-release
				return r2AcceptedReceiptCommit(r, acc, at)
			})
			writeDone <- err
		}()
		<-entered
		// The writer holds the row lock inside its mutation and has not yet
		// registered its unconfirmed marker. E must reach the contended row
		// lock and wait until the writer releases it.
		eWaiting := make(chan string, 1)
		f.mgr.setTestRowWait(func(id string) {
			select {
			case eWaiting <- id:
			default:
			}
		})
		defer f.mgr.setTestRowWait(nil)
		type eResult struct {
			outstanding bool
			err         error
		}
		eDone := make(chan eResult, 1)
		go func() {
			out, err := f.mgr.ReconcileEvidence()
			eDone <- eResult{out, err}
		}()
		if id := <-eWaiting; id != msgID {
			restore()
			t.Fatalf("E waited on row lock %q, want %q", id, msgID)
		}
		// E is committed to wait while the writer still holds the lock.
		select {
		case r := <-eDone:
			restore()
			t.Fatalf("E completed before unconfirmed writer released the lock: %+v", r)
		case err := <-writeDone:
			restore()
			t.Fatalf("writer completed before test released it: %v", err)
		default:
		}
		close(release)
		if err := <-writeDone; err != nil {
			restore()
			t.Fatalf("unconfirmed write = %v", err)
		}
		er := <-eDone
		if er.err != nil || !er.outstanding {
			restore()
			t.Fatalf("concurrent E during unconfirmed write = outstanding:%v err:%v", er.outstanding, er.err)
		}
		if !f.mgr.HasUnsynced(msgID) {
			restore()
			t.Fatal("unconfirmed write marker missing")
		}
		if it, _ := f.mgr.LookupByRequestID(rid); it == nil || it.State != StateAdmissionUnresolved {
			restore()
			t.Fatalf("E consumed unconfirmed receipt: %+v", it)
		}
		restore()
		cleared, err := f.mgr.RetryUnsynced()
		if err != nil || !cleared || f.mgr.HasUnsynced(msgID) {
			t.Fatalf("RetryUnsynced after confirmation = cleared:%v err:%v marker:%v", cleared, err, f.mgr.HasUnsynced(msgID))
		}
		if notifications.Load() != 1 {
			t.Fatalf("durable notifications = %d, want 1", notifications.Load())
		}
		if it, _ := f.mgr.LookupByRequestID(rid); it == nil || it.State != StateAccepted {
			t.Fatalf("intent after confirmed retry = %+v, want accepted", it)
		}
		if out, err := f.mgr.ReconcileEvidence(); err != nil || out {
			t.Fatalf("E after confirmed retry = outstanding:%v err:%v", out, err)
		}
	})

	t.Run("stale_retry_after_newer_successful_write", func(t *testing.T) {
		f := newS11Fixture(t)
		rid, msgID, _, at, acc := r2ExpiredAcceptedSetup(t, f)
		var notifications atomic.Int32
		f.mgr.SetOnDurable(func(id string) {
			notifications.Add(1)
			if _, err := f.mgr.ReconcileRow(id); err != nil {
				t.Errorf("reconcile after newer write: %v", err)
			}
		})
		restore := fsutil.InjectDirSyncFailure(filepath.Join(f.dir, "state", "outbox"),
			errors.New("injected unconfirmed write"))
		if cleared, err := f.mgr.UpdateProtectedRow(msgID, func(r *store.OutRecord) error {
			return r2AcceptedReceiptCommit(r, acc, at)
		}); err != nil || cleared || !f.mgr.HasUnsynced(msgID) {
			restore()
			t.Fatalf("failed write = cleared:%v err:%v marker:%v", cleared, err, f.mgr.HasUnsynced(msgID))
		}
		restore()
		f.mgr.evidenceMu.Lock()
		if len(f.mgr.unsynced[msgID]) != 1 {
			f.mgr.evidenceMu.Unlock()
			t.Fatal("failed write did not leave exactly one marker")
		}
		oldGen := f.mgr.unsynced[msgID][0].Gen
		f.mgr.evidenceMu.Unlock()
		captured := make(chan []uint64, 1)
		releaseRetry := make(chan struct{})
		f.mgr.setTestRetryCaptured(func(id string, gens []uint64) {
			if id != msgID {
				return
			}
			captured <- append([]uint64(nil), gens...)
			<-releaseRetry
		})
		defer f.mgr.setTestRetryCaptured(nil)
		type writeResult struct {
			cleared bool
			err     error
		}
		staleDone := make(chan writeResult, 1)
		go func() {
			cleared, err := f.mgr.RetryUnsynced()
			staleDone <- writeResult{cleared, err}
		}()
		// The stale retry has snapshotted the failed generation and is now
		// blocked before acquiring the row lock.
		gens := <-captured
		if len(gens) != 1 || gens[0] != oldGen {
			t.Fatalf("stale retry captured generations %v, want [%d]", gens, oldGen)
		}
		// While it is blocked before the row lock, a newer successful full-row
		// write clears the old marker.
		clearedNew, errNew := f.mgr.UpdateProtectedRow(msgID, func(r *store.OutRecord) error {
			r.Reason = "newer successful write"
			return nil
		})
		if errNew != nil || !clearedNew {
			t.Fatalf("newer successful write = cleared:%v err:%v", clearedNew, errNew)
		}
		if f.mgr.HasUnsynced(msgID) {
			t.Fatal("marker remained after newer successful write")
		}
		if notifications.Load() != 1 {
			t.Fatalf("durable notifications after newer write = %d, want 1", notifications.Load())
		}
		// A newer unconfirmed write creates a newer marker while the stale
		// retry is still blocked before the row lock.
		restore = fsutil.InjectDirSyncFailure(filepath.Join(f.dir, "state", "outbox"),
			errors.New("injected newer unconfirmed write"))
		clearedNewer, errNewer := f.mgr.UpdateProtectedRow(msgID, func(r *store.OutRecord) error {
			r.Evidence = append(r.Evidence, json.RawMessage(`{"v":1,"note":"newer marker"}`))
			return nil
		})
		restore()
		if errNewer != nil || clearedNewer || !f.mgr.HasUnsynced(msgID) {
			t.Fatalf("newer failed write = cleared:%v err:%v marker:%v", clearedNewer, errNewer, f.mgr.HasUnsynced(msgID))
		}
		f.mgr.evidenceMu.Lock()
		if len(f.mgr.unsynced[msgID]) != 1 {
			f.mgr.evidenceMu.Unlock()
			t.Fatal("newer failed write did not leave exactly one marker")
		}
		newGen := f.mgr.unsynced[msgID][0].Gen
		f.mgr.evidenceMu.Unlock()
		if newGen == oldGen {
			t.Fatalf("newer marker generation = %d, want a new generation after %d", newGen, oldGen)
		}
		select {
		case r := <-staleDone:
			t.Fatalf("stale retry completed before newer writes finished: %+v", r)
		default:
		}
		close(releaseRetry)
		sr := <-staleDone
		if sr.err != nil || sr.cleared {
			t.Fatalf("stale retry = cleared:%v err:%v, want no clear", sr.cleared, sr.err)
		}
		if !f.mgr.HasUnsynced(msgID) {
			t.Fatal("stale retry cleared the newer marker")
		}
		f.mgr.evidenceMu.Lock()
		remaining := append([]unsyncedMarker(nil), f.mgr.unsynced[msgID]...)
		f.mgr.evidenceMu.Unlock()
		if len(remaining) != 1 || remaining[0].Gen != newGen {
			t.Fatalf("marker after stale retry = %+v, want generation %d", remaining, newGen)
		}
		if notifications.Load() != 1 {
			t.Fatalf("stale retry notified durable = %d, want 1", notifications.Load())
		}
		if it, _ := f.mgr.LookupByRequestID(rid); it == nil || it.State != StateAccepted {
			t.Fatalf("intent after newer successful write = %+v, want accepted", it)
		}
		// A fresh retry can still clear the newer marker.
		if cleared, err := f.mgr.RetryUnsynced(); err != nil || !cleared || f.mgr.HasUnsynced(msgID) {
			t.Fatalf("fresh retry = cleared:%v err:%v marker:%v", cleared, err, f.mgr.HasUnsynced(msgID))
		}
		if notifications.Load() != 2 {
			t.Fatalf("durable notifications after fresh retry = %d, want 2", notifications.Load())
		}

		// An older retry generation never clears a newer marker.
		other := ids.UUIDv7()
		f.mgr.evidenceMu.Lock()
		f.mgr.gen++
		oldGen = f.mgr.gen
		f.mgr.gen++
		newGen = f.mgr.gen
		f.mgr.unsynced[other] = []unsyncedMarker{{Gen: oldGen, Seq: 1}, {Gen: newGen, Seq: 4}}
		f.mgr.evidenceMu.Unlock()
		f.mgr.evidenceMu.Lock()
		removedOld := f.mgr.removeMarkerGenLocked(other, oldGen)
		remainingOther := append([]unsyncedMarker(nil), f.mgr.unsynced[other]...)
		f.mgr.evidenceMu.Unlock()
		if !removedOld || len(remainingOther) != 1 || remainingOther[0].Gen != newGen {
			t.Fatalf("stale generation removal = removed:%v remaining:%+v", removedOld, remainingOther)
		}
	})
}

func TestR2ResolveResolutionSurvivesRestartAndActualPurgeWithRealRow(t *testing.T) {
	f, rid, msgID, signAtt := r2AttestationFixture(t)
	att := signAtt("not_admitted")
	it, err := f.mgr.ResolveAttestation(rid, att, "reviewed")
	if err != nil || it.State != StateResolvedNotAdmitted || len(it.Resolutions) != 1 {
		t.Fatalf("resolve not_admitted = %+v err=%v", it, err)
	}
	dir, key := f.dir, f.key
	rosterBefore, policyBefore := f.mgr.roster, f.mgr.policy
	row, _ := f.mgr.Outbox().GetOut(msgID)
	deadline := row.Deadline
	_ = f.mgr.Close()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := OpenManager(Options{DataDir: dir, NodeID: "s1", NodeKey: key, Outbox: st,
		Now: func() (time.Time, error) { return f.now, nil }})
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetRoster(rosterBefore)
	mgr.policy = policyBefore
	mgr.Outbox().SetOutboxPurgeGate(mgr.PurgeAllowed)
	if out, err := mgr.ReconcileEvidence(); err != nil || out {
		t.Fatalf("E before purge = out:%v err=%v", out, err)
	}
	if _, ok := st.GetOut(msgID); !ok {
		t.Fatal("real expired protected row missing before purge")
	}
	if res := mgr.Outbox().Purge(deadline.Add(LateEvidenceRetention + time.Hour)); res.Outbox != 1 {
		t.Fatalf("purge removed %d rows, want 1", res.Outbox)
	}
	if _, ok := st.GetOut(msgID); ok {
		t.Fatal("real expired protected row survived purge")
	}
	_ = mgr.Close()
	st2, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mgr2, err := OpenManager(Options{DataDir: dir, NodeID: "s1", NodeKey: key, Outbox: st2,
		Now: func() (time.Time, error) { return f.now, nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr2.Close()
	got, err := mgr2.LookupByRequestID(rid)
	if err != nil || got == nil || got.State != StateResolvedNotAdmitted || len(got.Resolutions) != 1 {
		t.Fatalf("resolve resolution after restart/purge = %+v err=%v", got, err)
	}
}
