package daemon

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationintents"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

func r2DaemonReceipt(t *testing.T, key ed25519.PrivateKey, msgID, stage string, at time.Time) json.RawMessage {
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

func r2DaemonProtectedEnvelope(t *testing.T, key ed25519.PrivateKey, rid, msgID string, created, deadline time.Time) json.RawMessage {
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

func TestSlice11R2LateSignedQueuedReceiptsAllTerminalStages(t *testing.T) {
	f := newProtectedHandlerFixture(t)
	stages := []struct {
		name   string
		stage  string
		answer string
		state  string
	}{
		{"accepted", envelope.StageAccepted, store.AnswerAccepted, delegationintents.StateAccepted},
		{"rejected", envelope.StageRejected, store.AnswerRejected, delegationintents.StateRejected},
		{"undeliverable", envelope.StageUndeliverable, store.AnswerUndeliverable, delegationintents.StateUndeliverable},
	}
	for _, tc := range stages {
		t.Run(tc.name, func(t *testing.T) {
			rid := ids.UUIDv7()
			sent := f.send(f.agentToken, rid, "late "+tc.name+" material", 30)
			if sent.Code != 200 || sent.Resp.State != delegationintents.StateQueued {
				t.Fatalf("send = %d %s", sent.Code, sent.Body)
			}
			f.markAttempt(sent.Resp.MsgID)
			row := f.row(sent.Resp.MsgID)
			for i, at := range []time.Time{row.Deadline, row.Deadline.Add(time.Second)} {
				detail := ""
				if tc.stage != envelope.StageAccepted {
					detail = "late-signed"
				}
				raw := f.makeStageReceipt(row, tc.stage, at, detail)
				f.answer(row.MsgID, tc.answer, raw)
				got := f.row(row.MsgID)
				if got.State != envelope.Queued || len(got.Receipts) != 0 || len(got.Evidence) != 0 {
					t.Fatalf("%s timestamp %d (at=%s) changed queued row: state=%s receipts=%d evidence=%d",
						tc.name, i, at.Format(time.RFC3339Nano), got.State, len(got.Receipts), len(got.Evidence))
				}
				if it := f.intent(rid); it.State != delegationintents.StateQueued {
					t.Fatalf("%s late receipt changed intent to %s", tc.name, it.State)
				}
			}
			// A receipt signed before the deadline still resolves the row.
			created, err := ids.Parse(row.CreatedAt)
			if err != nil {
				t.Fatal(err)
			}
			detail := ""
			if tc.stage != envelope.StageAccepted {
				detail = "valid before deadline"
			}
			valid := f.makeStageReceipt(row, tc.stage, created.Add(10*time.Millisecond), detail)
			f.answer(row.MsgID, tc.answer, valid)
			if it := f.intent(rid); it.State != tc.state {
				t.Fatalf("valid %s receipt intent = %s, want %s", tc.name, it.State, tc.state)
			}
		})
	}
}

func TestSlice11R2ResolvedNotAdmittedExpiredRowAcceptedConflictLive(t *testing.T) {
	f := newProtectedHandlerFixtureLife(t, 1)
	rid := ids.UUIDv7()
	sent := f.send(f.agentToken, rid, "resolved expired material", 30)
	if sent.Code != 200 || sent.Resp.State != delegationintents.StateQueued {
		t.Fatalf("send = %d %s", sent.Code, sent.Body)
	}
	f.markAttempt(sent.Resp.MsgID)
	var row *store.OutRecord
	waitUntil := time.Now().Add(5 * time.Second)
	for {
		f.s.expireProtected(time.Now().UTC())
		if st, resp, _ := f.status(f.agentToken, rid, ""); st == 200 &&
			resp.State == delegationintents.StateAdmissionUnresolved {
			row = f.row(sent.Resp.MsgID)
			break
		}
		if time.Now().After(waitUntil) {
			t.Fatal("row did not reach admission_unresolved")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if row.State != envelope.Expired {
		t.Fatalf("row state = %s, want EXPIRED", row.State)
	}
	it := f.intent(rid)
	credNA, err := ids.Parse(it.CredentialNotAfter)
	if err != nil {
		t.Fatal(err)
	}
	for time.Now().UTC().Before(credNA.Add(100 * time.Millisecond)) {
		time.Sleep(10 * time.Millisecond)
	}
	if _, _, err := f.s.delegationIntents.AttestRequest(rid); err != nil {
		t.Fatalf("AttestRequest: %v", err)
	}
	att := f.signAdmission(rid, "not_admitted", time.Now().UTC().Add(5*time.Millisecond), 10)
	if _, err := f.s.delegationIntents.ResolveAttestation(rid, att, "reviewed"); err != nil {
		t.Fatalf("ResolveAttestation not_admitted: %v", err)
	}
	if it := f.intent(rid); it.State != delegationintents.StateResolvedNotAdmitted {
		t.Fatalf("resolved state = %s, want resolved_not_admitted", it.State)
	}
	if got := f.row(sent.Resp.MsgID); got.State != envelope.Expired {
		t.Fatalf("resolution changed expired row to %s", got.State)
	}
	created, err := ids.Parse(row.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	acc := f.makeStageReceipt(row, envelope.StageAccepted, created.Add(15*time.Millisecond), "")
	f.answer(row.MsgID, store.AnswerAccepted, acc)
	got := f.row(sent.Resp.MsgID)
	if got.State != envelope.Accepted || len(got.Receipts) != 1 {
		t.Fatalf("live accepted receipt on expired row = %s receipts=%d", got.State, len(got.Receipts))
	}
	if it := f.intent(rid); it.State != delegationintents.StateConflict || len(it.ConflictDigests) != 1 {
		t.Fatalf("accepted receipt after resolved_not_admitted = %s conflicts=%d", it.State, len(it.ConflictDigests))
	}
	recs, err := delegationadminaudit.Inspect(filepath.Join(f.s.dataDir, "state", "delegation-admin-audit"),
		filepath.Join(f.s.dataDir, "protected", "delegation-admin-audit.head"), f.s.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	events := 0
	for _, r := range recs {
		if r.Event.Kind == "integrity_failure" && r.Event.Reason == "evidence_conflict" {
			events++
		}
	}
	if events != 1 {
		t.Fatalf("integrity_failure events = %d, want 1", events)
	}
}

func TestSlice11R2StartupQueuedConflictPublishesBeforeEndpointsOpen(t *testing.T) {
	n := newProvisioningNode(t, "n1")
	n.provision(t, delegationprovisioning.RoleSender)
	n.activateSender(t)
	n.cfg.DelegationPolicyEnabled = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	n.cfg.APIAddr = ln.Addr().String()
	if _, err := fsutil.WriteJSONAtomic(filepath.Join(n.dir, "config.json"), n.cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	rid, msgID := ids.UUIDv7(), ids.UUIDv7()
	now := time.Now().UTC()
	deadline := now.Add(time.Hour)
	b := delegationintents.Bindings{
		RequestID: rid, ActionDigest: "sha256:" + strings.Repeat("ab", 32),
		Domain: "example.test", RuleID: "rule-send", Issuer: "hub1",
		SubjectNode: "n1", SubjectAgent: "rep-n1", RepresentedAgent: "rep-n1",
		AudienceNode: "peer1", DestinationAgent: "dest-peer1", Operation: "send.text",
		MessageKind: "msg.text", Peer: "peer1", FromAgent: "rep-n1", ToAgent: "dest-peer1",
		LogicalDigest: "sha256:" + strings.Repeat("cd", 32), MaxLifetimeSeconds: 60,
	}
	mgr, err := delegationintents.OpenManager(delegationintents.Options{
		DataDir: n.dir, NodeID: n.cfg.NodeID, NodeKey: n.keys.Sign,
		Now: func() (time.Time, error) { return now, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.StartNew(b, msgID, deadline); err != nil {
		_ = mgr.Close()
		t.Fatal(err)
	}
	if err := mgr.RecordQueued(rid, 1, ids.UUIDv7(), "sha256:"+strings.Repeat("34", 32), deadline); err != nil {
		_ = mgr.Close()
		t.Fatal(err)
	}
	rej := r2DaemonReceipt(t, n.keys.Sign, msgID, envelope.StageRejected, now.Add(10*time.Millisecond))
	acc := r2DaemonReceipt(t, n.keys.Sign, msgID, envelope.StageAccepted, now.Add(20*time.Millisecond))
	row := &store.OutRecord{
		MsgID: msgID, Peer: "peer1", Kind: envelope.KindProtected,
		FromAgent: "rep-n1", ToAgent: "dest-peer1", IdempotencyKey: rid,
		CreatedAt: ids.Format(now.Add(-time.Minute)), Deadline: deadline,
		State: envelope.Rejected, Receipts: []json.RawMessage{rej}, Evidence: []json.RawMessage{acc},
		Protected: &store.ProtectedBinding{
			Domain: "example.test", RuleID: "rule-send", Issuer: "hub1",
			SubjectAgent: "rep-n1", Operation: "send.text", MessageKind: "msg.text",
			ActionDigest: b.ActionDigest, CredentialID: ids.UUIDv7(),
			CredentialDigest: "sha256:" + strings.Repeat("34", 32), PolicySeq: 1,
			CredentialExpiry: deadline,
		},
		Envelope: r2DaemonProtectedEnvelope(t, n.keys.Sign, rid, msgID, now.Add(-time.Minute), deadline),
	}
	st, err := store.Open(n.dir)
	if err != nil {
		_ = mgr.Close()
		t.Fatal(err)
	}
	if err := st.PutOut(row); err != nil {
		_ = mgr.Close()
		t.Fatal(err)
	}
	if err := mgr.Close(); err != nil {
		t.Fatal(err)
	}
	// The occupied API address makes the daemon stop at listener bind after
	// ordered recovery; the conflict event must already be published.
	err = Run(context.Background(), n.dir, "test", io.Discard)
	if err == nil || !strings.Contains(err.Error(), "local API") {
		t.Fatalf("daemon Run with occupied API address = %v, want local API bind failure", err)
	}
	if _, serr := os.Stat(ReadyPath(n.dir)); serr == nil {
		t.Fatal("daemon published readiness despite bind failure")
	}
	recs, err := delegationadminaudit.Inspect(filepath.Join(n.dir, "state", "delegation-admin-audit"),
		filepath.Join(n.dir, "protected", "delegation-admin-audit.head"), n.keys.Sign)
	if err != nil {
		t.Fatal(err)
	}
	events := 0
	for _, r := range recs {
		if r.Event.Kind == "integrity_failure" && r.Event.Reason == "evidence_conflict" {
			events++
		}
	}
	if events != 1 {
		t.Fatalf("conflict events before endpoints open = %d, want 1", events)
	}
	inspect, err := delegationintents.OpenManager(delegationintents.Options{
		DataDir: n.dir, NodeID: n.cfg.NodeID, NodeKey: n.keys.Sign,
		Now: func() (time.Time, error) { return now, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inspect.Close()
	it, err := inspect.LookupByRequestID(rid)
	if err != nil || it == nil || it.State != delegationintents.StateConflict || len(it.ConflictDigests) != 1 {
		t.Fatalf("startup intent = %+v err=%v, want conflict", it, err)
	}
}
