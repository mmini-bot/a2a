package delegationreceiver

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	admission "github.com/mmini-bot/a2a/internal/delegationadmission"
	audit "github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	protection "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

const receiptObject = `{"signed":true}`

func recordInput(t *testing.T, p *Prepared, r FreshnessRequest) RecordRequest {
	t.Helper()
	f, err := VerifyFreshness(p, r)
	expect(t, err, nil)
	return RecordRequest{EnvelopeDigest: hash([]byte("envelope")), Receipt: json.RawMessage(receiptObject),
		AdmittedAt: now.Add(123456789 * time.Nanosecond).In(time.FixedZone("local", 3600)), Freshness: f}
}

func TestBuildAdmissionRecord(t *testing.T) {
	t.Parallel()
	p, r := evidence(t, protection.RequiredFresh)
	req := recordInput(t, p, r)
	ref, err := audit.CredentialReference("lab&test", "issuer", p.Protected.Credential.ID)
	expect(t, err, nil)
	for _, id := range []string{"", ids.UUIDv7()} {
		req.EventID = id
		before, err := json.Marshal([]any{p, req})
		expect(t, err, nil)
		rec, err := BuildAdmissionRecord(p, req)
		expect(t, err, nil)
		after, err := json.Marshal([]any{p, req})
		expect(t, err, nil)
		if string(before) != string(after) {
			t.Fatal("inputs changed")
		}
		if id == "" {
			id = rec.Audit.EventID
		}
		expect(t, ids.ValidateUUIDv7(id), nil)
		want := admission.Record{
			Domain: "lab&test", OriginNode: "origin", ReceiverNode: "receiver", RequestID: request,
			SubjectNode: "origin", Agent: "sender", Destination: "inbox", CredentialID: p.Protected.Credential.ID,
			CredentialIssuer: "issuer", CredentialDigest: p.CredentialDigest, CredentialNotAfter: at(20000),
			ProofID: other, CallerKey: identity.Fingerprint(cp), MsgID: message, From: "origin", IdempotencyKey: request,
			ActionDigest: p.ActionDigest, EnvelopeDigest: req.EnvelopeDigest,
			Heads:   admission.Heads{RosterSeq: 3, RosterDigest: hash(nil), PolicySeq: 1, PolicyDigest: p.PolicyDigest},
			Receipt: json.RawMessage(receiptObject), AdmittedAt: at(123),
			Audit: &audit.Event{
				EventTime: at(123), EventID: id, ReceiverNode: "receiver", AuthenticatedNode: "origin", AuthenticatedCaller: "caller",
				CallerKID: identity.Fingerprint(cp), Issuer: "issuer", IssuerKID: identity.Fingerprint(ip),
				RepresentedAgent: "sender", DestinationAgent: "inbox", Operation: "send.text", MessageKind: "msg.text",
				RequestID: request, MsgID: message, ActionDigest: p.ActionDigest, CredentialReference: ref, RuleID: "one",
				RosterSeq: 3, RosterDigest: hash(nil), PolicySeq: 1, PolicyDigest: p.PolicyDigest, RevocationSequence: 5,
				FreshnessClass: "fresh", Decision: "admission", Reason: "admitted", VerificationStage: "commit",
			}}
		if !reflect.DeepEqual(rec, want) {
			t.Fatalf("got %+v audit %+v, want %+v audit %+v", rec, rec.Audit, want, want.Audit)
		}
		expect(t, rec.Audit.Validate(), nil)
		_, err = rec.Audit.Digest()
		expect(t, err, nil)
		rec.Receipt[0] = '!'
		if string(req.Receipt) != receiptObject {
			t.Fatal("receipt alias")
		}
	}
}

func TestRecordFailures(t *testing.T) {
	t.Parallel()
	p, r := evidence(t, protection.RequiredFresh)
	req := recordInput(t, p, r)
	rejectRecord := func(p *Prepared, bad RecordRequest) {
		t.Helper()
		rec, err := BuildAdmissionRecord(p, bad)
		expect(t, err, ErrRecord)
		if !reflect.DeepEqual(rec, admission.Record{}) {
			t.Fatal(rec)
		}
	}
	for _, digest := range []string{"", req.EnvelopeDigest + "a", "sha256:" + strings.Repeat("A", 64)} {
		bad := req
		bad.EnvelopeDigest = digest
		rejectRecord(p, bad)
	}
	for _, raw := range []string{"", "null", "[]", "{", "{" + strings.Repeat(" ", 64<<10) + "}"} {
		bad := req
		bad.Receipt = json.RawMessage(raw)
		rejectRecord(p, bad)
	}
	for _, when := range []time.Time{{}, time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)} {
		bad := req
		bad.AdmittedAt = when
		rejectRecord(p, bad)
	}
	for _, id := range []string{"bad", strings.ToUpper(other)} {
		bad := req
		bad.EventID = id
		rejectRecord(p, bad)
	}
	bad := req
	bad.Freshness = nil
	rejectRecord(p, bad)
	bad.Freshness = &FreshnessResult{FreshnessClass: "bounded"}
	rejectRecord(p, bad)
	rejectRecord(nil, req)
	for _, clear := range []func(*Prepared){
		func(p *Prepared) { p.Protected = nil }, func(p *Prepared) { p.Rule = nil }, func(p *Prepared) { p.Policy = nil },
		func(p *Prepared) { p.Protected.Credential = nil }, func(p *Prepared) { p.Protected.Action = nil }, func(p *Prepared) { p.Protected.Proof = nil },
	} {
		clone, payload := *p, *p.Protected
		clone.Protected = &payload
		clear(&clone)
		rejectRecord(&clone, req)
		rejectEvidence(t, &clone, r, ErrFreshness)
	}
}

func TestBoundedAdmission(t *testing.T) {
	t.Parallel()
	p, r := subjectEvidence(t, protection.RequiredBounded, "caller")
	rec, err := BuildAdmissionRecord(p, recordInput(t, p, r))
	expect(t, err, nil)
	root, err := filepath.EvalSymlinks(t.TempDir())
	expect(t, err, nil)
	stream, err := audit.Create(filepath.Join(root, "audit"), filepath.Join(root, "audit-checkpoint", "head"), issuer)
	expect(t, err, nil)
	defer stream.Close()
	dir := filepath.Join(root, "journal")
	store, err := admission.CreateWithOptions(dir, filepath.Join(dir, "protected", "checkpoint"), signer, stream,
		admission.WithClock(func() (delegationclock.TrustedTime, error) {
			return delegationclock.NewTrusted(now.Add(time.Second), 0)
		}))
	expect(t, err, nil)
	defer store.Close()
	rec.ProofDeadline = rec.CredentialNotAfter
	stored, created, err := store.Admit(rec, now.Add(time.Second))
	expect(t, err, nil)
	rec.Seq = 1
	if !created || !reflect.DeepEqual(stored, &rec) {
		t.Fatalf("unexpected admission %+v", stored)
	}
}
