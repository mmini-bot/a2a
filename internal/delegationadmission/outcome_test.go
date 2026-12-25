package delegationadmission

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/ids"
)

func outcomeFor(r Record, decision, reason, stage string) Outcome {
	e := *r.Audit
	e.EventID = ids.UUIDv7()
	e.EventTime = r.AdmittedAt
	e.Decision = decision
	e.Reason = reason
	e.VerificationStage = stage
	return Outcome{
		Domain: r.Domain, OriginNode: r.OriginNode, ReceiverNode: r.ReceiverNode,
		RequestID: r.RequestID, MsgID: r.MsgID, ActionDigest: r.ActionDigest, EnvelopeDigest: r.EnvelopeDigest,
		Decision: decision, Reason: reason, At: r.AdmittedAt, Audit: &e,
	}
}

func rejectionOutcomeFor(r Rejection, decision, reason, stage string) Outcome {
	e := *r.Audit
	e.EventID = ids.UUIDv7()
	e.EventTime = r.At
	e.Decision = decision
	e.Reason = reason
	e.VerificationStage = stage
	return Outcome{
		Domain: r.Domain, OriginNode: r.OriginNode, ReceiverNode: r.ReceiverNode,
		RequestID: r.RequestID, MsgID: r.MsgID, ActionDigest: r.ActionDigest, EnvelopeDigest: r.EnvelopeDigest,
		Decision: decision, Reason: reason, At: r.At, Audit: &e,
	}
}

func recordOutcomeNew(t *testing.T, s *Store, o *Outcome, seq uint64) *Outcome {
	t.Helper()
	got, created, err := s.RecordOutcome(*o, time.Time{})
	o.Seq = seq
	if err != nil || !created || !reflect.DeepEqual(got, o) {
		t.Fatalf("RecordOutcome = %+v, %v, %v", got, created, err)
	}
	got.Reason = "mutated"
	got.Audit.Reason = "changed"
	return got
}

func checkOutcome(t *testing.T, s *Store, o Outcome) {
	t.Helper()
	got, ok, err := s.LookupOutcome(o.Audit.EventID)
	if err != nil || !ok || !reflect.DeepEqual(got, &o) {
		t.Fatalf("LookupOutcome = %+v, %v, %v", got, ok, err)
	}
	got.At = "changed"
	got.Audit.EventID = "changed"
}

func checkOutcomeEvidence(t *testing.T, s *Store, dir string, o Outcome, auditSeq uint64) {
	t.Helper()
	line := readBytes(t, s.outcomes.file.Name())
	decoded, err := decodeOutcome(line)
	if err != nil || !reflect.DeepEqual(decoded, o) || bytes.Count(line, []byte{'\n'}) != 1 {
		t.Fatal(decoded, err)
	}
	want, err := o.Audit.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if got, ok, err := s.audit.LookupDigest(o.Audit.EventID); err != nil || !ok || got != want {
		t.Fatal(got, ok, err)
	}
	if h, ok, err := s.audit.Head(); err != nil || !ok || h.Seq != auditSeq || h.Event != *o.Audit {
		t.Fatal(h, ok, err)
	}
	checkOutcomeCheckpoint(t, dir, o.Seq)
}

func TestOutcomeValidation(t *testing.T) {
	s := createTestStore(t, privateTempDir(t))
	base := outcomeFor(sampleRecord(), "retry", "retry_requested", "freshness")
	if err := base.validate(); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	base.Seq = 1
	const upper = "AAAAAAAA-aaaa-7aaa-8aaa-aaaaaaaaaaaa"
	const wrong = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	for name, change := range map[string]func(*Outcome){
		"nil audit":        func(r *Outcome) { r.Audit = nil },
		"invalid event":    func(r *Outcome) { r.Audit.EventID = "bad" },
		"decision":         func(r *Outcome) { r.Decision = "admission" },
		"audit decision":   func(r *Outcome) { r.Audit.Decision = "denial" },
		"audit receiver":   func(r *Outcome) { r.Audit.ReceiverNode = "node-d" },
		"audit origin":     func(r *Outcome) { r.Audit.AuthenticatedNode = "node-d" },
		"audit request":    func(r *Outcome) { r.Audit.RequestID = ids.UUIDv7() },
		"audit message":    func(r *Outcome) { r.Audit.MsgID = ids.UUIDv7() },
		"audit action":     func(r *Outcome) { r.Audit.ActionDigest = "sha256:" + strings.Repeat("f", 64) },
		"audit reason":     func(r *Outcome) { r.Audit.Reason = "other" },
		"audit time":       func(r *Outcome) { r.Audit.EventTime = "2026-12-21T10:00:00.000Z" },
		"space":            func(r *Outcome) { r.Domain = "a b" },
		"control":          func(r *Outcome) { r.Domain = "a\x00b" },
		"origin":           func(r *Outcome) { r.OriginNode = "bad@" },
		"receiver":         func(r *Outcome) { r.ReceiverNode = "" },
		"request case":     func(r *Outcome) { r.RequestID = upper },
		"message case":     func(r *Outcome) { r.MsgID = upper },
		"request version":  func(r *Outcome) { r.RequestID = wrong },
		"message version":  func(r *Outcome) { r.MsgID = wrong },
		"equal":            func(r *Outcome) { r.RequestID = r.MsgID },
		"action":           func(r *Outcome) { r.ActionDigest = r.ActionDigest[:70] },
		"envelope":         func(r *Outcome) { r.EnvelopeDigest = "sha256:" + strings.Repeat("A", 64) },
		"empty":            func(r *Outcome) { r.Reason = "" },
		"chars":            func(r *Outcome) { r.Reason = "a-b" },
		"length":           func(r *Outcome) { r.Reason = strings.Repeat("a", 65) },
		"case":             func(r *Outcome) { r.Reason = "Retry" },
		"time":             func(r *Outcome) { r.At = "bad" },
		"seconds":          func(r *Outcome) { r.At = "2026-12-20T10:00:00Z" },
		"offset":           func(r *Outcome) { r.At = "2026-12-20T10:00:00.000+00:00" },
		"recovery missing": func(r *Outcome) { r.Decision, r.Audit.Decision = "recovery", "recovery" },
		"redelivery miss":  func(r *Outcome) { r.Decision, r.Audit.Decision = "redelivery", "redelivery" },
	} {
		t.Run(name, func(t *testing.T) {
			r := base.clone()
			change(r)
			if _, created, err := s.RecordOutcome(*r, time.Time{}); created || !errors.Is(err, ErrInvalid) {
				t.Fatal(created, err)
			}
		})
	}
	if len(readBytes(t, s.outcomes.file.Name())) != 0 {
		t.Fatal("invalid outcome was written")
	}
}

func TestRetryOutcome(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	o := outcomeFor(sampleRecord(), "retry", "authority_unavailable", "freshness")
	recordOutcomeNew(t, s, &o, 1)
	o.Seq = 1
	checkOutcome(t, s, o)
	checkOutcomeEvidence(t, s, dir, o, 1)
	retry := o.clone()
	retry.Seq = 0
	retry.At = "2026-12-21T10:00:00.000Z"
	if got, created, err := s.RecordOutcome(*retry, time.Time{}); err != nil || created || !reflect.DeepEqual(got, &o) {
		t.Fatal(got, created, err)
	}
	changed := o.clone()
	changed.Audit.VerificationStage = "replay"
	if got, created, err := s.RecordOutcome(*changed, time.Time{}); got != nil || created || !errors.Is(err, ErrRequestConflict) {
		t.Fatal(got, created, err)
	}
	next := outcomeFor(sampleRecord(), "retry", "authority_unavailable", "freshness")
	recordOutcomeNew(t, s, &next, 2)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTestStore(t, dir)
	checkOutcome(t, s, o)
	checkOutcome(t, s, next)
	checkOutcomeCheckpoint(t, dir, 2)
}

func TestRetryThenAdmission(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	r := sampleRecord()
	o := outcomeFor(r, "retry", "authority_unavailable", "freshness")
	recordOutcomeNew(t, s, &o, 1)
	admitted := admitNew(t, s, r, 1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTestStore(t, dir)
	checkLookup(t, s, *admitted)
	checkOutcomeCheckpoint(t, dir, 1)
	checkCheckpoint(t, dir, 1)
}

func TestRedeliveryOutcome(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	r := sampleRecord()
	before := outcomeFor(r, "redelivery", "exact_redelivery", "redelivery")
	if got, created, err := s.RecordOutcome(before, time.Time{}); got != nil || created || !errors.Is(err, ErrInvalid) {
		t.Fatal(got, created, err)
	}
	admitted := admitNew(t, s, r, 1)
	o := outcomeFor(r, "redelivery", "exact_redelivery", "redelivery")
	recordOutcomeNew(t, s, &o, 1)
	o.Seq = 1
	checkOutcomeEvidence(t, s, dir, o, 2)
	checkCheckpoint(t, dir, 1)

	for name, change := range map[string]func(*Outcome){
		"envelope": func(o *Outcome) { o.EnvelopeDigest = "sha256:" + strings.Repeat("e", 64) },
		"message":  func(o *Outcome) { o.MsgID = ids.UUIDv7() },
		"action":   func(o *Outcome) { o.ActionDigest = "sha256:" + strings.Repeat("e", 64) },
		"receiver": func(o *Outcome) { o.ReceiverNode = "node-d"; o.Audit.ReceiverNode = "node-d" },
		"origin":   func(o *Outcome) { o.OriginNode = "node-d"; o.Audit.AuthenticatedNode = "node-d" },
		"identity": func(o *Outcome) { o.Audit.RuleID = "other" },
		"domain":   func(o *Outcome) { o.Domain = "other.test"; o.Audit.RuleID = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			b := *o.clone()
			b.Audit.EventID = ids.UUIDv7()
			change(&b)
			if got, created, err := s.RecordOutcome(b, time.Time{}); got != nil || created || !errors.Is(err, ErrInvalid) {
				t.Fatal(got, created, err)
			}
		})
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTestStore(t, dir)
	checkOutcome(t, s, o)
	checkLookup(t, s, *admitted)
}

func TestRecoveryOutcome(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	r := sampleRecord()
	admitNew(t, s, r, 1)
	rec := outcomeFor(r, "recovery", "historical_recovery", "receipt")
	recordOutcomeNew(t, s, &rec, 1)
	rec.Seq = 1
	checkOutcomeEvidence(t, s, dir, rec, 2)

	rej := rejectionFor(sampleRecord())
	rejectNew(t, s, rej, 1)
	rec2 := rejectionOutcomeFor(rej, "recovery", "historical_recovery", "proof")
	recordOutcomeNew(t, s, &rec2, 2)
	rec2.Seq = 2
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTestStore(t, dir)
	checkOutcome(t, s, rec)
	checkOutcome(t, s, rec2)
	checkOutcomeCheckpoint(t, dir, 2)
}

func TestOutcomePendingAudit(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	r := sampleRecord()
	admitNew(t, s, r, 1)
	o := outcomeFor(r, "redelivery", "exact_redelivery", "redelivery")
	o.Seq = 1
	failure := errors.New("audit sync failed")
	restore := fsutil.InjectFileSyncFailure(dir+"-audit", failure)
	got, created, err := s.RecordOutcome(o, time.Time{})
	restore()
	if got != nil || created || !errors.Is(err, failure) || len(s.pending) != 1 {
		t.Fatal(got, created, err)
	}
	checkOutcome(t, s, o)
	if _, _, err := s.RecordOutcome(outcomeFor(sampleRecord(), "retry", "authority_unavailable", "freshness"), time.Time{}); !errors.Is(err, os.ErrClosed) {
		t.Fatal(err)
	}
	s.audit = testAudit(t, dir)
	if got, created, err := s.RecordOutcome(o, time.Time{}); err != nil || created || !reflect.DeepEqual(got, &o) {
		t.Fatal(got, created, err)
	}
	checkOutcomeEvidence(t, s, dir, o, 2)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTestStore(t, dir)
	checkOutcome(t, s, o)
}

func TestOutcomeEvidence(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	r := sampleRecord()
	admitNew(t, s, r, 1)
	o := outcomeFor(r, "redelivery", "exact_redelivery", "redelivery")
	recordOutcomeNew(t, s, &o, 1)
	good := readBytes(t, s.outcomes.file.Name())
	cp := readBytes(t, s.outcomes.checkpointPath)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	line := string(good)
	base, audit, ok := strings.Cut(line, `,"audit":`)
	if !ok {
		t.Fatal("missing audit")
	}
	replace := func(v string) string { return strings.Replace(line, `"seq":1`, v, 1) }
	for name, data := range map[string]string{
		"missing audit":    base + "}\n",
		"unknown audit":    base + `,"other":` + audit,
		"duplicate audit":  base + `,"audit":{},"audit":` + audit,
		"case audit":       base + `,"Audit":` + audit,
		"null audit":       base + `,"audit":null}`,
		"invalid audit":    strings.Replace(line, o.Audit.EventID, "bad", 1),
		"nested case":      strings.Replace(line, "event_id", "Event_ID", 1),
		"nested unknown":   strings.Replace(line, `"audit":{`, `"audit":{"other":1,`, 1),
		"binding mismatch": strings.Replace(line, `"decision":"redelivery"`, `"decision":"recovery"`, 1),
		"unknown":          replace(`"seq":1,"extra":1`),
		"duplicate":        replace(`"seq":1,"seq":1`),
		"case":             replace(`"Seq":1`),
		"null":             replace(`"seq":null`),
		"type":             replace(`"seq":"1"`),
		"zero":             replace(`"seq":0`),
		"gap":              replace(`"seq":2`),
		"oversize":         strings.Repeat(" ", 24<<10) + line,
		"trailing":         strings.TrimSpace(line) + "!}\n",
	} {
		t.Run(name, func(t *testing.T) {
			overwrite(t, s.outcomes.file.Name(), []byte(data))
			expectOpenError(t, dir, ErrCorrupt)
			if string(readBytes(t, s.outcomes.file.Name())) != data || !bytes.Equal(readBytes(t, s.outcomes.checkpointPath), cp) {
				t.Fatal("evidence changed")
			}
		})
	}
}

func TestOutcomeBindingOnOpen(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	genesis := readBytes(t, checkpointFile(dir))
	r := sampleRecord()
	admitNew(t, s, r, 1)
	o := outcomeFor(r, "redelivery", "exact_redelivery", "redelivery")
	recordOutcomeNew(t, s, &o, 1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// Removing the referenced admission makes the durable outcome unbound.
	overwrite(t, filepath.Join(dir, "admission.journal"), nil)
	overwrite(t, checkpointFile(dir), genesis)
	expectOpenError(t, dir, ErrCorrupt)
}

func TestOutcomeDuplicateEventID(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	r := sampleRecord()
	admitNew(t, s, r, 1)
	o := outcomeFor(r, "redelivery", "exact_redelivery", "redelivery")
	o.Audit.EventID = r.Audit.EventID
	if got, created, err := s.RecordOutcome(o, time.Time{}); got != nil || created || !errors.Is(err, ErrRequestConflict) {
		t.Fatal(got, created, err)
	}
}

func TestStaleOutcomeWriter(t *testing.T) {
	dir := privateTempDir(t)
	a, b := createTestStore(t, dir), openTestStore(t, dir)
	r := sampleRecord()
	admitNew(t, a, r, 1)
	o := outcomeFor(r, "redelivery", "exact_redelivery", "redelivery")
	recordOutcomeNew(t, a, &o, 1)
	for range 2 {
		if _, _, err := b.LookupOutcome("missing"); err == nil || !strings.Contains(err.Error(), "reopen store") {
			t.Fatal(err)
		}
	}
}

func TestOutcomeAuditConflict(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	r := sampleRecord()
	admitNew(t, s, r, 1)
	o := outcomeFor(r, "redelivery", "exact_redelivery", "redelivery")
	other := *o.Audit
	other.Reason = "other"
	if _, err := s.audit.Append(other); err != nil {
		t.Fatal(err)
	}
	cp := readBytes(t, s.outcomes.checkpointPath)
	if got, created, err := s.RecordOutcome(o, time.Time{}); got != nil || created || !errors.Is(err, delegationaudit.ErrConflict) {
		t.Fatal(got, created, err)
	}
	o.Seq = 1
	checkOutcome(t, s, o)
	if !bytes.Equal(cp, readBytes(t, s.outcomes.checkpointPath)) {
		t.Fatal("conflict advanced checkpoint")
	}
}
