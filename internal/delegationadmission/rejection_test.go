package delegationadmission

import (
	"bytes"
	"encoding/json"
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

func rejectionFor(r Record) Rejection {
	rec := Rejection{Domain: r.Domain, OriginNode: r.OriginNode, ReceiverNode: r.ReceiverNode, RequestID: r.RequestID, MsgID: r.MsgID, ActionDigest: r.ActionDigest, EnvelopeDigest: r.EnvelopeDigest, Reason: "policy_denied", At: r.AdmittedAt}
	rec.Audit = denialAudit(rec)
	return rec
}

func denialAudit(r Rejection) *delegationaudit.Event {
	return &delegationaudit.Event{
		EventTime: r.At, EventID: ids.UUIDv7(), ReceiverNode: r.ReceiverNode, AuthenticatedNode: r.OriginNode,
		RequestID: r.RequestID, MsgID: r.MsgID, ActionDigest: r.ActionDigest,
		Decision: "denial", Reason: r.Reason, VerificationStage: "proof",
	}
}

func rejectNew(t *testing.T, s *Store, r Rejection, seq uint64) {
	t.Helper()
	got, created, err := s.Reject(r, time.Time{})
	r.Seq = seq
	if err != nil || !created || !reflect.DeepEqual(got, &r) {
		t.Fatalf("Reject = %+v %v %v", got, created, err)
	}
	got.Reason = "mutated"
	got.Audit.Reason = "changed"
}

func checkRejection(t *testing.T, s *Store, r Rejection) {
	t.Helper()
	got, ok, err := s.LookupRejection(r.Domain, r.OriginNode, r.RequestID)
	if err != nil || !ok || !reflect.DeepEqual(got, &r) {
		t.Fatalf("LookupRejection = %+v %v %v", got, ok, err)
	}
	got.At = "changed"
	got.Audit.EventID = "changed"
}

func TestRejectionValidation(t *testing.T) {
	s := createTestStore(t, privateTempDir(t))
	base := rejectionFor(sampleRecord())
	if !errors.Is(base.validate(), ErrInvalid) {
		t.Fatal("accepted zero sequence")
	}
	base.Seq = 1
	const upper = "AAAAAAAA-aaaa-7aaa-8aaa-aaaaaaaaaaaa"
	const wrong = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	for name, change := range map[string]func(*Rejection){
		"nil audit":       func(r *Rejection) { r.Audit = nil },
		"invalid event":   func(r *Rejection) { r.Audit.EventID = "bad" },
		"decision":        func(r *Rejection) { r.Audit.Decision = "retry" },
		"audit receiver":  func(r *Rejection) { r.Audit.ReceiverNode = "node-d" },
		"audit origin":    func(r *Rejection) { r.Audit.AuthenticatedNode = "node-d" },
		"audit request":   func(r *Rejection) { r.Audit.RequestID = ids.UUIDv7() },
		"audit message":   func(r *Rejection) { r.Audit.MsgID = ids.UUIDv7() },
		"audit action":    func(r *Rejection) { r.Audit.ActionDigest = "sha256:" + strings.Repeat("f", 64) },
		"audit reason":    func(r *Rejection) { r.Audit.Reason = "other" },
		"space":           func(r *Rejection) { r.Domain = "a b" },
		"control":         func(r *Rejection) { r.Domain = "a\x00b" },
		"origin":          func(r *Rejection) { r.OriginNode = "bad@" },
		"receiver":        func(r *Rejection) { r.ReceiverNode = "" },
		"request case":    func(r *Rejection) { r.RequestID = upper },
		"message case":    func(r *Rejection) { r.MsgID = upper },
		"request version": func(r *Rejection) { r.RequestID = wrong },
		"message version": func(r *Rejection) { r.MsgID = wrong },
		"equal":           func(r *Rejection) { r.RequestID = r.MsgID },
		"action":          func(r *Rejection) { r.ActionDigest = r.ActionDigest[:70] },
		"envelope":        func(r *Rejection) { r.EnvelopeDigest = "sha256:" + strings.Repeat("A", 64) },
		"empty":           func(r *Rejection) { r.Reason = "" },
		"chars":           func(r *Rejection) { r.Reason = "a-b" },
		"length":          func(r *Rejection) { r.Reason = strings.Repeat("a", 65) },
		"case":            func(r *Rejection) { r.Reason = "Denied" },
		"time":            func(r *Rejection) { r.At = "bad" },
		"seconds":         func(r *Rejection) { r.At = "2026-12-20T10:00:00Z" },
		"offset":          func(r *Rejection) { r.At = "2026-12-20T10:00:00.000+00:00" },
	} {
		t.Run(name, func(t *testing.T) {
			r := *base.clone()
			change(&r)
			if _, created, err := s.Reject(r, time.Time{}); created || !errors.Is(err, ErrInvalid) {
				t.Fatal(created, err)
			}
		})
	}
	rejectNew(t, s, base, 1)
}

func TestReject(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	r := rejectionFor(sampleRecord())
	r.Seq = 99
	rejectNew(t, s, r, 1)
	r.Seq = 1
	checkRejection(t, s, r)
	checkRejection(t, s, r)
	retry := r
	retry.Seq = 0
	retry.At = "2026-12-21T10:00:00.000Z"
	if got, created, err := s.Reject(retry, time.Time{}); err != nil || created || !reflect.DeepEqual(got, &r) {
		t.Fatal(got, created, err)
	}
	checkDenial(t, s, dir, r)
	changed := r.clone()
	changed.Audit.VerificationStage = "action"
	if _, _, err := s.Reject(*changed, time.Time{}); !errors.Is(err, ErrRequestConflict) {
		t.Fatal(err)
	}
	a := sampleRecord()
	admitNew(t, s, a, 1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTestStore(t, dir)
	checkRejection(t, s, r)
	for _, change := range []func(*Rejection){
		func(b *Rejection) { b.Reason = "other" },
		func(b *Rejection) { b.MsgID = ids.UUIDv7() },
		func(b *Rejection) { b.ActionDigest = a.Heads.PolicyDigest },
		func(b *Rejection) { b.EnvelopeDigest = a.Heads.PolicyDigest },
		func(b *Rejection) { b.ReceiverNode = "node-d" },
		func(b *Rejection) { b.RequestID = ids.UUIDv7() },
		func(b *Rejection) { b.Domain = "other.test" },
		func(b *Rejection) { b.RequestID = a.RequestID; b.MsgID = ids.UUIDv7() },
		func(b *Rejection) { b.RequestID = ids.UUIDv7(); b.MsgID = a.MsgID },
	} {
		b := r
		change(&b)
		if b.RequestID != r.RequestID || b.MsgID != r.MsgID || b.ReceiverNode != r.ReceiverNode ||
			b.ActionDigest != r.ActionDigest || b.Reason != r.Reason {
			b.Audit = denialAudit(b)
		}
		if got, created, err := s.Reject(b, time.Time{}); got != nil || created || !errors.Is(err, ErrRequestConflict) {
			t.Fatal(b, got, created, err)
		}
	}
	checkRejectionCheckpoint(t, dir, 1)
}

func TestRejectionEvidence(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	path, cp := s.rejections.file.Name(), s.rejections.checkpointPath
	genesis := readBytes(t, cp)
	original := rejectionFor(sampleRecord())
	rejectNew(t, s, original, 1)
	first := readBytes(t, path)
	anchor := readBytes(t, cp)
	rejectNew(t, s, rejectionFor(sampleRecord()), 2)
	full := readBytes(t, path)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	overwrite(t, path, first)
	expectOpenError(t, dir, ErrRollback)
	overwrite(t, cp, anchor)
	modified := bytes.Replace(full, []byte("policy_denied"), []byte("policy_blocked"), -1)
	overwrite(t, path, modified)
	expectOpenError(t, dir, ErrCorrupt)
	if !bytes.Equal(readBytes(t, path), modified) || !bytes.Equal(readBytes(t, cp), anchor) {
		t.Fatal("anchor evidence changed")
	}
	overwrite(t, cp, genesis)
	line := string(first)
	base, audit, ok := strings.Cut(line, `,"audit":`)
	if !ok {
		t.Fatal("missing audit")
	}
	second := strings.ReplaceAll(strings.Replace(line, `"seq":1`, `"seq":2`, 1), original.Audit.EventID, ids.UUIDv7())
	replace := func(v string) string { return strings.Replace(line, `"seq":1`, v, 1) }
	for name, data := range map[string]string{
		"missing audit":     base + "}\n",
		"unknown audit":     base + `,"other":` + audit,
		"duplicate audit":   base + `,"audit":{},"audit":` + audit,
		"case audit":        base + `,"Audit":` + audit,
		"null audit":        base + `,"audit":null}`,
		"invalid audit":     strings.Replace(line, original.Audit.EventID, "bad", 1),
		"nested case":       strings.Replace(line, "event_id", "Event_ID", 1),
		"nested unknown":    strings.Replace(line, `"audit":{`, `"audit":{"other":1,`, 1),
		"nested duplicate":  strings.Replace(line, `"audit":{`, `"audit":{"reason":"other",`, 1),
		"nested null":       strings.Replace(line, `"operation":""`, `"operation":null`, 1),
		"binding mismatch":  strings.Replace(line, "policy_denied", "other", 1),
		"missing":           strings.Replace(line, `"seq":1,`, "", 1),
		"unknown":           replace(`"seq":1,"extra":1`),
		"duplicate":         replace(`"seq":1,"seq":1`),
		"case":              replace(`"Seq":1`),
		"null":              replace(`"seq":null`),
		"type":              replace(`"seq":"1"`),
		"zero":              replace(`"seq":0`),
		"overflow":          replace(`"seq":18446744073709551616`),
		"gap":               replace(`"seq":2`),
		"invalid":           strings.Replace(line, "policy_denied", "Denied", 1),
		"trailing":          strings.TrimSpace(line) + "!\n",
		"trailing eof":      strings.TrimSpace(line) + "{}",
		"oversize":          strings.Repeat(" ", 24<<10) + line,
		"duplicate request": line + strings.ReplaceAll(second, original.MsgID, ids.UUIDv7()),
		"duplicate message": line + strings.ReplaceAll(second, original.RequestID, ids.UUIDv7()),
	} {
		t.Run(name, func(t *testing.T) {
			overwrite(t, path, []byte(data))
			expectOpenError(t, dir, ErrCorrupt)
			if string(readBytes(t, path)) != data || !bytes.Equal(readBytes(t, cp), genesis) {
				t.Fatal("evidence changed")
			}
		})
	}
}

func TestRejectionRecovery(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	path, cp := s.rejections.file.Name(), s.rejections.checkpointPath
	genesis := readBytes(t, cp)
	r := rejectionFor(sampleRecord())
	failure := errors.New("sync failed")
	for _, target := range []string{dir, filepath.Dir(cp)} {
		restore := fsutil.InjectFileSyncFailure(target, failure)
		got, created, err := s.Reject(r, time.Time{})
		restore()
		if !errors.Is(err, failure) || created || got != nil || !bytes.Equal(readBytes(t, cp), genesis) {
			t.Fatal(got, created, err)
		}
		if target == dir {
			if _, ok, err := s.audit.Head(); err != nil || ok || len(s.pending) != 0 || len(s.auditIDs) != 0 {
				t.Fatal("failed journal append published state", err)
			}
			if got, ok, err := s.LookupRejection(r.Domain, r.OriginNode, r.RequestID); got != nil || ok || err != nil || len(readBytes(t, path)) != 0 {
				t.Fatal(got, ok, err)
			}
		}
	}
	r.Seq = 1
	checkRejection(t, s, r)
	full := readBytes(t, path)
	if got, created, err := s.Reject(r, time.Time{}); err != nil || created || !reflect.DeepEqual(got, &r) || !bytes.Equal(full, readBytes(t, path)) {
		t.Fatal(got, created, err)
	}
	checkRejectionCheckpoint(t, dir, 1)
	checkDenial(t, s, dir, r)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	overwrite(t, cp, genesis)
	restore := fsutil.InjectFileSyncFailure(dir, failure)
	_, err := Open(dir, checkpointFile(dir), testKey, s.audit)
	restore()
	if !errors.Is(err, failure) || !bytes.Equal(readBytes(t, cp), genesis) {
		t.Fatal(err)
	}
	for _, data := range [][]byte{full, full[:len(full)-1], append(bytes.Clone(full), `{"seq":2`...)} {
		overwrite(t, path, data)
		s = openTestStore(t, dir)
		checkRejection(t, s, r)
		checkRejectionCheckpoint(t, dir, 1)
		if !bytes.Equal(readBytes(t, path), full) {
			t.Fatal("tail not repaired")
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStaleRejection(t *testing.T) {
	dir := privateTempDir(t)
	a, b := createTestStore(t, dir), openTestStore(t, dir)
	r := sampleRecord()
	q := queryFor(r)
	rejectNew(t, a, rejectionFor(r), 1)
	for range 2 {
		_, _, lookup := b.LookupRejection(r.Domain, r.OriginNode, r.RequestID)
		_, _, reject := b.Reject(rejectionFor(r), time.Time{})
		_, _, resolve := b.ResolveQuery(&q)
		_, _, admit := b.Admit(r, time.Time{})
		for _, err := range []error{lookup, reject, resolve, admit} {
			if err == nil || !strings.Contains(err.Error(), "reopen store") {
				t.Fatal(err)
			}
		}
		// Restore the stale size to isolate checkpoint detection.
		overwrite(t, a.rejections.file.Name(), nil)
	}
}

func TestConcurrentReject(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	const n = 16
	results := make(chan uint64, n)
	for range n {
		go func() {
			got, created, err := s.Reject(rejectionFor(sampleRecord()), time.Time{})
			if err != nil || !created || got == nil {
				t.Errorf("Reject = %v %v %v", got, created, err)
				results <- 0
				return
			}
			results <- got.Seq
		}()
	}
	seen := map[uint64]bool{}
	for range n {
		seen[<-results] = true
	}
	for i := uint64(1); i <= n; i++ {
		if !seen[i] {
			t.Errorf("missing seq %d", i)
		}
	}
	checkRejectionCheckpoint(t, dir, n)
	openTestStore(t, dir)
}

func TestCreateRefusesSingleExistingFile(t *testing.T) {
	for _, name := range []string{"admission.journal", rejectionFileName, outcomeFileName, "protected/checkpoint", "protected/checkpoint.rejections", "protected/checkpoint.outcomes"} {
		t.Run(name, func(t *testing.T) {
			dir := privateTempDir(t)
			path := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			overwrite(t, path, []byte("keep"))
			if _, err := Create(dir, checkpointFile(dir), testKey, testAudit(t, dir)); !errors.Is(err, os.ErrExist) {
				t.Fatal(err)
			}
			if string(readBytes(t, path)) != "keep" {
				t.Fatal("existing file changed")
			}
		})
	}
}

func TestRejectionRollbackPrecedesAdmissionRepair(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	genesis := readBytes(t, s.checkpointPath)
	admitNew(t, s, sampleRecord(), 1)
	rejectNew(t, s, rejectionFor(sampleRecord()), 1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	torn := append(readBytes(t, s.file.Name()), `{"seq":2`...)
	overwrite(t, s.file.Name(), torn)
	overwrite(t, s.checkpointPath, genesis)
	overwrite(t, s.rejections.file.Name(), nil)
	stream := testAudit(t, privateTempDir(t))
	if _, err := Open(dir, s.checkpointPath, testKey, stream); !errors.Is(err, ErrRollback) {
		t.Fatal(err)
	}
	if _, ok, err := stream.Head(); ok || err != nil {
		t.Fatal(ok, err)
	}
	if !bytes.Equal(readBytes(t, s.file.Name()), torn) || !bytes.Equal(readBytes(t, s.checkpointPath), genesis) {
		t.Fatal("admission evidence changed")
	}
}

func TestRejectAdmissionMessageCollisions(t *testing.T) {
	s := createTestStore(t, privateTempDir(t))
	r := rejectionFor(sampleRecord())
	rejectNew(t, s, r, 1)
	adm := sampleRecord()
	adm.OriginNode, adm.From = r.OriginNode, r.OriginNode
	adm.MsgID = r.MsgID
	adm.RequestID = ids.UUIDv7()
	adm.IdempotencyKey = adm.RequestID
	adm.Audit = buildAudit(adm)
	if got, created, err := s.Admit(adm, time.Time{}); got != nil || created || !errors.Is(err, ErrRequestConflict) {
		t.Fatalf("admit after rejection: %v %v %v", got, created, err)
	}
	adm2 := sampleRecord()
	adm2.Audit = buildAudit(adm2)
	admitNew(t, s, adm2, 1)
	rej := rejectionFor(adm2)
	rej.RequestID = ids.UUIDv7()
	rej.Audit = denialAudit(rej)
	if got, created, err := s.Reject(rej, time.Time{}); got != nil || created || !errors.Is(err, ErrRequestConflict) {
		t.Fatalf("reject after admission: %v %v %v", got, created, err)
	}
}

func TestCrossJournalMessageCollisionsOnOpen(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	r := rejectionFor(sampleRecord())
	rejectNew(t, s, r, 1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	adm := sampleRecord()
	adm.OriginNode, adm.From = r.OriginNode, r.OriginNode
	adm.MsgID = r.MsgID
	adm.RequestID = ids.UUIDv7()
	adm.IdempotencyKey = adm.RequestID
	adm.Audit = buildAudit(adm)
	adm.Seq = 1
	line, err := json.Marshal(adm)
	if err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(dir, "admission.journal")
	overwrite(t, journal, append(readBytes(t, journal), append(line, '\n')...))
	expectOpenError(t, dir, ErrCorrupt)

	dir2 := privateTempDir(t)
	s2 := createTestStore(t, dir2)
	admitted := sampleRecord()
	admitNew(t, s2, admitted, 1)
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}
	rej := rejectionFor(admitted)
	rej.RequestID = ids.UUIDv7()
	rej.Audit = denialAudit(rej)
	rej.Seq = 1
	line, err = json.Marshal(rej)
	if err != nil {
		t.Fatal(err)
	}
	rejJournal := filepath.Join(dir2, "rejections.journal")
	overwrite(t, rejJournal, append(readBytes(t, rejJournal), append(line, '\n')...))
	expectOpenError(t, dir2, ErrCorrupt)
}

func checkDenial(t *testing.T, s *Store, dir string, r Rejection) {
	t.Helper()
	line := readBytes(t, s.rejections.file.Name())
	decoded, err := decodeRejection(line)
	if err != nil || !reflect.DeepEqual(decoded, r) || bytes.Count(line, []byte{'\n'}) != 1 {
		t.Fatal(decoded, err)
	}
	want, err := r.Audit.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if got, ok, err := s.audit.LookupDigest(r.Audit.EventID); err != nil || !ok || got != want {
		t.Fatal(got, ok, err)
	}
	if h, ok, err := s.audit.Head(); err != nil || !ok || h.Seq != 1 || h.Event != *r.Audit {
		t.Fatal(h, ok, err)
	}
	checkAuditCheckpoint(t, dir, 1, *r.Audit)
}

func TestRejectionPendingAudit(t *testing.T) {
	for _, mode := range []string{"retry", "open", "open committed event"} {
		t.Run(mode, func(t *testing.T) {
			dir := privateTempDir(t)
			s := createTestStore(t, dir)
			cp := readBytes(t, s.rejections.checkpointPath)
			r := rejectionFor(sampleRecord())
			r.Seq = 1
			input := r.clone()
			target := dir + "-audit"
			if mode == "open committed event" {
				target += "-checkpoint"
			}
			failure := errors.New("audit sync failed")
			restore := fsutil.InjectFileSyncFailure(target, failure)
			got, created, err := s.Reject(*input, time.Time{})
			restore()
			if got != nil || created || !errors.Is(err, failure) || len(s.pending) != 1 {
				t.Fatal(got, created, err)
			}
			input.Audit.Reason = "changed"
			checkRejection(t, s, r)
			line := readBytes(t, s.rejections.file.Name())
			if mode != "open committed event" {
				// The injected failure also closes the stream when rollback sync fails.
				if _, _, err := s.Reject(rejectionFor(sampleRecord()), time.Time{}); !errors.Is(err, os.ErrClosed) {
					t.Fatal(err)
				}
				if _, _, err := s.Admit(sampleRecord(), time.Time{}); !errors.Is(err, os.ErrClosed) {
					t.Fatal(err)
				}
				if opened, err := Open(dir, s.checkpointPath, testKey, s.audit); opened != nil || !errors.Is(err, os.ErrClosed) {
					t.Fatal(opened, err)
				}
				s.audit = testAudit(t, dir)
			}
			if !bytes.Equal(cp, readBytes(t, s.rejections.checkpointPath)) || !bytes.Equal(line, readBytes(t, s.rejections.file.Name())) {
				t.Fatal("advanced past pending denial")
			}
			if mode == "retry" {
				if got, created, err := s.Reject(r, time.Time{}); err != nil || created || !reflect.DeepEqual(got, &r) {
					t.Fatal(got, created, err)
				}
			} else {
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				opened, err := Open(dir, s.checkpointPath, testKey, s.audit)
				s = trackStore(t, opened, err)
			}
			checkRejection(t, s, r)
			checkDenial(t, s, dir, r)
			checkRejectionCheckpoint(t, dir, 1)
		})
	}
}

func TestRejectionAuditConflict(t *testing.T) {
	dir := privateTempDir(t)
	s := createTestStore(t, dir)
	r := rejectionFor(sampleRecord())
	other := *r.Audit
	other.Reason = "other"
	if _, err := s.audit.Append(other); err != nil {
		t.Fatal(err)
	}
	cp := readBytes(t, s.rejections.checkpointPath)
	for _, attempt := range []Rejection{r, r, rejectionFor(sampleRecord())} {
		if got, created, err := s.Reject(attempt, time.Time{}); got != nil || created || !errors.Is(err, delegationaudit.ErrConflict) {
			t.Fatal(got, created, err)
		}
	}
	r.Seq = 1
	checkRejection(t, s, r)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	path := s.rejections.file.Name()
	line := readBytes(t, path)
	if bytes.Count(line, []byte{'\n'}) != 1 {
		t.Fatal("unexpected rejection count")
	}
	torn := []byte(`{"seq":1`)
	overwrite(t, s.file.Name(), torn)
	if opened, err := Open(dir, s.checkpointPath, testKey, s.audit); opened != nil || !errors.Is(err, delegationaudit.ErrConflict) {
		t.Fatal(opened, err)
	}
	if !bytes.Equal(cp, readBytes(t, s.rejections.checkpointPath)) || !bytes.Equal(line, readBytes(t, path)) || !bytes.Equal(torn, readBytes(t, s.file.Name())) {
		t.Fatal("conflict changed evidence")
	}
}

func TestDuplicateAuditIDs(t *testing.T) {
	for _, first := range []string{"admission", "rejection"} {
		for _, second := range []string{"admission", "rejection"} {
			t.Run(first+" then "+second, func(t *testing.T) {
				dir := privateTempDir(t)
				s := createTestStore(t, dir)
				a := sampleRecord()
				id := a.Audit.EventID
				if first == "admission" {
					admitNew(t, s, a, 1)
				} else {
					r := rejectionFor(a)
					rejectNew(t, s, r, 1)
					id = r.Audit.EventID
				}
				s = openTestStore(t, dir)
				var rec any
				var err error
				j := &s.journalState
				if second == "admission" {
					b := sampleRecord()
					b.Seq = j.seq + 1
					b.Audit.EventID = id
					_, _, err = s.Admit(b, time.Time{})
					rec = b
				} else {
					j = &s.rejections.journalState
					b := rejectionFor(sampleRecord())
					b.Seq = j.seq + 1
					b.Audit.EventID = id
					_, _, err = s.Reject(b, time.Time{})
					rec = b
				}
				if !errors.Is(err, ErrRequestConflict) {
					t.Fatal(err)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				line, err := json.Marshal(rec)
				if err != nil {
					t.Fatal(err)
				}
				path := j.file.Name()
				cp := readBytes(t, j.checkpointPath)
				data := append(readBytes(t, path), append(line, '\n')...)
				overwrite(t, path, data)
				stream := testAudit(t, privateTempDir(t))
				if opened, err := Open(dir, s.checkpointPath, testKey, stream); opened != nil || !errors.Is(err, ErrCorrupt) {
					t.Fatal(opened, err)
				}
				if _, ok, err := stream.Head(); err != nil || ok {
					t.Fatal(ok, err)
				}
				if !bytes.Equal(data, readBytes(t, path)) || !bytes.Equal(cp, readBytes(t, j.checkpointPath)) {
					t.Fatal("duplicate changed evidence")
				}
			})
		}
	}
}

func TestOpenPreflightBeforeAuditPublish(t *testing.T) {
	dir := privateTempDir(t)
	auditDir := filepath.Join(privateTempDir(t), "a")
	auditCP := filepath.Join(privateTempDir(t), "c", "head")
	stream, err := delegationaudit.Create(auditDir, auditCP, auditTestKey)
	if err != nil {
		t.Fatal(err)
	}
	s, err := CreateWithOptions(dir, checkpointFile(dir), testKey, stream, WithClock(testAdmissionClock))
	if err != nil {
		t.Fatal(err)
	}
	admitNew(t, s, sampleRecord(), 1)
	r := rejectionFor(sampleRecord())
	other := *r.Audit
	other.Reason = "other"
	if _, err := stream.Append(other); err != nil {
		t.Fatal(err)
	}
	if got, created, err := s.Reject(r, time.Time{}); got != nil || created || !errors.Is(err, delegationaudit.ErrConflict) {
		t.Fatal(got, created, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	admJournal, rejJournal := readBytes(t, s.file.Name()), readBytes(t, s.rejections.file.Name())
	admCP, rejCP := readBytes(t, s.checkpointPath), readBytes(t, s.rejections.checkpointPath)

	auditDir2 := filepath.Join(privateTempDir(t), "a")
	auditCP2 := filepath.Join(privateTempDir(t), "c", "head")
	stream2, err := delegationaudit.Create(auditDir2, auditCP2, auditTestKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stream2.Close() })
	if _, err := stream2.Append(other); err != nil {
		t.Fatal(err)
	}
	streamJournal := readBytes(t, filepath.Join(auditDir2, "audit.journal"))
	streamCP := readBytes(t, auditCP2)
	opened, err := Open(dir, s.checkpointPath, testKey, stream2)
	if opened != nil || !errors.Is(err, delegationaudit.ErrConflict) {
		t.Fatalf("Open = %v, %v", opened, err)
	}
	if !bytes.Equal(streamJournal, readBytes(t, filepath.Join(auditDir2, "audit.journal"))) ||
		!bytes.Equal(streamCP, readBytes(t, auditCP2)) {
		t.Fatal("conflicting open changed the audit stream")
	}
	if !bytes.Equal(admJournal, readBytes(t, s.file.Name())) || !bytes.Equal(rejJournal, readBytes(t, s.rejections.file.Name())) ||
		!bytes.Equal(admCP, readBytes(t, s.checkpointPath)) || !bytes.Equal(rejCP, readBytes(t, s.rejections.checkpointPath)) {
		t.Fatal("conflicting open changed journal checkpoints")
	}
}
