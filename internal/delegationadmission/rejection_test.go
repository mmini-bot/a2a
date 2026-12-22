package delegationadmission

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/ids"
)

func rejectionFor(r Record) Rejection {
	return Rejection{Domain: r.Domain, OriginNode: r.OriginNode, ReceiverNode: r.ReceiverNode, RequestID: r.RequestID, MsgID: r.MsgID, ActionDigest: r.ActionDigest, EnvelopeDigest: r.EnvelopeDigest, Reason: "policy_denied", At: r.AdmittedAt}
}

func rejectNew(t *testing.T, s *Store, r Rejection, seq uint64) {
	t.Helper()
	got, created, err := s.Reject(r, time.Time{})
	r.Seq = seq
	if err != nil || !created || got == nil || *got != r {
		t.Fatalf("Reject = %+v %v %v", got, created, err)
	}
	got.Reason = "mutated"
}

func checkRejection(t *testing.T, s *Store, r Rejection) {
	t.Helper()
	got, ok, err := s.LookupRejection(r.Domain, r.OriginNode, r.RequestID)
	if err != nil || !ok || got == nil || *got != r {
		t.Fatalf("LookupRejection = %+v %v %v", got, ok, err)
	}
	got.At = "changed"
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
			r := base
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
	if got, created, err := s.Reject(retry, time.Time{}); err != nil || created || *got != r {
		t.Fatal(got, created, err)
	}
	if _, ok, err := s.audit.Head(); err != nil || ok {
		t.Fatal(ok, err)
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
	modified := bytes.Replace(full, []byte("policy_denied"), []byte("policy_blocked"), 1)
	overwrite(t, path, modified)
	expectOpenError(t, dir, ErrCorrupt)
	if !bytes.Equal(readBytes(t, path), modified) || !bytes.Equal(readBytes(t, cp), anchor) {
		t.Fatal("anchor evidence changed")
	}
	overwrite(t, cp, genesis)
	line := string(first)
	replace := func(v string) string { return strings.Replace(line, `"seq":1`, v, 1) }
	for name, data := range map[string]string{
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
		"oversize":          strings.Repeat(" ", 8192) + line,
		"duplicate request": line + strings.Replace(replace(`"seq":2`), original.MsgID, ids.UUIDv7(), 1),
		"duplicate message": line + strings.Replace(replace(`"seq":2`), original.RequestID, ids.UUIDv7(), 1),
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
			if got, ok, err := s.LookupRejection(r.Domain, r.OriginNode, r.RequestID); got != nil || ok || err != nil || len(readBytes(t, path)) != 0 {
				t.Fatal(got, ok, err)
			}
		}
	}
	r.Seq = 1
	checkRejection(t, s, r)
	full := readBytes(t, path)
	if got, created, err := s.Reject(r, time.Time{}); err != nil || created || *got != r || !bytes.Equal(full, readBytes(t, path)) {
		t.Fatal(got, created, err)
	}
	checkRejectionCheckpoint(t, dir, 1)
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
	for _, name := range []string{"admission.journal", rejectionFileName, "protected/checkpoint", "protected/checkpoint.rejections"} {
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
	rej.Seq = 1
	line, err = json.Marshal(rej)
	if err != nil {
		t.Fatal(err)
	}
	rejJournal := filepath.Join(dir2, "rejections.journal")
	overwrite(t, rejJournal, append(readBytes(t, rejJournal), append(line, '\n')...))
	expectOpenError(t, dir2, ErrCorrupt)
}
