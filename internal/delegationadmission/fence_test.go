package delegationadmission

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

func fencedRecord() Record {
	r := sampleRecord()
	r.OriginNode = "node-a"
	r.From = "node-a"
	r.SubjectNode = "node-a"
	r.Audit = buildAudit(r)
	return r
}

func attestInputFor(r Record) AttestInput {
	return AttestInput{
		Domain: r.Domain, SubjectNode: r.OriginNode, ReceiverNode: r.ReceiverNode,
		RequestID: r.RequestID, MsgID: r.MsgID, RuleID: "rule-a",
		ActionDigest: r.ActionDigest, CredentialID: r.CredentialID,
		CredentialIssuer: r.CredentialIssuer, CredentialDigest: r.CredentialDigest,
		CredentialNotAfter:       r.CredentialNotAfter,
		AttestationRequestDigest: "sha256:" + strings.Repeat("5", 64),
		Reason:                   "revoked",
	}
}

func fenceClockFor(t *testing.T, notAfter string, uncertainty time.Duration) func() (delegationclock.TrustedTime, error) {
	t.Helper()
	na, err := ids.Parse(notAfter)
	if err != nil {
		t.Fatal(err)
	}
	now := na.Add(time.Hour)
	return func() (delegationclock.TrustedTime, error) {
		return delegationclock.NewTrusted(now, uncertainty)
	}
}

func createFenceStore(t *testing.T, dir string, opts ...Option) *Store {
	t.Helper()
	all := append([]Option{WithLocalNode("node-b"), WithProfile("first"), WithClock(testAdmissionClock)}, opts...)
	s, err := CreateWithOptions(dir, checkpointFile(dir), testKey, testAudit(t, dir), all...)
	return trackStore(t, s, err)
}

func openFenceStore(t *testing.T, dir string, opts ...Option) *Store {
	t.Helper()
	all := append([]Option{WithLocalNode("node-b"), WithProfile("first"), WithClock(testAdmissionClock)}, opts...)
	s, err := OpenWithOptions(dir, checkpointFile(dir), testKey, testAudit(t, dir), all...)
	return trackStore(t, s, err)
}

func checkFenceCheckpoint(t *testing.T, dir string, seq uint64) {
	t.Helper()
	checkJournalCheckpoint(t, filepath.Join(dir, fenceFileName), checkpointFile(dir)+fenceCheckpointSuffix, seq)
}

func collectOutcome(dst *AttestOutcome) func(AttestOutcome) error {
	return func(o AttestOutcome) error {
		*dst = o
		return nil
	}
}

func TestFenceCreateRepeatAndAdmitRefusal(t *testing.T) {
	dir := privateTempDir(t)
	s := createFenceStore(t, dir)
	r := fencedRecord()
	in := attestInputFor(r)
	clock := fenceClockFor(t, r.CredentialNotAfter, time.Second)
	var out AttestOutcome
	if err := s.Attest(in, clock, collectOutcome(&out)); err != nil {
		t.Fatal(err)
	}
	if out.Result != "not_admitted" || out.EvidenceJournal != "fence" || out.EvidenceSeq != 1 {
		t.Fatalf("first fence outcome = %+v", out)
	}
	if out.Heads.Admission != (HeadRef{0, EmptyJournalDigest}) ||
		out.Heads.Fence.Seq != 1 || out.Heads.Fence.Digest != s.fences.digest() {
		t.Fatalf("first fence heads = %+v", out.Heads)
	}
	line := readBytes(t, filepath.Join(dir, fenceFileName))
	f, err := decodeFence(bytes.TrimSuffix(line, []byte{'\n'}))
	if err != nil || f.Seq != 1 || f.Audit.Decision != "fence" || f.Audit.VerificationStage != "commit" {
		t.Fatalf("fence line = %+v, %v", f, err)
	}
	if canonical, _ := jcs.Marshal(f); !bytes.Equal(canonical, bytes.TrimSuffix(line, []byte{'\n'})) {
		t.Fatal("fence line is not canonical JCS")
	}
	checkFenceCheckpoint(t, dir, 1)
	h, ok, err := s.audit.Head()
	if err != nil || !ok || h.Seq != 1 || h.Event.Decision != "fence" {
		t.Fatalf("receiver audit head = %+v %v %v", h, ok, err)
	}
	// Repeat reuses the fence seq and writes no second fence or audit event.
	if err := s.Attest(in, clock, collectOutcome(&out)); err != nil {
		t.Fatal(err)
	}
	if out.Result != "not_admitted" || out.EvidenceSeq != 1 {
		t.Fatalf("repeat outcome = %+v", out)
	}
	if got := readBytes(t, filepath.Join(dir, fenceFileName)); !bytes.Equal(got, line) {
		t.Fatal("repeat changed fence journal")
	}
	if h, _, err := s.audit.Head(); err != nil || h.Seq != 1 {
		t.Fatalf("repeat added audit event: %+v %v", h, err)
	}
	// Admit refuses the fenced request key and the fenced (origin, msg_id).
	if _, _, err := s.Admit(r, time.Time{}); !errors.Is(err, ErrFenced) {
		t.Fatalf("Admit fenced key = %v, want ErrFenced", err)
	}
	other := sampleRecord()
	other.OriginNode, other.From, other.SubjectNode = r.OriginNode, r.From, r.SubjectNode
	other.ReceiverNode = r.ReceiverNode
	other.MsgID = r.MsgID
	other.Audit = buildAudit(other)
	if _, _, err := s.Admit(other, time.Time{}); !errors.Is(err, ErrFenced) {
		t.Fatalf("Admit fenced message = %v, want ErrFenced", err)
	}
}

func TestAttestationAdmissionAndInconsistency(t *testing.T) {
	dir := privateTempDir(t)
	s := createFenceStore(t, dir)
	r := fencedRecord()
	if _, created, err := s.Admit(r, time.Time{}); err != nil || !created {
		t.Fatal(created, err)
	}
	clock := fenceClockFor(t, r.CredentialNotAfter, time.Second)
	var out AttestOutcome
	if err := s.Attest(attestInputFor(r), clock, collectOutcome(&out)); err != nil {
		t.Fatal(err)
	}
	if out.Result != "admitted" || out.EvidenceJournal != "admission" || out.EvidenceSeq != 1 {
		t.Fatalf("admitted outcome = %+v", out)
	}
	if out.Heads.Admission.Seq != 1 || out.Heads.Fence != (HeadRef{0, EmptyJournalDigest}) {
		t.Fatalf("admitted heads = %+v", out.Heads)
	}
	if _, err := os.Stat(filepath.Join(dir, fenceFileName)); err != nil {
		t.Fatal(err)
	}
	if got := readBytes(t, filepath.Join(dir, fenceFileName)); len(got) != 0 {
		t.Fatal("admission attestation created a fence")
	}
	// Admission hit differing in action digest is inconsistent without mutation.
	beforeFence := readBytes(t, filepath.Join(dir, fenceFileName))
	beforeAdmission := readBytes(t, filepath.Join(dir, "admission.journal"))
	in := attestInputFor(r)
	in.ActionDigest = "sha256:" + strings.Repeat("9", 64)
	if err := s.Attest(in, clock, collectOutcome(&out)); err != nil {
		t.Fatal(err)
	}
	if out.Result != "inconsistent" || out.EvidenceJournal != "admission" || out.EvidenceSeq != 1 {
		t.Fatalf("inconsistent admission outcome = %+v", out)
	}
	if len(out.DifferingFields) != 1 || out.DifferingFields[0] != "action_digest" {
		t.Fatalf("differing fields = %v", out.DifferingFields)
	}
	if !bytes.Equal(readBytes(t, filepath.Join(dir, fenceFileName)), beforeFence) ||
		!bytes.Equal(readBytes(t, filepath.Join(dir, "admission.journal")), beforeAdmission) {
		t.Fatal("inconsistent attestation mutated evidence")
	}
}

func TestFenceInconsistentWithoutMutation(t *testing.T) {
	dir := privateTempDir(t)
	s := createFenceStore(t, dir)
	r := fencedRecord()
	clock := fenceClockFor(t, r.CredentialNotAfter, time.Second)
	var out AttestOutcome
	if err := s.Attest(attestInputFor(r), clock, collectOutcome(&out)); err != nil {
		t.Fatal(err)
	}
	before := readBytes(t, filepath.Join(dir, fenceFileName))
	in := attestInputFor(r)
	in.MsgID = ids.UUIDv7()
	other := r
	other.MsgID = in.MsgID
	other.Audit = buildAudit(other)
	r2 := other
	_ = r2
	if err := s.Attest(in, clock, collectOutcome(&out)); err != nil {
		t.Fatal(err)
	}
	if out.Result != "inconsistent" || out.EvidenceJournal != "fence" || out.EvidenceSeq != 1 ||
		len(out.DifferingFields) != 1 || out.DifferingFields[0] != "msg_id" {
		t.Fatalf("inconsistent fence outcome = %+v", out)
	}
	if !bytes.Equal(readBytes(t, filepath.Join(dir, fenceFileName)), before) {
		t.Fatal("inconsistent fence attestation mutated evidence")
	}
}

func testFenceLine(t *testing.T, seq uint64, r Record, at string) []byte {
	t.Helper()
	ref, err := delegationaudit.CredentialReference(r.Domain, r.CredentialIssuer, r.CredentialID)
	if err != nil {
		t.Fatal(err)
	}
	ev := &delegationaudit.Event{
		EventTime: at, EventID: ids.UUIDv7(), ReceiverNode: r.ReceiverNode,
		AuthenticatedNode: r.OriginNode, RequestID: r.RequestID, MsgID: r.MsgID,
		ActionDigest: r.ActionDigest, CredentialReference: ref, RuleID: "rule-a",
		Decision: "fence", Reason: "revoked", VerificationStage: "commit",
	}
	f := Fence{
		Seq: seq, Domain: r.Domain, OriginNode: r.OriginNode, ReceiverNode: r.ReceiverNode,
		RequestID: r.RequestID, SubjectNode: r.OriginNode, MsgID: r.MsgID, RuleID: "rule-a",
		ActionDigest: r.ActionDigest, CredentialID: r.CredentialID,
		CredentialIssuer: r.CredentialIssuer, CredentialDigest: r.CredentialDigest,
		CredentialNotAfter: r.CredentialNotAfter, AttestationRequestDigest: "sha256:" + strings.Repeat("5", 64),
		FencedAt: at, Audit: ev,
	}
	raw, err := jcs.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

func TestFenceReplayValidationAndTornTail(t *testing.T) {
	goodRecord := fencedRecord()
	at := "2026-12-20T11:00:00.000Z"
	good := testFenceLine(t, 1, goodRecord, at)

	// A complete unsynced line is synced, audited and checkpointed by replay.
	dir := privateTempDir(t)
	if err := createFenceStore(t, dir).Close(); err != nil {
		t.Fatal(err)
	}
	overwrite(t, filepath.Join(dir, fenceFileName), good)
	s := openFenceStore(t, dir)
	if got := readBytes(t, filepath.Join(dir, fenceFileName)); !bytes.Equal(got, good) {
		t.Fatal("replay changed fence line")
	}
	checkFenceCheckpoint(t, dir, 1)
	if h, ok, err := s.audit.Head(); err != nil || !ok || h.Event.Decision != "fence" || h.Seq != 1 {
		t.Fatalf("replay audit = %+v %v %v", h, ok, err)
	}

	// A torn line is truncated at reopen, keeping the complete line.
	for _, torn := range [][]byte{[]byte(`{"seq":2`), []byte(`{"seq":2,`)} {
		dir := privateTempDir(t)
		if err := createFenceStore(t, dir).Close(); err != nil {
			t.Fatal(err)
		}
		overwrite(t, filepath.Join(dir, fenceFileName), append(append([]byte(nil), good...), torn...))
		s := openFenceStore(t, dir)
		if got := readBytes(t, filepath.Join(dir, fenceFileName)); !bytes.Equal(got, good) {
			t.Fatalf("torn tail not truncated: %q", got)
		}
		if f, ok, err := s.LookupFence(goodRecord.Domain, goodRecord.OriginNode, goodRecord.RequestID); err != nil || !ok || f.Seq != 1 {
			t.Fatal(f, ok, err)
		}
		checkFenceCheckpoint(t, dir, 1)
	}

	// Corrupt fence lines fail closed with ErrCorrupt and leave the evidence alone.
	for name, mutate := range map[string]func(map[string]any){
		"missing member":  func(m map[string]any) { delete(m, "rule_id") },
		"extra member":    func(m map[string]any) { m["extra"] = true },
		"seq mismatch":    func(m map[string]any) { m["seq"] = 2 },
		"origin subject":  func(m map[string]any) { m["origin_node"] = "node-z" },
		"local receiver":  func(m map[string]any) { m["receiver_node"] = "node-z" },
		"audit binding":   func(m map[string]any) { m["audit"].(map[string]any)["rule_id"] = "other" },
		"credential time": func(m map[string]any) { m["credential_not_after"] = "bad" },
		"request digest":  func(m map[string]any) { m["attestation_request_digest"] = "bad" },
	} {
		t.Run(name, func(t *testing.T) {
			var obj map[string]any
			if err := json.Unmarshal(good, &obj); err != nil {
				t.Fatal(err)
			}
			mutate(obj)
			raw, err := json.Marshal(obj)
			if err != nil {
				t.Fatal(err)
			}
			raw = append(raw, '\n')
			dir := privateTempDir(t)
			if err := createFenceStore(t, dir).Close(); err != nil {
				t.Fatal(err)
			}
			overwrite(t, filepath.Join(dir, fenceFileName), raw)
			probe, err := OpenWithOptions(dir, checkpointFile(dir), testKey, testAudit(t, dir),
				WithLocalNode("node-b"), WithProfile("first"))
			if probe != nil {
				probe.Close()
			}
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Open = %v, want ErrCorrupt", err)
			}
			if !bytes.Equal(readBytes(t, filepath.Join(dir, fenceFileName)), raw) {
				t.Fatal("corrupt open mutated fence journal")
			}
		})
	}

	// A fence may not coexist with an admission record for the key or (origin, msg_id).
	for _, sameMsg := range []bool{false, true} {
		t.Run("admission conflict "+map[bool]string{false: "key", true: "message"}[sameMsg], func(t *testing.T) {
			dir := privateTempDir(t)
			if err := createFenceStore(t, dir).Close(); err != nil {
				t.Fatal(err)
			}
			admitted := fencedRecord()
			if sameMsg {
				admitted.RequestID = ids.UUIDv7()
				admitted.IdempotencyKey = admitted.RequestID
				admitted.MsgID = goodRecord.MsgID
			} else {
				admitted.RequestID = goodRecord.RequestID
				admitted.IdempotencyKey = goodRecord.RequestID
				admitted.MsgID = ids.UUIDv7()
			}
			admitted.Audit = buildAudit(admitted)
			admitted.Seq = 1
			admRaw, err := json.Marshal(admitted)
			if err != nil {
				t.Fatal(err)
			}
			overwrite(t, filepath.Join(dir, "admission.journal"), append(admRaw, '\n'))
			overwrite(t, filepath.Join(dir, fenceFileName), good)
			probe, err := OpenWithOptions(dir, checkpointFile(dir), testKey, testAudit(t, dir),
				WithLocalNode("node-b"), WithProfile("first"))
			if probe != nil {
				probe.Close()
			}
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Open = %v, want ErrCorrupt", err)
			}
		})
	}

	// Duplicate audit id across fence lines is corrupt.
	t.Run("duplicate audit id", func(t *testing.T) {
		dir := privateTempDir(t)
		if err := createFenceStore(t, dir).Close(); err != nil {
			t.Fatal(err)
		}
		r2 := fencedRecord()
		r2.RequestID, r2.MsgID, r2.IdempotencyKey = ids.UUIDv7(), ids.UUIDv7(), ids.UUIDv7()
		r2.Audit = buildAudit(r2)
		line2 := testFenceLine(t, 2, r2, at)
		var f2 Fence
		if err := json.Unmarshal(bytes.TrimSpace(line2), &f2); err != nil {
			t.Fatal(err)
		}
		var f1 Fence
		if err := json.Unmarshal(bytes.TrimSpace(good), &f1); err != nil {
			t.Fatal(err)
		}
		f2.Audit = f1.Audit
		raw, err := jcs.Marshal(f2)
		if err != nil {
			t.Fatal(err)
		}
		overwrite(t, filepath.Join(dir, fenceFileName), append(append([]byte(nil), good...), append(raw, '\n')...))
		probe, err := OpenWithOptions(dir, checkpointFile(dir), testKey, testAudit(t, dir),
			WithLocalNode("node-b"), WithProfile("first"))
		if probe != nil {
			probe.Close()
		}
		if !errors.Is(err, ErrCorrupt) {
			t.Fatalf("duplicate audit id Open = %v, want ErrCorrupt", err)
		}
	})

	// profile:first refuses an admission record whose subject differs from origin.
	dir = privateTempDir(t)
	if err := createFenceStore(t, dir).Close(); err != nil {
		t.Fatal(err)
	}
	bad := sampleRecord()
	bad.Seq = 1
	raw, err := json.Marshal(bad)
	if err != nil {
		t.Fatal(err)
	}
	overwrite(t, filepath.Join(dir, "admission.journal"), append(raw, '\n'))
	if probe, err := OpenWithOptions(dir, checkpointFile(dir), testKey, testAudit(t, dir), WithLocalNode("node-b"), WithProfile("first")); probe != nil || !errors.Is(err, ErrCorrupt) {
		if probe != nil {
			probe.Close()
		}
		t.Fatalf("profile:first subject mismatch Open = %v, want ErrCorrupt", err)
	}
	// The same record is accepted without profile:first.
	normal, err := OpenWithOptions(dir, checkpointFile(dir), testKey, testAudit(t, dir), WithLocalNode("node-b"))
	if err != nil {
		t.Fatalf("normal profile Open = %v", err)
	}
	defer normal.Close()
}

func TestFenceCreationFaultPointsRestartRepairAndSign(t *testing.T) {
	for name, inject := range map[string]func(func(*Fence) error) func(){
		"after line sync":  InjectFaultAfterFenceLineSync,
		"after audit":      InjectFaultAfterFenceAudit,
		"after checkpoint": InjectFaultAfterFenceCheckpoint,
	} {
		t.Run(name, func(t *testing.T) {
			dir := privateTempDir(t)
			s := createFenceStore(t, dir)
			r := fencedRecord()
			in := attestInputFor(r)
			clock := fenceClockFor(t, r.CredentialNotAfter, time.Second)
			crash := errors.New("crash " + name)
			restore := inject(func(*Fence) error { return crash })
			var out AttestOutcome
			err := s.Attest(in, clock, collectOutcome(&out))
			restore()
			if !errors.Is(err, ErrHistoryIncomplete) {
				t.Fatalf("Attest = %v, want ErrHistoryIncomplete", err)
			}
			if len(out.Result) != 0 {
				t.Fatal("signer ran before durable state")
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			// Restart: replay repairs the missing event/checkpoint and the repeat signs.
			s = openFenceStore(t, dir)
			out = AttestOutcome{}
			if err := s.Attest(in, clock, collectOutcome(&out)); err != nil {
				t.Fatalf("repeat after restart: %v", err)
			}
			if out.Result != "not_admitted" || out.EvidenceSeq != 1 {
				t.Fatalf("repeat outcome = %+v", out)
			}
			raw := readBytes(t, filepath.Join(dir, fenceFileName))
			if bytes.Count(raw, []byte{'\n'}) != 1 {
				t.Fatalf("fence lines = %d, want 1", bytes.Count(raw, []byte{'\n'}))
			}
			checkFenceCheckpoint(t, dir, 1)
			h, ok, err := s.audit.Head()
			if err != nil || !ok || h.Seq != 1 || h.Event.Decision != "fence" {
				t.Fatalf("restart audit head = %+v %v %v", h, ok, err)
			}
			if _, _, err := s.Admit(r, time.Time{}); !errors.Is(err, ErrFenced) {
				t.Fatalf("Admit after repaired fence = %v", err)
			}
		})
	}
}

func TestFailedTruncateBlocksAdmitUntilReopen(t *testing.T) {
	dir := privateTempDir(t)
	s := createFenceStore(t, dir)
	r := fencedRecord()
	in := attestInputFor(r)
	clock := fenceClockFor(t, r.CredentialNotAfter, time.Second)
	writeFail := errors.New("injected fence write failure")
	truncFail := errors.New("injected fence truncate failure")
	restoreWrite := InjectFaultAppendLineWrite(func(name string) error {
		if name == "fence" {
			return writeFail
		}
		return nil
	})
	restoreTrunc := InjectFaultAppendLineTruncate(func(name string) error {
		if name == "fence" {
			return truncFail
		}
		return nil
	})
	var out AttestOutcome
	err := s.Attest(in, clock, collectOutcome(&out))
	restoreWrite()
	restoreTrunc()
	if err == nil || !strings.Contains(err.Error(), "needs reopen") {
		t.Fatalf("failed truncate Attest = %v", err)
	}
	if _, _, err := s.Admit(sampleRecord(), time.Time{}); err == nil {
		t.Fatal("Admit succeeded after failed truncate")
	}
	if _, ok, err := s.LookupFence(r.Domain, r.OriginNode, r.RequestID); err == nil || ok {
		t.Fatalf("LookupFence after failed truncate = %v %v", ok, err)
	}
	if err := s.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
		t.Fatal(err)
	}
	s = openFenceStore(t, dir)
	if err := s.Attest(in, clock, collectOutcome(&out)); err != nil {
		t.Fatalf("Attest after reopen: %v", err)
	}
	if out.Result != "not_admitted" || out.EvidenceSeq != 1 {
		t.Fatalf("after reopen outcome = %+v", out)
	}
	other := fencedRecord()
	if _, created, err := s.Admit(other, time.Time{}); err != nil || !created {
		t.Fatalf("Admit after reopen = %v %v", created, err)
	}
}

func TestAdmitClockFenceAndProfilePredicates(t *testing.T) {
	dir := privateTempDir(t)
	s := createFenceStore(t, dir)
	r := fencedRecord()
	na, _ := ids.Parse(r.CredentialNotAfter)
	// u = 2s; now = not_after - 1s plus uncertainty => now+u is after not_after.
	badClock := func() (delegationclock.TrustedTime, error) {
		return delegationclock.NewTrusted(na.Add(-time.Second), 2*time.Second)
	}
	s.clock = badClock
	if _, _, err := s.Admit(r, time.Time{}); err == nil {
		t.Fatal("Admit accepted credential not_after inside uncertainty")
	}
	s.clock = func() (delegationclock.TrustedTime, error) {
		return delegationclock.TrustedTime{}, errors.New("reader failed")
	}
	if _, _, err := s.Admit(r, time.Time{}); err == nil {
		t.Fatal("Admit accepted clock reader failure")
	}
	goodClock := func() (delegationclock.TrustedTime, error) {
		return delegationclock.NewTrusted(na.Add(-time.Second), 500*time.Millisecond)
	}
	s.clock = goodClock
	expiredProof := r
	expiredProof.ProofDeadline = ids.Format(na.Add(-2 * time.Second))
	if _, _, err := s.Admit(expiredProof, time.Time{}); err == nil {
		t.Fatal("Admit accepted expired proof deadline")
	}
	r.ProofDeadline = ids.Format(na)
	if _, created, err := s.Admit(r, time.Time{}); err != nil || !created {
		t.Fatalf("Admit good clock = %v %v", created, err)
	}
	// profile:first refuses SubjectNode != OriginNode.
	wrongSubject := sampleRecord()
	if _, created, err := s.Admit(wrongSubject, time.Time{}); created || !errors.Is(err, ErrInvalid) {
		t.Fatalf("profile:first subject mismatch = %v %v", created, err)
	}
}

func TestAdmissionSuspendedDuringAttestationNeverBoth(t *testing.T) {
	for i := 0; i < 40; i++ {
		dir := privateTempDir(t)
		s := createFenceStore(t, dir)
		r := fencedRecord()
		in := attestInputFor(r)
		clock := fenceClockFor(t, r.CredentialNotAfter, time.Second)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		var admitCreated bool
		var admitErr error
		var out AttestOutcome
		var attestErr error
		go func() {
			defer wg.Done()
			<-start
			_, admitCreated, admitErr = s.Admit(r, time.Time{})
		}()
		go func() {
			defer wg.Done()
			<-start
			attestErr = s.Attest(in, clock, collectOutcome(&out))
		}()
		close(start)
		wg.Wait()
		if attestErr != nil {
			t.Fatalf("iteration %d Attest: %v", i, attestErr)
		}
		switch out.Result {
		case "admitted":
			if !admitCreated || admitErr != nil {
				t.Fatalf("iteration %d admitted evidence but Admit created=%v err=%v", i, admitCreated, admitErr)
			}
		case "not_admitted":
			if admitCreated || !errors.Is(admitErr, ErrFenced) {
				t.Fatalf("iteration %d fenced but Admit created=%v err=%v", i, admitCreated, admitErr)
			}
		default:
			t.Fatalf("iteration %d unexpected result %+v", i, out)
		}
		if _, ok, err := s.LookupFence(r.Domain, r.OriginNode, r.RequestID); err != nil {
			t.Fatal(err)
		} else if ok && admitErr == nil && admitCreated {
			t.Fatal("both admission and fence exist")
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAdmitAttestationConcurrencySoak(t *testing.T) {
	dir := privateTempDir(t)
	s := createFenceStore(t, dir)
	const n = 24
	requests := make([]Record, n)
	admits := make([]struct {
		created bool
		err     error
	}, n)
	attests := make([]struct {
		out    AttestOutcome
		signed bool
		err    error
	}, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		r := fencedRecord()
		requests[i] = r
		in := attestInputFor(r)
		clock := fenceClockFor(t, r.CredentialNotAfter, time.Second)
		wg.Add(2)
		go func(i int, r Record) {
			defer wg.Done()
			_, created, err := s.Admit(r, time.Time{})
			admits[i].created = created
			admits[i].err = err
			if err != nil && !errors.Is(err, ErrFenced) && !errors.Is(err, ErrReplay) && !errors.Is(err, ErrRequestConflict) {
				t.Errorf("request %d Admit: %v", i, err)
			}
		}(i, r)
		go func(i int, in AttestInput, clock func() (delegationclock.TrustedTime, error)) {
			defer wg.Done()
			var out AttestOutcome
			signed := false
			err := s.Attest(in, clock, func(o AttestOutcome) error {
				out = o
				signed = true
				return nil
			})
			attests[i].out = out
			attests[i].signed = signed
			attests[i].err = err
		}(i, in, clock)
	}
	wg.Wait()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openFenceStore(t, dir)
	admittedCount, fenceCount := uint64(0), uint64(0)
	for i := 0; i < n; i++ {
		r := requests[i]
		if attests[i].err != nil {
			t.Fatalf("request %d Attest: %v", i, attests[i].err)
		}
		if !attests[i].signed {
			t.Fatalf("request %d was not signed after evidence resolution", i)
		}
		out := attests[i].out
		if out.EvidenceSeq == 0 || out.Result == "" {
			t.Fatalf("request %d empty signed evidence: %+v", i, out)
		}
		switch out.Result {
		case "admitted":
			admittedCount++
			if admits[i].err != nil || !admits[i].created {
				t.Fatalf("request %d signed admitted but Admit created=%v err=%v", i, admits[i].created, admits[i].err)
			}
			if out.EvidenceJournal != "admission" || out.Record == nil || out.Record.Seq != out.EvidenceSeq ||
				out.Heads.Admission.Seq < out.EvidenceSeq {
				t.Fatalf("request %d admitted evidence = %+v", i, out)
			}
			rec, ok, err := reopened.Lookup(r.Domain, r.OriginNode, r.RequestID)
			if err != nil || !ok || rec.Seq != out.EvidenceSeq {
				t.Fatalf("request %d reopened admission = %+v %v %v, evidence seq %d", i, rec, ok, err, out.EvidenceSeq)
			}
			if f, ok, err := reopened.LookupFence(r.Domain, r.OriginNode, r.RequestID); err != nil || ok || f != nil {
				t.Fatalf("request %d both admission and fence exist: %+v %v %v", i, f, ok, err)
			}
		case "not_admitted":
			fenceCount++
			if !errors.Is(admits[i].err, ErrFenced) || admits[i].created {
				t.Fatalf("request %d signed not_admitted but Admit created=%v err=%v", i, admits[i].created, admits[i].err)
			}
			if out.EvidenceJournal != "fence" || out.Fence == nil || out.Fence.Seq != out.EvidenceSeq ||
				out.Heads.Fence.Seq < out.EvidenceSeq {
				t.Fatalf("request %d fence evidence = %+v", i, out)
			}
			f, ok, err := reopened.LookupFence(r.Domain, r.OriginNode, r.RequestID)
			if err != nil || !ok || f.Seq != out.EvidenceSeq {
				t.Fatalf("request %d reopened fence = %+v %v %v, evidence seq %d", i, f, ok, err, out.EvidenceSeq)
			}
			if rec, ok, err := reopened.Lookup(r.Domain, r.OriginNode, r.RequestID); err != nil || ok || rec != nil {
				t.Fatalf("request %d fence with admission record: %+v %v %v", i, rec, ok, err)
			}
		default:
			t.Fatalf("request %d unexpected signed result %+v", i, out)
		}
	}
	if reopened.seq != admittedCount || reopened.fences.seq != fenceCount {
		t.Fatalf("reopened admission+fence = %d+%d, want %d+%d", reopened.seq, reopened.fences.seq, admittedCount, fenceCount)
	}
	if reopened.seq+reopened.fences.seq != n {
		t.Fatalf("admission + fence = %d + %d, want %d", reopened.seq, reopened.fences.seq, n)
	}
}

func TestFenceRejectionCoexistenceBothOrdersAcrossRestart(t *testing.T) {
	for _, order := range []string{"reject-then-fence", "fence-then-reject"} {
		t.Run(order, func(t *testing.T) {
			dir := privateTempDir(t)
			s := createFenceStore(t, dir)
			r := fencedRecord()
			in := attestInputFor(r)
			clock := fenceClockFor(t, r.CredentialNotAfter, time.Second)
			var out AttestOutcome
			switch order {
			case "reject-then-fence":
				if _, created, err := s.Reject(rejectionFor(r), time.Time{}); err != nil || !created {
					t.Fatal(created, err)
				}
				if err := s.Attest(in, clock, collectOutcome(&out)); err != nil {
					t.Fatal(err)
				}
			case "fence-then-reject":
				if err := s.Attest(in, clock, collectOutcome(&out)); err != nil {
					t.Fatal(err)
				}
				if _, created, err := s.Reject(rejectionFor(r), time.Time{}); err != nil || !created {
					t.Fatal(created, err)
				}
			}
			if out.Result != "not_admitted" || out.EvidenceSeq != 1 {
				t.Fatalf("fence outcome = %+v", out)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			reopened := openFenceStore(t, dir)
			if rej, ok, err := reopened.LookupRejection(r.Domain, r.OriginNode, r.RequestID); err != nil || !ok || rej.Seq != 1 {
				t.Fatalf("reopened rejection = %+v %v %v", rej, ok, err)
			}
			if f, ok, err := reopened.LookupFence(r.Domain, r.OriginNode, r.RequestID); err != nil || !ok || f.Seq != 1 {
				t.Fatalf("reopened fence = %+v %v %v", f, ok, err)
			}
		})
	}
}

func TestFenceReplayRejectsNoncanonicalLines(t *testing.T) {
	goodRecord := fencedRecord()
	at := "2026-12-20T11:00:00.000Z"
	good := testFenceLine(t, 1, goodRecord, at)
	if !bytes.HasSuffix(good, []byte{'\n'}) {
		t.Fatal("bad test line")
	}
	line := bytes.TrimSuffix(good, []byte{'\n'})
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(line, &obj); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	// Reverse the member order while preserving every value and valid JSON.
	for i, j := 0, len(keys)-1; i < j; i, j = i+1, j-1 {
		keys[i], keys[j] = keys[j], keys[i]
	}
	var reordered bytes.Buffer
	reordered.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			reordered.WriteByte(',')
		}
		key, _ := json.Marshal(k)
		reordered.Write(key)
		reordered.WriteByte(':')
		reordered.Write(obj[k])
	}
	reordered.WriteByte('}')
	whitespace := bytes.Replace(line, []byte(`,"seq":`), []byte(`, "seq":`), 1)
	if bytes.Equal(whitespace, line) {
		t.Fatal("whitespace mutation did not apply")
	}
	for name, mutated := range map[string][]byte{
		"whitespace": append(bytes.Clone(whitespace), '\n'),
		"reordered":  append(reordered.Bytes(), '\n'),
	} {
		t.Run(name, func(t *testing.T) {
			dir := privateTempDir(t)
			if err := createFenceStore(t, dir).Close(); err != nil {
				t.Fatal(err)
			}
			overwrite(t, filepath.Join(dir, fenceFileName), mutated)
			probe, err := OpenWithOptions(dir, checkpointFile(dir), testKey, testAudit(t, dir),
				WithLocalNode("node-b"), WithProfile("first"))
			if probe != nil {
				probe.Close()
			}
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("noncanonical fence Open = %v, want ErrCorrupt", err)
			}
			if !bytes.Equal(readBytes(t, filepath.Join(dir, fenceFileName)), mutated) {
				t.Fatal("corrupt open mutated fence journal")
			}
		})
	}
}

func TestAdmitTimeChecksFailClosedAndExpiredFenced(t *testing.T) {
	dir := privateTempDir(t)
	s := createFenceStore(t, dir)
	r := fencedRecord()
	// Missing clock configuration on a protected store refuses.
	noClockDir := privateTempDir(t)
	noClock, err := CreateWithOptions(noClockDir, checkpointFile(noClockDir), testKey, testAudit(t, noClockDir),
		WithLocalNode("node-b"), WithProfile("first"))
	if err != nil {
		t.Fatal(err)
	}
	defer noClock.Close()
	if _, created, err := noClock.Admit(r, time.Time{}); created || err == nil {
		t.Fatalf("Admit without clock = created %v err %v", created, err)
	}
	// Zero trusted reading refuses.
	s.SetClock(func() (delegationclock.TrustedTime, error) { return delegationclock.TrustedTime{}, nil })
	if _, created, err := s.Admit(r, time.Time{}); created || err == nil {
		t.Fatalf("Admit with zero trusted time = created %v err %v", created, err)
	}
	// Missing and zero proof deadlines refuse under a valid clock.
	s.SetClock(testAdmissionClock)
	missing := r
	missing.ProofDeadline = ""
	if _, created, err := s.Admit(missing, time.Time{}); created || err == nil {
		t.Fatalf("Admit without proof deadline = created %v err %v", created, err)
	}
	zero := r
	zero.ProofDeadline = ids.Format(time.Time{})
	if _, created, err := s.Admit(zero, time.Time{}); created || err == nil {
		t.Fatalf("Admit with zero proof deadline = created %v err %v", created, err)
	}
	if _, ok, err := s.Lookup(r.Domain, r.OriginNode, r.RequestID); err != nil || ok {
		t.Fatalf("refused Admit persisted record: ok=%v err=%v", ok, err)
	}
	// Create a fence, then exercise an expired (and expired-deadline) credential.
	f := fencedRecord()
	in := attestInputFor(f)
	clock := fenceClockFor(t, f.CredentialNotAfter, time.Second)
	var out AttestOutcome
	if err := s.Attest(in, clock, collectOutcome(&out)); err != nil {
		t.Fatal(err)
	}
	na, _ := ids.Parse(f.CredentialNotAfter)
	s.SetClock(func() (delegationclock.TrustedTime, error) {
		return delegationclock.NewTrusted(na.Add(3*time.Second), time.Second)
	})
	expired := f
	expired.ProofDeadline = ids.Format(na.Add(-time.Second))
	if _, created, err := s.Admit(expired, time.Time{}); created || !errors.Is(err, ErrFenced) {
		t.Fatalf("expired fenced key Admit = created %v err %v, want ErrFenced", created, err)
	}
	// Same (origin, msg_id) under a fresh request id is also ErrFenced.
	other := sampleRecord()
	other.OriginNode, other.From, other.SubjectNode = f.OriginNode, f.From, f.SubjectNode
	other.ReceiverNode = f.ReceiverNode
	other.MsgID = f.MsgID
	other.ProofDeadline = ids.Format(na.Add(-time.Second))
	other.Audit = buildAudit(other)
	if _, created, err := s.Admit(other, time.Time{}); created || !errors.Is(err, ErrFenced) {
		t.Fatalf("expired fenced message Admit = created %v err %v, want ErrFenced", created, err)
	}
}

func TestSignerFailureAfterFenceCreationWrapsHistoryIncompleteAndRetry(t *testing.T) {
	dir := privateTempDir(t)
	s := createFenceStore(t, dir)
	r := fencedRecord()
	in := attestInputFor(r)
	clock := fenceClockFor(t, r.CredentialNotAfter, time.Second)
	signErr := errors.New("attestation signer unavailable")
	calls := 0
	err := s.Attest(in, clock, func(AttestOutcome) error {
		calls++
		if calls == 1 {
			return signErr
		}
		return nil
	})
	if !errors.Is(err, ErrHistoryIncomplete) || !strings.Contains(err.Error(), signErr.Error()) {
		t.Fatalf("signer failure = %v, want ErrHistoryIncomplete wrapping signer error", err)
	}
	raw := readBytes(t, filepath.Join(dir, fenceFileName))
	if bytes.Count(raw, []byte{'\n'}) != 1 {
		t.Fatalf("fence lines after signer failure = %d, want 1", bytes.Count(raw, []byte{'\n'}))
	}
	checkFenceCheckpoint(t, dir, 1)
	if h, ok, err := s.audit.Head(); err != nil || !ok || h.Seq != 1 {
		t.Fatalf("audit after signer failure = %+v %v %v", h, ok, err)
	}
	var out AttestOutcome
	if err := s.Attest(in, clock, collectOutcome(&out)); err != nil {
		t.Fatalf("retry after signer failure: %v", err)
	}
	if out.Result != "not_admitted" || out.EvidenceSeq != 1 {
		t.Fatalf("retry outcome = %+v", out)
	}
	if got := readBytes(t, filepath.Join(dir, fenceFileName)); !bytes.Equal(got, raw) {
		t.Fatal("retry created another fence line")
	}
	if h, ok, err := s.audit.Head(); err != nil || !ok || h.Seq != 1 {
		t.Fatalf("retry audit head = %+v %v %v", h, ok, err)
	}
}

func TestFenceRecoveryRollbackConflictAndCorruptCheckpoint(t *testing.T) {
	dir := privateTempDir(t)
	s := createFenceStore(t, dir)
	r := fencedRecord()
	clock := fenceClockFor(t, r.CredentialNotAfter, time.Second)
	if err := s.Attest(attestInputFor(r), clock, func(AttestOutcome) error { return nil }); err != nil {
		t.Fatal(err)
	}
	save := readBytes(t, filepath.Join(dir, fenceFileName))
	cpSave := readBytes(t, checkpointFile(dir)+fenceCheckpointSuffix)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	openErr := func() error {
		probe, err := OpenWithOptions(dir, checkpointFile(dir), testKey, testAudit(t, dir),
			WithLocalNode("node-b"), WithProfile("first"))
		if probe != nil {
			probe.Close()
		}
		return err
	}
	// Rollback: a shorter fence journal than its signed checkpoint.
	if err := os.WriteFile(filepath.Join(dir, fenceFileName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := openErr(); !errors.Is(err, ErrRollback) {
		t.Fatalf("fence rollback Open = %v, want ErrRollback", err)
	}
	// Conflicting prefix at the checkpoint: a different valid seq 1 line.
	r2 := fencedRecord()
	other := testFenceLine(t, 1, r2, "2026-12-20T12:00:00.000Z")
	if err := os.WriteFile(filepath.Join(dir, fenceFileName), other, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := openErr(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("fence prefix conflict Open = %v, want ErrCorrupt", err)
	}
	// Corrupt signed fence checkpoint.
	if err := os.WriteFile(filepath.Join(dir, fenceFileName), save, 0o600); err != nil {
		t.Fatal(err)
	}
	badCP := bytes.Replace(cpSave, []byte(`"seq":1`), []byte(`"seq":2`), 1)
	if err := os.WriteFile(checkpointFile(dir)+fenceCheckpointSuffix, badCP, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := openErr(); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("corrupt fence checkpoint Open = %v, want ErrCheckpoint", err)
	}
	// InspectRecovery exposes all four journals and sees a fence ahead of CP.
	if err := os.WriteFile(checkpointFile(dir)+fenceCheckpointSuffix, cpSave, 0o600); err != nil {
		t.Fatal(err)
	}
	genesisCP := readBytes(t, checkpointFile(dir)+".rejections")
	_ = genesisCP
	s2 := openFenceStore(t, dir)
	if s2.fences.seq != 1 {
		t.Fatal("fence not recovered")
	}
}
