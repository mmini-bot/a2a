package delegationadmission

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/ids"
)

func sampleRecord() Record {
	requestID := ids.UUIDv7()
	d := "sha256:" + strings.Repeat("ab", 32)
	r := Record{
		Domain: "example.test", OriginNode: "node-a", ReceiverNode: "node-b", SubjectNode: "node-c",
		Agent: "agent-a", Destination: "agent-b", RequestID: requestID,
		CredentialID: ids.UUIDv7(), CredentialIssuer: "hub", CredentialDigest: d,
		CredentialNotAfter: "2026-12-20T10:01:00.000Z", ProofID: ids.UUIDv7(), CallerKey: d[:39],
		MsgID: ids.UUIDv7(), From: "node-a", IdempotencyKey: requestID,
		ActionDigest: d, EnvelopeDigest: d, Heads: Heads{7, "sha256:" + strings.Repeat("3", 64), 3, "sha256:" + strings.Repeat("4", 64)},
		Receipt: json.RawMessage(`{"signed":true}`), AdmittedAt: "2026-12-20T10:00:00.000Z",
		ProofDeadline: "2026-12-20T10:01:00.000Z",
	}
	r.Audit = buildAudit(r)
	return r
}

func buildAudit(r Record) *delegationaudit.Event {
	ref, err := delegationaudit.CredentialReference(r.Domain, r.CredentialIssuer, r.CredentialID)
	if err != nil {
		panic(err)
	}
	return &delegationaudit.Event{
		EventTime: r.AdmittedAt, EventID: ids.UUIDv7(), ReceiverNode: r.ReceiverNode, AuthenticatedNode: r.OriginNode,
		AuthenticatedCaller: "agent-c", CallerKID: r.CallerKey, Issuer: r.CredentialIssuer, IssuerKID: "sha256:" + strings.Repeat("c", 32),
		RepresentedAgent: r.Agent, DestinationAgent: r.Destination, Operation: "send.task", MessageKind: "msg.task",
		RequestID: r.RequestID, MsgID: r.MsgID, ActionDigest: r.ActionDigest, CredentialReference: ref,
		RuleID: "rule-a", RosterSeq: r.Heads.RosterSeq, RosterDigest: r.Heads.RosterDigest,
		PolicySeq: r.Heads.PolicySeq, PolicyDigest: r.Heads.PolicyDigest, RevocationSequence: 2, FreshnessClass: "fresh",
		Decision: "admission", Reason: "allowed", VerificationStage: "commit",
	}
}

var auditTestKey = ed25519.NewKeyFromSeed([]byte(strings.Repeat("a", ed25519.SeedSize)))

func testAudit(t *testing.T, dir string) *delegationaudit.Stream {
	t.Helper()
	path := filepath.Join(dir+"-audit-checkpoint", "head")
	stream, err := delegationaudit.Open(dir+"-audit", path, auditTestKey)
	if errors.Is(err, delegationaudit.ErrMissing) {
		stream, err = delegationaudit.Create(dir+"-audit", path, auditTestKey)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := stream.Close(); err != nil {
			t.Error(err)
		}
	})
	return stream
}

var testKey = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))

func checkpointFile(dir string) string { return filepath.Join(dir, "protected", "checkpoint") }

func privateTempDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "journal")
}

func createTestStore(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := CreateWithOptions(dir, checkpointFile(dir), testKey, testAudit(t, dir), WithClock(testAdmissionClock))
	return trackStore(t, s, err)
}

func openTestStore(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := OpenWithOptions(dir, checkpointFile(dir), testKey, testAudit(t, dir), WithClock(testAdmissionClock))
	return trackStore(t, s, err)
}

func testAdmissionClock() (delegationclock.TrustedTime, error) {
	return delegationclock.NewTrusted(time.Date(2026, 12, 20, 10, 0, 30, 0, time.UTC), 0)
}

func recordsEqual(a, b *Record) bool {
	if a == nil || b == nil {
		return a == b
	}
	x, y := *a, *b
	x.ProofDeadline, y.ProofDeadline = "", ""
	return reflect.DeepEqual(&x, &y)
}

func trackStore(t *testing.T, s *Store, err error) *Store {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			t.Error(err)
		}
	})
	return s
}

func admitNew(t *testing.T, s *Store, r Record, seq uint64) *Record {
	t.Helper()
	got, created, err := s.Admit(r, time.Time{})
	r.Seq = seq
	if err != nil || !created || !recordsEqual(got, &r) {
		t.Fatalf("Admit = %+v, %v, %v", got, created, err)
	}
	return got
}

func checkLookup(t *testing.T, s *Store, r Record) {
	t.Helper()
	got, ok, err := s.Lookup(r.Domain, r.OriginNode, r.RequestID)
	if err != nil || !ok || !recordsEqual(got, &r) {
		t.Fatalf("Lookup = %+v, %v, %v", got, ok, err)
	}
	got.Audit.RuleID = "changed"
	got.Receipt[0] = '!'
}

func TestAdmission(t *testing.T) {
	s := createTestStore(t, filepath.Join(t.TempDir(), "store"))
	r := sampleRecord()
	r.Seq = 99
	if got, ok, err := s.Lookup(r.Domain, r.OriginNode, r.RequestID); got != nil || ok || err != nil {
		t.Fatalf("missing: %v %v %v", got, ok, err)
	}
	got := admitNew(t, s, r, 1)
	want := got.clone()
	got.Audit.RuleID = "changed"
	got.Receipt[0] = '!'
	r.Receipt[0] = '!'
	checkLookup(t, s, *want)
	r.Receipt = json.RawMessage(`{"other":true}`)
	r.Heads.PolicySeq++
	r.Audit = buildAudit(r)
	r.AdmittedAt = r.CredentialNotAfter
	retry, created, err := s.Admit(r, time.Now())
	if err != nil || created || !reflect.DeepEqual(retry, want) {
		t.Fatalf("retry: %+v %v %v", retry, created, err)
	}
	retry.Receipt[0] = '!'
	checkLookup(t, s, *want)
	r.EnvelopeDigest = "sha256:" + strings.Repeat("c", 64)
	if _, _, err := s.Admit(r, time.Time{}); !errors.Is(err, ErrReplay) {
		t.Fatal(err)
	}
}

func TestConflicts(t *testing.T) {
	s := createTestStore(t, privateTempDir(t))
	old := sampleRecord()
	admitNew(t, s, old, 1)
	for _, tc := range []struct {
		name   string
		change func(*Record)
		want   error
	}{
		{"same request and consumed credential and proof", func(r *Record) {
			*r = old
			r.MsgID = ids.UUIDv7()
			r.EnvelopeDigest = "sha256:" + strings.Repeat("c", 64)
		}, ErrReplay},
		{"same request and consumed credential with fresh proof", func(r *Record) {
			r.RequestID, r.CredentialID = old.RequestID, old.CredentialID
			r.EnvelopeDigest = "sha256:" + strings.Repeat("c", 64)
		}, ErrReplay},
		{"same request with fresh credential and proof", func(r *Record) {
			r.RequestID = old.RequestID
			r.SubjectNode = "node-d"
		}, ErrRequestConflict},
		{"same message with different envelope", func(r *Record) {
			r.MsgID = old.MsgID
			r.EnvelopeDigest = "sha256:" + strings.Repeat("c", 64)
		}, ErrRequestConflict},
		{"credential", func(r *Record) { r.CredentialID = old.CredentialID }, ErrReplay},
		{"proof", func(r *Record) { r.ProofID = old.ProofID }, ErrReplay},
		{"subject", func(r *Record) { r.OriginNode = "node-d"; r.From = "node-d"; r.RequestID = old.RequestID }, ErrRequestConflict},
		{"message", func(r *Record) { r.MsgID = old.MsgID }, ErrRequestConflict},
		{"idempotency", func(r *Record) { r.Domain = "other.test"; r.RequestID = old.RequestID }, ErrRequestConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := sampleRecord()
			tc.change(&r)
			r.IdempotencyKey = r.RequestID
			r.Audit = buildAudit(r)
			if got, created, err := s.Admit(r, time.Time{}); got != nil || created || !errors.Is(err, tc.want) {
				t.Fatalf("%v %v %v", got, created, err)
			}
		})
	}
	other := old
	other.Domain = "other.test"
	other.OriginNode, other.From = "other", "other"
	other.Audit = buildAudit(other)
	admitNew(t, s, other, 2)
}

func TestValidation(t *testing.T) {
	s := createTestStore(t, privateTempDir(t))
	for name, change := range map[string]func(*Record){
		"domain space":      func(r *Record) { r.Domain = "example test" },
		"offset":            func(r *Record) { r.CredentialNotAfter = "2026-12-20T10:01:00.000+00:00" },
		"comma":             func(r *Record) { r.AdmittedAt = "2026-12-20T10:00:00,000Z" },
		"same IDs":          func(r *Record) { r.MsgID = r.RequestID },
		"key mismatch":      func(r *Record) { r.IdempotencyKey = r.MsgID },
		"credential token":  func(r *Record) { r.CredentialID = "cred" },
		"proof token":       func(r *Record) { r.ProofID = "proof" },
		"credential case":   func(r *Record) { r.CredentialID = "AAAAAAAA-aaaa-7aaa-8aaa-aaaaaaaaaaaa" },
		"proof case":        func(r *Record) { r.ProofID = "AAAAAAAA-aaaa-7aaa-8aaa-aaaaaaaaaaaa" },
		"domain":            func(r *Record) { r.Domain = "" },
		"utf8":              func(r *Record) { r.Domain = "\xff" },
		"length":            func(r *Record) { r.Domain = strings.Repeat("a", 129) },
		"from":              func(r *Record) { r.From = "agent-a@node-a" },
		"origin":            func(r *Record) { r.OriginNode = "" },
		"origin mismatch":   func(r *Record) { r.From = "node-d" },
		"receiver":          func(r *Record) { r.ReceiverNode = "" },
		"subject":           func(r *Record) { r.SubjectNode = "" },
		"agent":             func(r *Record) { r.Agent = "" },
		"request":           func(r *Record) { r.RequestID, r.IdempotencyKey = "bad", "bad" },
		"message":           func(r *Record) { r.MsgID = "bad" },
		"idempotency":       func(r *Record) { r.IdempotencyKey = "bad" },
		"credential digest": func(r *Record) { r.CredentialDigest = r.CallerKey },
		"action":            func(r *Record) { r.ActionDigest = "bad" },
		"envelope":          func(r *Record) { r.EnvelopeDigest = "bad" },
		"roster":            func(r *Record) { r.Heads.RosterDigest = "bad" },
		"policy":            func(r *Record) { r.Heads.PolicyDigest = "bad" },
		"caller":            func(r *Record) { r.CallerKey = r.ActionDigest },
		"credential":        func(r *Record) { r.CredentialID = "a b" },
		"proof":             func(r *Record) { r.ProofID = "a\x00" },
		"destination":       func(r *Record) { r.Destination = "" },
		"issuer":            func(r *Record) { r.CredentialIssuer = strings.Repeat("a", 129) },
		"expiry":            func(r *Record) { r.CredentialNotAfter = "bad" },
		"admission":         func(r *Record) { r.AdmittedAt = "bad" },
		"missing":           func(r *Record) { r.Receipt = nil },
		"array":             func(r *Record) { r.Receipt = []byte("[]") },
		"broken":            func(r *Record) { r.Receipt = []byte("{") },
		"large":             func(r *Record) { r.Receipt = []byte("{" + strings.Repeat(" ", 65535) + "}") },
	} {
		t.Run(name, func(t *testing.T) {
			r := sampleRecord()
			change(&r)
			if _, created, err := s.Admit(r, time.Time{}); created || !errors.Is(err, ErrInvalid) {
				t.Fatalf("%v %v", created, err)
			}
		})
	}
	admitNew(t, s, sampleRecord(), 1)
}

func TestReopen(t *testing.T) {
	for _, tail := range []string{"normal", "torn", "missing newline"} {
		t.Run(tail, func(t *testing.T) {
			dir := privateTempDir(t)
			s := createTestStore(t, dir)
			first := admitNew(t, s, sampleRecord(), 1)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "admission.journal")
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			want := string(data)
			switch tail {
			case "torn":
				data = append(data, `{"seq":2`...)
			case "missing newline":
				data = data[:len(data)-1]
			}
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			s = openTestStore(t, dir)
			repaired, err := os.ReadFile(path)
			if err != nil || string(repaired) != want || s.size != int64(len(want)) || s.end != s.size {
				t.Fatalf("after Open: bytes=%d size=%d end=%d want=%d err=%v", len(repaired), s.size, s.end, len(want), err)
			}
			checkLookup(t, s, *first)
			conflict := sampleRecord()
			conflict.ProofID = first.ProofID
			if _, _, err := s.Admit(conflict, time.Time{}); !errors.Is(err, ErrReplay) {
				t.Fatal(err)
			}
			second := admitNew(t, s, sampleRecord(), 2)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s = openTestStore(t, dir)
			checkLookup(t, s, *first)
			checkLookup(t, s, *second)
		})
	}
}

func TestAppendRollbackFailure(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "journal")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	s := &Store{journalState: journalState{file: f}}
	if err := s.appendRecord(sampleRecord()); !errors.Is(err, os.ErrClosed) || !strings.Contains(err.Error(), "needs reopen") {
		t.Fatalf("failed rollback: %v", err)
	}
}

func TestCorrupt(t *testing.T) {
	a, b := sampleRecord(), sampleRecord()
	a.Seq, b.Seq = 1, 2
	line := func(r Record) string {
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw) + "\n"
	}
	dup, gap := b, b
	dup.ProofID = a.ProofID
	gap.Seq = 3
	for name, body := range map[string]string{
		"tail":      line(a) + "{}",
		"middle":    line(a) + "bad\n" + line(b),
		"duplicate": line(a) + line(dup),
		"gap":       line(a) + line(gap),
	} {
		t.Run(name, func(t *testing.T) {
			dir := privateTempDir(t)
			if err := createTestStore(t, dir).Close(); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "admission.journal"), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(dir, checkpointFile(dir), testKey, testAudit(t, dir)); !errors.Is(err, ErrCorrupt) {
				t.Fatal(err)
			}
		})
	}
}

func TestConcurrentAdmission(t *testing.T) {
	for _, mode := range []string{"proof", "identical"} {
		t.Run(mode, func(t *testing.T) {
			s := createTestStore(t, privateTempDir(t))
			base := sampleRecord()
			type result struct {
				created bool
				err     error
			}
			results := make(chan result, 100)
			for range 100 {
				go func() {
					r := base
					if mode == "proof" {
						r = sampleRecord()
						r.ProofID = base.ProofID
					}
					_, created, err := s.Admit(r, time.Time{})
					results <- result{created, err}
				}()
			}
			count := 0
			for range 100 {
				res := <-results
				if res.created {
					count++
				}
				var want error
				if !res.created && mode == "proof" {
					want = ErrReplay
				}
				if !errors.Is(res.err, want) {
					t.Errorf("created=%v error=%v", res.created, res.err)
				}
			}
			if count != 1 {
				t.Fatalf("created %d", count)
			}
		})
	}
}

func TestStaleWriter(t *testing.T) {
	dir := privateTempDir(t)
	a, b := createTestStore(t, dir), openTestStore(t, dir)
	first := admitNew(t, a, sampleRecord(), 1)
	if _, created, err := b.Admit(sampleRecord(), time.Time{}); created || err == nil {
		t.Fatal("stale writer accepted a claim")
	}
	checkLookup(t, openTestStore(t, dir), *first)
}

func TestStaleWriterAfterTornTail(t *testing.T) {
	dir := privateTempDir(t)
	if err := createTestStore(t, dir).Close(); err != nil {
		t.Fatal(err)
	}
	first, second := sampleRecord(), sampleRecord()
	first.Seq, second.Seq = 1, 2
	line, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	next, err := json.Marshal(second)
	if err != nil {
		t.Fatal(err)
	}
	// Match the full encoded append, including its newline.
	torn := append(next[:len(next)-1], ' ', ' ')
	data := append(append(line, '\n'), torn...)
	path := filepath.Join(dir, "admission.journal")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	a, b := openTestStore(t, dir), openTestStore(t, dir)
	admitNew(t, b, second, 2)
	if b.size != int64(len(data)) {
		t.Fatalf("size after append = %d, want original size %d", b.size, len(data))
	}
	if _, created, err := a.Admit(sampleRecord(), time.Time{}); created || err == nil || !strings.Contains(err.Error(), "reopen store") {
		t.Fatalf("stale Admit: created=%v err=%v", created, err)
	}
	reopened := openTestStore(t, dir)
	checkLookup(t, reopened, first)
	checkLookup(t, reopened, second)
}

func TestAuditBinding(t *testing.T) {
	other := "sha256:" + strings.Repeat("f", 64)
	for name, change := range map[string]func(*delegationaudit.Event){
		"receiver":      func(e *delegationaudit.Event) { e.ReceiverNode = "node-d" },
		"origin":        func(e *delegationaudit.Event) { e.AuthenticatedNode = "node-d" },
		"caller":        func(e *delegationaudit.Event) { e.CallerKID = e.IssuerKID },
		"issuer":        func(e *delegationaudit.Event) { e.Issuer = "other" },
		"agent":         func(e *delegationaudit.Event) { e.RepresentedAgent = e.AuthenticatedCaller },
		"destination":   func(e *delegationaudit.Event) { e.DestinationAgent = e.RepresentedAgent },
		"request":       func(e *delegationaudit.Event) { e.RequestID = ids.UUIDv7() },
		"message":       func(e *delegationaudit.Event) { e.MsgID = ids.UUIDv7() },
		"action":        func(e *delegationaudit.Event) { e.ActionDigest = other },
		"reference":     func(e *delegationaudit.Event) { e.CredentialReference = other },
		"roster seq":    func(e *delegationaudit.Event) { e.RosterSeq++ },
		"roster digest": func(e *delegationaudit.Event) { e.RosterDigest = other },
		"policy seq":    func(e *delegationaudit.Event) { e.PolicySeq++ },
		"policy digest": func(e *delegationaudit.Event) { e.PolicyDigest = other },
		"decision":      func(e *delegationaudit.Event) { e.Decision = "denial" },
		"stage":         func(e *delegationaudit.Event) { e.VerificationStage = "proof" },
	} {
		t.Run(name, func(t *testing.T) {
			dir := privateTempDir(t)
			s := createTestStore(t, dir)
			r := sampleRecord()
			change(r.Audit)
			if err := r.Audit.Validate(); err != nil {
				t.Fatal(err)
			}
			if _, created, err := s.Admit(r, time.Time{}); created || !errors.Is(err, ErrInvalid) {
				t.Fatal(created, err)
			}
			checkCheckpoint(t, dir, 0)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			r.Seq = 1
			raw, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			raw = append(raw, '\n')
			cp := readBytes(t, checkpointFile(dir))
			overwrite(t, s.file.Name(), raw)
			expectOpenError(t, dir, ErrCorrupt)
			if string(readBytes(t, s.file.Name())) != string(raw) || string(cp) != string(readBytes(t, checkpointFile(dir))) {
				t.Fatal("evidence changed")
			}
			if _, ok, err := s.audit.Head(); err != nil || ok {
				t.Fatal(ok, err)
			}
		})
	}
}
