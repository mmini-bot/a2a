package hub

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

func sealed(t *testing.T, id, from, to, ct string, deadline time.Time) json.RawMessage {
	t.Helper()
	raw := []byte(`{"msg_id":"` + id + `","from":"` + from + `","to":"` + to +
		`","deadline":"` + deadline.UTC().Format(time.RFC3339Nano) +
		`","payload":{"enc":"x25519-chacha20poly1305","rcpt_key":"k","ct":"` + ct + `"}}`)
	if strings.Contains(ct, `"`) {
		t.Fatal("ciphertext fixture must not contain a quote")
	}
	return raw
}

func TestPutReturnsTheSameCiphertextBytes(t *testing.T) {
	m := openBox(t)
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ct := "Q0lQSEVSVEVYVC1OT1QtUExBSU5URVhU"
	raw := sealed(t, "m-1", "node-a", "node-b", ct, now.Add(time.Hour))
	if err := m.Put(raw, now); err != nil {
		t.Fatal(err)
	}
	if err := m.Put(raw, now); err != nil {
		t.Fatal("a repeat of the same bytes should be idempotent:", err)
	}
	got, err := m.List("node-b", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !bytes.Equal(got[0], raw) {
		t.Fatalf("fetch = %s, want the deposited bytes %s", got, raw)
	}
	found, err := StoredCiphertext(got[0])
	if err != nil || found != ct {
		t.Fatalf("ciphertext = %q, %v", found, err)
	}
	if bytes.Contains(got[0], []byte("plaintext")) || bytes.Contains(got[0], []byte("secret-payload")) {
		t.Fatal("the mailbox introduced plaintext that was not in the deposit")
	}
	other, err := m.List("node-a", now)
	if err != nil || len(other) != 0 {
		t.Fatalf("a fetch by the sender saw %d envelopes", len(other))
	}
}

func TestAckDoesNotDeleteAnotherRecipientsMail(t *testing.T) {
	m := openBox(t)
	now := time.Now().UTC()
	raw := sealed(t, "m-2", "node-a", "node-b", "Y2lwaGVy", now.Add(time.Hour))
	if err := m.Put(raw, now); err != nil {
		t.Fatal(err)
	}
	if err := m.Ack("node-a", []Ref{{From: "node-a", MsgID: "m-2"}}); err != nil {
		t.Fatal(err)
	}
	got, err := m.List("node-b", now)
	if err != nil || len(got) != 1 {
		t.Fatalf("ack by the wrong node removed the envelope: %v len %d", err, len(got))
	}
	if err := m.Ack("node-b", []Ref{{From: "node-a", MsgID: "m-2"}}); err != nil {
		t.Fatal(err)
	}
	got, err = m.List("node-b", now)
	if err != nil || len(got) != 0 {
		t.Fatalf("recipient ack left %d envelopes (%v)", len(got), err)
	}
}

func TestRejectsOpenPayloadFullMailboxAndStaleDeadline(t *testing.T) {
	m := openBox(t)
	now := time.Now().UTC()
	open := json.RawMessage(`{"msg_id":"m-3","from":"node-a","to":"node-b","deadline":"2026-12-18T12:00:00Z","payload":{"text":"secret-payload"}}`)
	if err := m.Put(open, now); err != ErrBadEnvelope {
		t.Fatalf("an envelope with no ciphertext: %v", err)
	}
	past := sealed(t, "m-4", "node-a", "node-b", "Y2lwaGVy", now.Add(-time.Minute))
	if err := m.Put(past, now); err != ErrWindow {
		t.Fatalf("past deadline: %v", err)
	}
	far := sealed(t, "m-5", "node-a", "node-b", "Y2lwaGVy", now.Add(MaxRetain+time.Hour))
	if err := m.Put(far, now); err != ErrWindow {
		t.Fatalf("deadline past the retention cap: %v", err)
	}
	for i := 0; i < MaxEnvelopesPerRecipient; i++ {
		id := "m-full-" + string(rune('a'+i/26)) + string(rune('a'+i%26))
		raw := sealed(t, id, "node-a", "node-b", "Y2lwaGVy", now.Add(time.Hour))
		if err := m.Put(raw, now); err != nil {
			t.Fatal(err)
		}
	}
	extra := sealed(t, "m-overflow", "node-a", "node-b", "Y2lwaGVy", now.Add(time.Hour))
	if err := m.Put(extra, now); err != ErrFull {
		t.Fatalf("over cap: %v", err)
	}
	other := sealed(t, "m-other", "node-a", "node-c", "Y2lwaGVy", now.Add(time.Hour))
	if err := m.Put(other, now); err != nil {
		t.Fatal("a different recipient should not share the cap:", err)
	}
}

func TestMailboxByteCapAndFreedCapacity(t *testing.T) {
	m := openBox(t)
	now := time.Now().UTC()
	ct := strings.Repeat("A", 950_000)
	for i := 0; i < 9; i++ {
		raw := sealed(t, fmt.Sprintf("m-byte-%d", i), "node-a", "node-b", ct, now.Add(time.Hour))
		if len(raw) > MaxEnvelopeBytes {
			t.Fatalf("fixture envelope %d is %d bytes", i, len(raw))
		}
		err := m.Put(raw, now)
		if i < 8 && err != nil {
			t.Fatalf("deposit %d inside byte cap: %v", i+1, err)
		}
		if i == 8 && err != ErrFull {
			t.Fatalf("deposit past byte cap: %v", err)
		}
	}
	other := sealed(t, "m-byte-other", "node-a", "node-c", "Y2lwaGVy", now.Add(time.Hour))
	if err := m.Put(other, now); err != nil {
		t.Fatalf("another recipient shares the byte cap: %v", err)
	}
	if err := m.Ack("node-b", []Ref{{From: "node-a", MsgID: "m-byte-0"}}); err != nil {
		t.Fatal(err)
	}
	replacement := sealed(t, "m-byte-8", "node-a", "node-b", ct, now.Add(time.Hour))
	if err := m.Put(replacement, now); err != nil {
		t.Fatalf("deposit after freeing capacity: %v", err)
	}
}

func TestSweepDropsExpiredDeposits(t *testing.T) {
	m := openBox(t)
	now := time.Now().UTC()
	raw := sealed(t, "m-6", "node-a", "node-b", "Y2lwaGVy", now.Add(time.Minute))
	if err := m.Put(raw, now); err != nil {
		t.Fatal(err)
	}
	n, err := m.Sweep(now.Add(2 * time.Minute))
	if err != nil || n != 1 {
		t.Fatalf("sweep removed %d (%v)", n, err)
	}
	got, err := m.List("node-b", now.Add(2*time.Minute))
	if err != nil || len(got) != 0 {
		t.Fatalf("expired deposit still listed: %d %v", len(got), err)
	}
}

func TestPutKeepsWhitespaceAndMarkupBytes(t *testing.T) {
	m := openBox(t)
	now := time.Now().UTC()
	dl := now.Add(time.Hour).Format(time.RFC3339Nano)
	raw := json.RawMessage("{\n  \"msg_id\": \"m-ws\", \"from\": \"node-a\", \"to\": \"node-b\", \"deadline\": \"" + dl + "\",\n  \"payload\": {\"ct\": \"abc<&>\"}\n}\n")
	if err := m.Put(raw, now); err != nil {
		t.Fatal(err)
	}
	got, err := m.List("node-b", now)
	if err != nil || len(got) != 1 || !bytes.Equal(got[0], raw) {
		t.Fatalf("stored bytes changed: %s (%v)", got, err)
	}
}

func TestAckOneSenderLeavesTheOtherCopy(t *testing.T) {
	m := openBox(t)
	now := time.Now().UTC()
	a := sealed(t, "m-same", "node-a", "node-c", "Y2lwaGVyLWE", now.Add(time.Hour))
	b := sealed(t, "m-same", "node-b", "node-c", "Y2lwaGVyLWI", now.Add(time.Hour))
	if err := m.Put(a, now); err != nil {
		t.Fatal(err)
	}
	if err := m.Put(b, now.Add(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if err := m.Ack("node-c", []Ref{{From: "node-a", MsgID: "m-same"}}); err != nil {
		t.Fatal(err)
	}
	got, err := m.List("node-c", now)
	if err != nil || len(got) != 1 || !bytes.Equal(got[0], b) {
		t.Fatalf("ack of node-a removed node-b's copy: %s %v", got, err)
	}
}

func TestSameMessageIDFromTwoSenders(t *testing.T) {
	m := openBox(t)
	now := time.Now().UTC()
	a := sealed(t, "m-same", "node-a", "node-c", "Y2lwaGVyLWE", now.Add(time.Hour))
	b := sealed(t, "m-same", "node-b", "node-c", "Y2lwaGVyLWI", now.Add(time.Hour))
	if err := m.Put(a, now); err != nil {
		t.Fatal(err)
	}
	if err := m.Put(b, now); err != nil {
		t.Fatal(err)
	}
	got, err := m.List("node-c", now)
	if err != nil || len(got) != 2 {
		t.Fatalf("two senders, one id: %d %v", len(got), err)
	}
}

func TestConflictOnDifferentBytes(t *testing.T) {
	dir := t.TempDir()
	m, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	a := sealed(t, "m-7", "node-a", "node-b", "Y2lwaGVyLWE", now.Add(time.Hour))
	b := sealed(t, "m-7", "node-a", "node-b", "Y2lwaGVyLWI", now.Add(time.Hour))
	if err := m.Put(a, now); err != nil {
		t.Fatal(err)
	}
	if err := m.Put(b, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("different bytes under one id: %v", err)
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := again.List("node-b", now)
	if err != nil || len(got) != 1 || !bytes.Equal(got[0], a) {
		t.Fatalf("conflict replaced the stored envelope: %s %v", got, err)
	}
	// The index still says A. Replace the file with B without telling the
	// index. An identical put of A used to succeed after a directory sync
	// and never read the file. It must not succeed while the file differs.
	path := m.file("node-a", "node-b", "m-7")
	swapped, err := json.Marshal(record{
		EnvelopeB64: base64.StdEncoding.EncodeToString(b),
		From:        "node-a", To: "node-b", MsgID: "m-7",
		Deadline: now.Add(time.Hour), DepositedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, swapped, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.Put(a, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("identical put with different file bytes: %v", err)
	}
	fresh, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err = fresh.List("node-b", now)
	if err != nil || len(got) != 1 || !bytes.Equal(got[0], b) {
		t.Fatalf("the differing file was replaced or lost: %s %v", got, err)
	}
}

func TestPutDoesNotReplaceAnUnreadableFile(t *testing.T) {
	m := openBox(t)
	now := time.Now().UTC()
	a := sealed(t, "m-unread", "node-a", "node-b", "Y2lwaGVyLWE", now.Add(time.Hour))
	if err := m.Put(a, now); err != nil {
		t.Fatal(err)
	}
	path := m.file("node-a", "node-b", "m-unread")
	// The index still holds A. A directory at the file path cannot be read.
	// An identical put used to return success without reading it.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	err := m.Put(a, now)
	var pathErr *os.PathError
	if err == nil || errors.Is(err, ErrConflict) || !errors.As(err, &pathErr) {
		t.Fatalf("identical put of an unreadable file: %v", err)
	}
	info, statErr := os.Stat(path)
	if statErr != nil || !info.IsDir() {
		t.Fatalf("Put replaced the unreadable path: %v", statErr)
	}
}

func TestPutSyncFailureStaysVisible(t *testing.T) {
	m := openBox(t)
	now := time.Now().UTC()
	a := sealed(t, "m-sync", "node-a", "node-b", "Y2lwaGVyLWE", now.Add(time.Hour))
	b := sealed(t, "m-sync", "node-a", "node-b", "Y2lwaGVyLWI", now.Add(time.Hour))
	restore := fsutil.InjectDirSyncFailure(m.dir, errors.New("sync failed"))
	err := m.Put(a, now)
	restore()
	if fsutil.PlatformDurability() != fsutil.DurabilityFull {
		t.Skip("this platform does not fail a directory sync")
	}
	if err == nil {
		t.Fatal("injected directory sync failure did not fail Put")
	}
	got, listErr := m.List("node-b", now)
	if listErr != nil || len(got) != 1 || !bytes.Equal(got[0], a) {
		t.Fatalf("deposit that landed was missing from the index: %s %v", got, listErr)
	}
	if err := m.Put(b, now); err != ErrConflict {
		t.Fatalf("a later different deposit replaced the landed file: %v", err)
	}
	if err := m.Put(a, now); err != nil {
		t.Fatalf("identical retry after the sync recovered: %v", err)
	}
}

func TestIndexedPutFailsWhenTheFileIsMissing(t *testing.T) {
	m := openBox(t)
	now := time.Now().UTC()
	a := sealed(t, "m-gone", "node-a", "node-b", "Y2lwaGVyLWE", now.Add(time.Hour))
	if err := m.Put(a, now); err != nil {
		t.Fatal(err)
	}
	path := m.file("node-a", "node-b", "m-gone")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := m.Put(a, now); !os.IsNotExist(err) {
		t.Fatalf("indexed put of a missing file: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the missing file was recreated: %v", err)
	}
}

func TestIndexedPutRejectsAMalformedFile(t *testing.T) {
	m := openBox(t)
	now := time.Now().UTC()
	a := sealed(t, "m-bad", "node-a", "node-b", "Y2lwaGVyLWE", now.Add(time.Hour))
	if err := m.Put(a, now); err != nil {
		t.Fatal(err)
	}
	path := m.file("node-a", "node-b", "m-bad")
	garbage := []byte("{not-a-record")
	if err := os.WriteFile(path, garbage, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.Put(a, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("indexed put of a malformed file: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, garbage) {
		t.Fatalf("the malformed file was replaced: %q %v", got, err)
	}
}

func TestUnindexedUnreadableFileIsNotIndexed(t *testing.T) {
	m := openBox(t)
	now := time.Now().UTC()
	a := sealed(t, "m-blind", "node-a", "node-b", "Y2lwaGVyLWE", now.Add(time.Hour))
	if err := m.Put(a, now); err != nil {
		t.Fatal(err)
	}
	path := m.file("node-a", "node-b", "m-blind")
	m.recs = nil
	m.loaded = true
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	err := m.Put(a, now)
	var pathErr *os.PathError
	if err == nil || errors.Is(err, ErrConflict) || !errors.As(err, &pathErr) {
		t.Fatalf("unindexed unreadable file: %v", err)
	}
	if _, ok := m.lookup("node-a", "node-b", "m-blind"); ok {
		t.Fatal("a failed read left an index entry")
	}
}

func TestIndexMissDoesNotRememberWhenTheSecondReadFails(t *testing.T) {
	m := openBox(t)
	now := time.Now().UTC()
	a := sealed(t, "m-second", "node-a", "node-b", "Y2lwaGVyLWE", now.Add(time.Hour))
	b := sealed(t, "m-second", "node-a", "node-b", "Y2lwaGVyLWI", now.Add(time.Hour))
	if err := m.Put(a, now); err != nil {
		t.Fatal(err)
	}
	path := m.file("node-a", "node-b", "m-second")
	swapped, err := json.Marshal(record{
		EnvelopeB64: base64.StdEncoding.EncodeToString(b),
		From:        "node-a", To: "node-b", MsgID: "m-second",
		Deadline: now.Add(time.Hour), DepositedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Both cases pass the first read, which sees the stored file, and fail
	// the read inside confirmStored. Remembering before that second read
	// would leave an index entry.
	for _, second := range []struct {
		name string
		body []byte
		err  error
	}{
		{name: "changed file", body: swapped},
		{name: "read error", err: errors.New("injected read failure")},
	} {
		t.Run(second.name, func(t *testing.T) {
			m.recs = nil
			m.loaded = true
			orig := readHubFile
			n := 0
			readHubFile = func(name string) ([]byte, error) {
				if name == path {
					n++
					if n > 1 {
						return second.body, second.err
					}
				}
				return orig(name)
			}
			t.Cleanup(func() { readHubFile = orig })
			err := m.Put(a, now)
			if second.err == nil {
				if !errors.Is(err, ErrConflict) {
					t.Fatalf("second read of a different file: %v", err)
				}
			} else if err == nil || errors.Is(err, ErrConflict) {
				t.Fatalf("second read error: %v", err)
			}
			if _, ok := m.lookup("node-a", "node-b", "m-second"); ok {
				t.Fatal("a failed second read left an index entry")
			}
		})
	}
}

func TestIndexMissDoesNotRememberAFailedSync(t *testing.T) {
	m := openBox(t)
	now := time.Now().UTC()
	a := sealed(t, "m-sync-miss", "node-a", "node-b", "Y2lwaGVyLWE", now.Add(time.Hour))
	if err := m.Put(a, now); err != nil {
		t.Fatal(err)
	}
	// The file is on disk. Drop the index so the next put takes the miss path,
	// reads the matching file, and then fails the directory sync.
	m.recs = nil
	m.loaded = true
	restore := fsutil.InjectDirSyncFailure(m.dir, errors.New("sync failed"))
	err := m.Put(a, now)
	restore()
	if fsutil.PlatformDurability() != fsutil.DurabilityFull {
		t.Skip("this platform does not fail a directory sync")
	}
	if err == nil {
		t.Fatal("directory sync failure after a matching read-back was success")
	}
	if _, ok := m.lookup("node-a", "node-b", "m-sync-miss"); ok {
		t.Fatal("a failed confirmation left an index entry")
	}
}

func openBox(t *testing.T) *Mailbox {
	t.Helper()
	m, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPutReportsDurabilityOnWriteAndConfirmation(t *testing.T) {
	for _, noSync := range []bool{false, true} {
		if noSync {
			defer fsutil.InjectNoDirSync()()
		}
		m := openBox(t)
		now := time.Now()
		raw := sealed(t, "m-grade", "node-a", "node-b", "YQ", now.Add(time.Hour))
		for _, step := range []string{"write", "indexed duplicate", "unindexed duplicate"} {
			if step == "unindexed duplicate" {
				m.recs = nil
			}
			grade, err := m.PutWithDurability(raw, now)
			if err != nil || grade != fsutil.PlatformDurability() {
				t.Fatalf("%s: grade=%v, want %v, error=%v", step, grade, fsutil.PlatformDurability(), err)
			}
		}
	}
}

func TestMailboxGenerationPersistsAndResetsOnReplacement(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "hub")
	m1, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	g1 := m1.Generation()
	if g1 == "" {
		t.Fatal("mailbox has no generation")
	}
	m2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if m2.Generation() != g1 {
		t.Fatalf("reopening the same mailbox changed generation: %q -> %q", g1, m2.Generation())
	}
	if err := os.Rename(dir, dir+".lost"); err != nil {
		t.Fatal(err)
	}
	m3, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if m3.Generation() == g1 || m3.Generation() == "" {
		t.Fatalf("a replacement mailbox kept generation %q", m3.Generation())
	}
}

func TestOpenSyncsMailboxParent(t *testing.T) {
	if fsutil.PlatformDurability() != fsutil.DurabilityFull {
		t.Skip("directory sync failure injection requires directory sync support")
	}
	parent := t.TempDir()
	dir := filepath.Join(parent, "hub")
	fail := errors.New("parent sync")
	restore := fsutil.InjectDirSyncFailure(parent, fail)
	for range 2 {
		if _, err := Open(dir); !errors.Is(err, fail) {
			t.Errorf("Open without durable directory entry: %v", err)
		}
	}
	restore()
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
}
