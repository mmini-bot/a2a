package delegationintents

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

func TestFollowupIntentsCreateOpenAppendInspect(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "state", "delegation-intents")
	cp := filepath.Join(root, "protected", "delegation-intents.head")
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	s, err := Create(dir, cp, key)
	if err != nil {
		t.Fatal(err)
	}
	// Empty genesis store has no entries and the signed genesis digest.
	seq, err := InspectGenesis(dir, cp, key)
	if err != nil || seq != 0 {
		t.Fatalf("genesis inspect = %d, %v", seq, err)
	}
	if seq, err := s.Append("preparing", map[string]any{"request_id": "r1", "attempt": 1}); err != nil || seq != 1 {
		t.Fatalf("append = %d, %v", seq, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	cpBefore, err := os.ReadFile(cp)
	if err != nil {
		t.Fatal(err)
	}
	if seq, err := InspectGenesis(dir, cp, key); err != nil || seq != 1 {
		t.Fatalf("non-genesis inspect = %d, %v", seq, err)
	}
	cpAfter, err := os.ReadFile(cp)
	if err != nil {
		t.Fatal(err)
	}
	if string(cpBefore) != string(cpAfter) {
		t.Fatal("InspectGenesis mutates the checkpoint")
	}
	s, err = Open(dir, cp, key)
	if err != nil {
		t.Fatal(err)
	}
	if seq, err := s.Sequence(); err != nil || seq != 1 {
		t.Fatalf("reopened sequence = %d, %v", seq, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// A torn tail is rejected without mutation.
	journal := filepath.Join(dir, "intents.journal")
	raw, err := os.ReadFile(journal)
	if err != nil {
		t.Fatal(err)
	}
	put := append(append([]byte(nil), raw...), []byte(`{"seq":2`)...)
	if err := os.WriteFile(journal, put, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectGenesis(dir, cp, key); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("torn journal inspect = %v, want corrupt", err)
	}
	after, err := os.ReadFile(journal)
	if err != nil || string(after) != string(put) {
		t.Fatal("InspectGenesis truncated the journal")
	}
}

func TestFollowupIntentsCreateRetry(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "state", "delegation-intents")
	cp := filepath.Join(root, "protected", "delegation-intents.head")
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	failure := errors.New("sync failed")
	restore := fsutil.InjectFileSyncFailure(filepath.Dir(cp), failure)
	_, err := Create(dir, cp, key)
	restore()
	if !errors.Is(err, failure) {
		t.Fatalf("create failure = %v", err)
	}
	if _, err := Create(dir, cp, key); err != nil {
		t.Fatalf("create retry = %v", err)
	}
}

func TestIntentsCanonicalSerializationSensitiveCharacters(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "state", "delegation-intents")
	cp := filepath.Join(root, "protected", "delegation-intents.head")
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	s, err := Create(dir, cp, key)
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{
		"text":   "<tag>&>\u2028\u2029",
		"nested": []any{"<", ">"},
	}
	if seq, err := s.Append("preparing", payload); err != nil || seq != 1 {
		t.Fatalf("append = %d, %v", seq, err)
	}
	journal := filepath.Join(dir, "intents.journal")
	raw, err := os.ReadFile(journal)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range [][]byte{[]byte("<tag>&>"), []byte("\u2028"), []byte("\u2029")} {
		if !bytes.Contains(raw, want) {
			t.Fatalf("journal does not contain canonical bytes %q: %s", want, raw)
		}
	}
	for _, forbidden := range []string{`\u003c`, `\u003e`, `\u0026`, `\u2028`, `\u2029`} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatalf("journal contains escaped %s: %s", forbidden, raw)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if seq, err := InspectGenesis(dir, cp, key); err != nil || seq != 1 {
		t.Fatalf("inspect after sensitive payload = %d, %v", seq, err)
	}
	s, err = Open(dir, cp, key)
	if err != nil {
		t.Fatal(err)
	}
	if seq, err := s.Append("preparing", map[string]any{"text": "<\u2028>", "more": ">"}); err != nil || seq != 2 {
		t.Fatalf("second append = %d, %v", seq, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if seq, err := InspectGenesis(dir, cp, key); err != nil || seq != 2 {
		t.Fatalf("inspect after second payload = %d, %v", seq, err)
	}
}

func sizedIntentPayload(t *testing.T, key ed25519.PrivateKey, kind string, seq uint64, pad int) (map[string]any, []byte) {
	t.Helper()
	payload := map[string]any{"pad": strings.Repeat("a", pad)}
	rawPayload, err := canonicalPayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	e, err := signEntry(Entry{Seq: seq, Kind: kind, Payload: rawPayload}, key)
	if err != nil {
		t.Fatal(err)
	}
	line, err := encodeEntry(e)
	if err != nil {
		t.Fatal(err)
	}
	return payload, line
}

func intentPayloadForLineLength(t *testing.T, key ed25519.PrivateKey, kind string, seq uint64, lineLen int) map[string]any {
	t.Helper()
	lo, hi := 0, lineLen+1
	for lo < hi {
		mid := (lo + hi) / 2
		_, line := sizedIntentPayload(t, key, kind, seq, mid)
		if len(line) >= lineLen {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	payload, line := sizedIntentPayload(t, key, kind, seq, lo)
	if len(line) != lineLen {
		t.Fatalf("could not size intent payload to %d bytes: got %d", lineLen, len(line))
	}
	return payload
}

func TestIntentsRecordSizeBoundaryIncludingNewline(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	t.Run("exact maximum accepted", func(t *testing.T) {
		root := t.TempDir()
		dir := filepath.Join(root, "state", "delegation-intents")
		cp := filepath.Join(root, "protected", "delegation-intents.head")
		s, err := Create(dir, cp, key)
		if err != nil {
			t.Fatal(err)
		}
		// maxLine is inclusive of the terminating newline.
		payload := intentPayloadForLineLength(t, key, "preparing", 1, maxLine-1)
		if seq, err := s.Append("preparing", payload); err != nil || seq != 1 {
			t.Fatalf("append at exact limit = %d, %v", seq, err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, "intents.journal"))
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) != maxLine || raw[len(raw)-1] != '\n' {
			t.Fatalf("journal record bytes = %d, want %d including newline", len(raw), maxLine)
		}
		if seq, err := InspectGenesis(dir, cp, key); err != nil || seq != 1 {
			t.Fatalf("inspect exact maximum = %d, %v", seq, err)
		}
		s, err = Open(dir, cp, key)
		if err != nil {
			t.Fatalf("open exact maximum: %v", err)
		}
		if seq, err := s.Sequence(); err != nil || seq != 1 {
			t.Fatalf("sequence exact maximum = %d, %v", seq, err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("one byte over refused", func(t *testing.T) {
		root := t.TempDir()
		dir := filepath.Join(root, "state", "delegation-intents")
		cp := filepath.Join(root, "protected", "delegation-intents.head")
		s, err := Create(dir, cp, key)
		if err != nil {
			t.Fatal(err)
		}
		payload := intentPayloadForLineLength(t, key, "preparing", 1, maxLine)
		journal := filepath.Join(dir, "intents.journal")
		journalBefore, _ := os.ReadFile(journal)
		cpBefore, _ := os.ReadFile(cp)
		if _, err := s.Append("preparing", payload); !errors.Is(err, ErrInvalid) {
			t.Fatalf("append over limit = %v, want ErrInvalid", err)
		}
		journalAfter, _ := os.ReadFile(journal)
		cpAfter, _ := os.ReadFile(cp)
		if !bytes.Equal(journalBefore, journalAfter) || !bytes.Equal(cpBefore, cpAfter) {
			t.Fatal("refused over-limit append modified storage")
		}
		if seq, err := s.Sequence(); err != nil || seq != 0 {
			t.Fatalf("sequence after refused append = %d, %v", seq, err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if seq, err := InspectGenesis(dir, cp, key); err != nil || seq != 0 {
			t.Fatalf("inspect after refused append = %d, %v", seq, err)
		}
	})
	t.Run("one byte over refused on replay and inspection", func(t *testing.T) {
		root := t.TempDir()
		dir := filepath.Join(root, "state", "delegation-intents")
		cp := filepath.Join(root, "protected", "delegation-intents.head")
		s, err := Create(dir, cp, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		// The signed canonical line is maxLine bytes before the newline, so the
		// persisted record is maxLine+1 bytes including it.
		payload := intentPayloadForLineLength(t, key, "preparing", 1, maxLine)
		rawPayload, err := canonicalPayload(payload)
		if err != nil {
			t.Fatal(err)
		}
		entry, err := signEntry(Entry{Seq: 1, Kind: "preparing", Payload: rawPayload}, key)
		if err != nil {
			t.Fatal(err)
		}
		line, err := encodeEntry(entry)
		if err != nil {
			t.Fatal(err)
		}
		journal := filepath.Join(dir, "intents.journal")
		oversized := append(line, '\n')
		if len(oversized) != maxLine+1 {
			t.Fatalf("oversized record bytes = %d, want %d", len(oversized), maxLine+1)
		}
		if err := os.WriteFile(journal, oversized, 0o600); err != nil {
			t.Fatal(err)
		}
		cpBefore, _ := os.ReadFile(cp)
		if _, err := InspectGenesis(dir, cp, key); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("inspect over-limit record = %v, want corrupt", err)
		}
		if _, err := Open(dir, cp, key); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("open over-limit record = %v, want corrupt", err)
		}
		afterJournal, _ := os.ReadFile(journal)
		afterCP, _ := os.ReadFile(cp)
		if !bytes.Equal(afterJournal, oversized) || !bytes.Equal(afterCP, cpBefore) {
			t.Fatal("over-limit rejection modified storage")
		}
	})
}

func TestIntentsRefusesUnauthenticatedSuffixWithoutMutation(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "state", "delegation-intents")
	cp := filepath.Join(root, "protected", "delegation-intents.head")
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	s, err := Create(dir, cp, key)
	if err != nil {
		t.Fatal(err)
	}
	if seq, err := s.Append("preparing", map[string]any{"request_id": "r1"}); err != nil || seq != 1 {
		t.Fatalf("append = %d, %v", seq, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(dir, "intents.journal")
	baseJournal, err := os.ReadFile(journal)
	if err != nil {
		t.Fatal(err)
	}
	baseCP, err := os.ReadFile(cp)
	if err != nil {
		t.Fatal(err)
	}
	rawPayload, err := canonicalPayload(map[string]any{"request_id": "r2"})
	if err != nil {
		t.Fatal(err)
	}
	wrongKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x7f}, 32))
	wrongEntry, err := signEntry(Entry{Seq: 2, Kind: "preparing", Payload: rawPayload}, wrongKey)
	if err != nil {
		t.Fatal(err)
	}
	wrongLine, err := encodeEntry(wrongEntry)
	if err != nil {
		t.Fatal(err)
	}
	unsigned := []byte(`{"kind":"preparing","payload":{"request_id":"r2"},"seq":2}`)
	cases := map[string][]byte{
		"unsigned":         append(append([]byte(nil), unsigned...), '\n'),
		"wrong_key_signed": append(append([]byte(nil), wrongLine...), '\n'),
	}
	for name, suffix := range cases {
		t.Run(name, func(t *testing.T) {
			candidate := append(append([]byte(nil), baseJournal...), suffix...)
			if err := os.WriteFile(journal, candidate, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := InspectGenesis(dir, cp, key); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("inspect %s suffix = %v, want corrupt", name, err)
			}
			if _, err := Open(dir, cp, key); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("open %s suffix = %v, want corrupt", name, err)
			}
			afterJournal, _ := os.ReadFile(journal)
			afterCP, _ := os.ReadFile(cp)
			if !bytes.Equal(afterJournal, candidate) {
				t.Fatal("refused suffix modified the journal")
			}
			if !bytes.Equal(afterCP, baseCP) {
				t.Fatal("refused suffix promoted or modified the checkpoint")
			}
		})
	}
	// A validly signed suffix beyond the checkpoint is still recovered.
	t.Run("signed suffix recovers", func(t *testing.T) {
		entry, err := signEntry(Entry{Seq: 2, Kind: "preparing", Payload: rawPayload}, key)
		if err != nil {
			t.Fatal(err)
		}
		line, err := encodeEntry(entry)
		if err != nil {
			t.Fatal(err)
		}
		candidate := append(append([]byte(nil), baseJournal...), append(line, '\n')...)
		if err := os.WriteFile(journal, candidate, 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := Open(dir, cp, key)
		if err != nil {
			t.Fatalf("open signed suffix: %v", err)
		}
		if seq, err := s.Sequence(); err != nil || seq != 2 {
			t.Fatalf("sequence signed suffix = %d, %v", seq, err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if seq, err := InspectGenesis(dir, cp, key); err != nil || seq != 2 {
			t.Fatalf("inspect signed suffix = %d, %v", seq, err)
		}
	})
}
