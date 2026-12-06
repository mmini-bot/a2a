package store

// D2: the outbox wire class (ARCH-341 section 3.6.1, case 23).
//
// The stored class is the class on the wire, and its two fields are always
// present so a reader can tell "unknown class" from "no such field": that
// distinction is the whole point of the migration, because false is not a
// class and D2 parks a parent whose class is false.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmini-bot/a2a/internal/envelope"
)

func TestOutRecordClassRoundTripsAndIsAlwaysPresent(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	in := &OutRecord{MsgID: "m1", Peer: "b", Kind: envelope.KindText,
		ContentType: "application/vnd.a2a.l3-ref+json", ContentTypeKnown: true}
	if err := s.PutOut(in); err != nil {
		t.Fatal(err)
	}
	out, ok := s.GetOut("m1")
	if !ok {
		t.Fatal("the row was not stored")
	}
	if out.ContentType != in.ContentType || !out.ContentTypeKnown {
		t.Fatalf("class did not round-trip: %+v", out)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "state", "outbox", "m1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	// Not omitempty: the keys exist even when the class is unknown.
	for _, key := range []string{"content_type", "content_type_known"} {
		if _, ok := fields[key]; !ok {
			t.Fatalf("stored row has no %q: %s", key, raw)
		}
	}
}

func TestPreMigrationRowReadsUnknownAndIsRewritten(t *testing.T) {
	dir := t.TempDir()
	outbox := filepath.Join(dir, "state", "outbox")
	if err := os.MkdirAll(outbox, 0o700); err != nil {
		t.Fatal(err)
	}
	// A row written before the class existed: neither key is present.
	old := []byte(`{"msg_id":"old-1","peer":"b","kind":"msg.text","state":"ACCEPTED","payload_hash":"sha256:00"}`)
	path := filepath.Join(outbox, "old-1.json")
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	row, ok := s.GetOut("old-1")
	if !ok {
		t.Fatal("the pre-migration row was not loaded")
	}
	if row.ContentTypeKnown {
		t.Fatal("a row written before the field existed must read as unknown")
	}
	if row.ContentType != "" {
		t.Fatalf("a pre-migration row claims a class: %q", row.ContentType)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"content_type", "content_type_known"} {
		if _, ok := fields[key]; !ok {
			t.Fatalf("migration left %q absent: %s", key, raw)
		}
	}
}

func TestMigrationIsIdempotentAcrossOpens(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutOut(&OutRecord{MsgID: "m1", Peer: "b", Kind: envelope.KindText,
		ContentType: "text/plain; charset=utf-8", ContentTypeKnown: true}); err != nil {
		t.Fatal(err)
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	row, ok := again.GetOut("m1")
	if !ok || !row.ContentTypeKnown || row.ContentType != "text/plain; charset=utf-8" {
		t.Fatalf("a second open lost the class: %+v ok=%v", row, ok)
	}
}
