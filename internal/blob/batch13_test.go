package blob

// Batch thirteen, item 6: a frame read that makes no progress is an error, and
// a partial belongs to one sender and one message. These tests pin both, so a
// spinning reader and a mixed partial are caught.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// zeroReader always reports no bytes and no error: a reader that would make
// io.ReadFull spin forever.
type zeroReader struct{}

func (zeroReader) Read([]byte) (int, error) { return 0, nil }

func TestStalledFrameReaderFailsInsteadOfSpinning(t *testing.T) {
	_, err := ReadFrame(zeroReader{})
	if err == nil {
		t.Fatalf("a reader that never makes progress was accepted")
	}
	if !strings.Contains(err.Error(), "stalled") {
		t.Fatalf("the error does not name the stall: %v", err)
	}
}

func hashOf(content []byte) string {
	h := sha256.Sum256(content)
	return "sha256:" + hex.EncodeToString(h[:])
}

// A sidecar committed by one sender is not resumed for another sender or for a
// different message: each gets a fresh state at offset zero.
func TestPartialIsOwnedByOneSenderAndMessage(t *testing.T) {
	dir := t.TempDir()
	content := bytes.Repeat([]byte{5}, ChunkSize+123)
	hash, size := hashOf(content), int64(len(content))

	// Sender A committed the first chunk.
	if err := SavePartial(dir, &Partial{Hash: hash, Size: size, ChunkSize: ChunkSize,
		From: "A", MsgID: "m1", Offset: ChunkSize}); err != nil {
		t.Fatal(err)
	}
	pa, err := LoadPartial(dir, hash, size, "A", "m1")
	if err != nil || pa.Offset != ChunkSize || pa.From != "A" || pa.MsgID != "m1" {
		t.Fatalf("A's own sidecar did not resume: offset=%d from=%q msg=%q err=%v", pa.Offset, pa.From, pa.MsgID, err)
	}
	// A different sender must not inherit A's offset.
	pb, err := LoadPartial(dir, hash, size, "B", "m2")
	if err != nil || pb.Offset != 0 || pb.From != "B" || pb.MsgID != "m2" {
		t.Fatalf("sender B inherited A's sidecar: offset=%d from=%q msg=%q err=%v", pb.Offset, pb.From, pb.MsgID, err)
	}
	// The same sender but a different message must not inherit it either.
	pm, err := LoadPartial(dir, hash, size, "A", "m2")
	if err != nil || pm.Offset != 0 {
		t.Fatalf("a different message inherited the sidecar: offset=%d err=%v", pm.Offset, err)
	}
}

// An offset past the blob or off a chunk boundary is refused, so a resume point
// cannot place the next chunk in the wrong place.
func TestPartialOffsetOutOfBoundsIsRefused(t *testing.T) {
	dir := t.TempDir()
	content := bytes.Repeat([]byte{9}, ChunkSize+10)
	hash, size := hashOf(content), int64(len(content))

	if err := SavePartial(dir, &Partial{Hash: hash, Size: size, ChunkSize: ChunkSize,
		From: "A", MsgID: "m1", Offset: size + 1}); err != nil {
		t.Fatal(err)
	}
	if p, _ := LoadPartial(dir, hash, size, "A", "m1"); p.Offset != 0 {
		t.Fatalf("an offset past the blob was resumed at %d, want 0", p.Offset)
	}
	if err := SavePartial(dir, &Partial{Hash: hash, Size: size, ChunkSize: ChunkSize,
		From: "A", MsgID: "m1", Offset: ChunkSize + 1}); err != nil {
		t.Fatal(err)
	}
	if p, _ := LoadPartial(dir, hash, size, "A", "m1"); p.Offset != 0 {
		t.Fatalf("an offset off a chunk boundary was resumed at %d, want 0", p.Offset)
	}
}

// Two senders of the same hash never produce a mixed file: the second starts
// from zero and completes independently with its own content.
func TestOverlappingSendersNeverMixAPartial(t *testing.T) {
	dir := t.TempDir()
	content := bytes.Repeat([]byte{3}, 2*ChunkSize+17)
	hash, size := hashOf(content), int64(len(content))

	// A got as far as its first chunk.
	if err := os.MkdirAll(filepath.Dir(PartPath(dir, hash)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(PartPath(dir, hash), content[:ChunkSize], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SavePartial(dir, &Partial{Hash: hash, Size: size, ChunkSize: ChunkSize,
		From: "A", MsgID: "m1", Offset: ChunkSize}); err != nil {
		t.Fatal(err)
	}

	// B loads a fresh state, overwrites the partial from zero, and finishes.
	pb, err := LoadPartial(dir, hash, size, "B", "m2")
	if err != nil {
		t.Fatal(err)
	}
	if pb.Offset != 0 {
		t.Fatalf("B resumed at %d, sharing A's bytes", pb.Offset)
	}
	if err := os.WriteFile(PartPath(dir, hash), content, 0o600); err != nil {
		t.Fatal(err)
	}
	pb.Offset = size
	if err := SavePartial(dir, pb); err != nil {
		t.Fatal(err)
	}
	if err := Finish(dir, hash, size); err != nil {
		t.Fatalf("B's independent transfer did not complete: %v", err)
	}
	if !Has(dir, hash) {
		t.Fatalf("the blob was not installed after B finished")
	}
}
