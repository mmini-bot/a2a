package daemon

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/blob"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

func TestBlobGCReportAndApply(t *testing.T) {
	a, _, _ := relayPeers(t, false)
	old := time.Now().Add(-BlobGCGrace - time.Hour)
	putOld := func(data string) string {
		h, _, err := blob.PutBytes(a.dataDir, []byte(data))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(blob.Path(a.dataDir, h), old, old); err != nil {
			t.Fatal(err)
		}
		return h
	}
	refHash := putOld("referenced blob bytes")
	goneHash := putOld("unreferenced blob bytes")
	youngHash, _, err := blob.PutBytes(a.dataDir, []byte("young unreferenced bytes"))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.st.PutOut(&store.OutRecord{
		MsgID: "holds-blob", Peer: "b", Kind: envelope.KindFile,
		CreatedAt: ids.Now(), Deadline: time.Now().Add(time.Hour), PayloadHash: "p",
		State: envelope.Queued, BlobHashes: []string{refHash}, Envelope: []byte(`"x"`),
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := a.apiBlobGC(relayOpRequest(http.MethodPost, "/local/v1/blob/gc", `{"apply":false}`))
	if err != nil {
		t.Fatal(err)
	}
	dry := raw.(blobGCResult)
	if dry.Apply || dry.Candidates != 1 || dry.Removed != 0 || len(dry.CandidateHashes) != 1 || dry.CandidateHashes[0] != goneHash {
		t.Fatalf("dry run = %+v", dry)
	}
	if _, err := os.Stat(blob.Path(a.dataDir, goneHash)); err != nil {
		t.Fatalf("dry run removed blob: %v", err)
	}
	raw, err = a.apiBlobGC(relayOpRequest(http.MethodPost, "/local/v1/blob/gc", `{"apply":true}`))
	if err != nil {
		t.Fatal(err)
	}
	applied := raw.(blobGCResult)
	if applied.Removed != 1 || applied.FreedBytes == 0 {
		t.Fatalf("apply = %+v", applied)
	}
	if _, err := os.Stat(blob.Path(a.dataDir, goneHash)); !os.IsNotExist(err) {
		t.Fatalf("unreferenced blob still present: %v", err)
	}
	for _, h := range []string{refHash, youngHash} {
		if _, err := os.Stat(blob.Path(a.dataDir, h)); err != nil {
			t.Fatalf("kept blob %s missing: %v", h, err)
		}
	}
}

func TestCleanupStaleBlobsPartialsAndTmp(t *testing.T) {
	a, _, _ := relayPeers(t, false)
	now := time.Now()
	hashFor := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	writePartial := func(hash, from, msg string) {
		p := &blob.Partial{Hash: hash, Size: 10, ChunkSize: blob.ChunkSize, From: from, MsgID: msg, Offset: 0}
		if err := blob.SavePartial(a.dataDir, p); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(blob.PartPath(a.dataDir, hash), []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.st.WithInbox(func(tx *store.InboxTx) error {
		if err := tx.Put(&store.InRecord{From: "b", MsgID: "active-msg", Kind: envelope.KindFile,
			State: envelope.RxAccepted, CreatedAt: ids.Now(), Deadline: now.Add(time.Hour), PayloadHash: "p1", Envelope: fixtureEnvelope("b", "a", "active-msg", envelope.KindFile)}); err != nil {
			return err
		}
		return tx.Put(&store.InRecord{From: "b", MsgID: "expired-msg", Kind: envelope.KindFile,
			State: envelope.RxAccepted, CreatedAt: ids.Now(), Deadline: now.Add(-BlobGCGrace - time.Hour), PayloadHash: "p2", Envelope: fixtureEnvelope("b", "a", "expired-msg", envelope.KindFile)})
	}); err != nil {
		t.Fatal(err)
	}
	activeHash, expiredHash, orphanHash := hashFor("a"), hashFor("b"), hashFor("c")
	writePartial(activeHash, "b", "active-msg")
	writePartial(expiredHash, "b", "expired-msg")
	writePartial(orphanHash, "b", "gone-msg")
	// an old part without a sidecar
	bareHash := hashFor("d")
	if err := os.MkdirAll(filepath.Dir(blob.PartPath(a.dataDir, bareHash)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blob.PartPath(a.dataDir, bareHash), []byte("bare"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := now.Add(-blobOrphanGrace - time.Hour)
	if err := os.Chtimes(blob.PartPath(a.dataDir, bareHash), old, old); err != nil {
		t.Fatal(err)
	}
	tmpDir := filepath.Join(a.dataDir, "blobs", "tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldTmp, youngTmp := filepath.Join(tmpDir, "put-old"), filepath.Join(tmpDir, "put-young")
	os.WriteFile(oldTmp, []byte("x"), 0o600)
	os.WriteFile(youngTmp, []byte("y"), 0o600)
	os.Chtimes(oldTmp, old, old)

	partials, tmps := a.cleanupStaleBlobs(now, false)
	if partials != 3 || tmps != 1 {
		t.Fatalf("cleanup removed partials=%d tmp=%d, want 3/1", partials, tmps)
	}
	for _, h := range []string{expiredHash, orphanHash, bareHash} {
		if _, err := os.Stat(blob.PartPath(a.dataDir, h)); !os.IsNotExist(err) {
			t.Fatalf("stale partial %s still exists", h)
		}
	}
	if _, err := os.Stat(blob.PartPath(a.dataDir, activeHash)); err != nil {
		t.Fatalf("active partial removed: %v", err)
	}
	if _, err := os.Stat(youngTmp); err != nil {
		t.Fatalf("young tmp removed: %v", err)
	}
	if _, err := os.Stat(oldTmp); !os.IsNotExist(err) {
		t.Fatalf("old tmp still exists")
	}
	// Startup sweep removes even fresh tmp files.
	if _, tmps := a.cleanupStaleBlobs(now, true); tmps != 1 {
		t.Fatalf("startup tmp sweep = %d, want 1", tmps)
	}
}
