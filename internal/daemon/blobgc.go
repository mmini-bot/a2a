package daemon

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/blob"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/localapi"
)

// Blob GC retention decisions (Mark, 2026-12-20): an operator-only command
// removes only unreferenced blobs older than BlobGCGrace; no automatic blob
// deletion. Stale partials and temporary uploads follow the rules below.
const (
	BlobGCGrace     = 24 * time.Hour
	blobTmpGrace    = time.Hour
	blobOrphanGrace = 7*24*time.Hour + BlobGCGrace
)

// blobGCResult is the operator answer for a dry run or apply pass.
type blobGCResult struct {
	Apply           bool     `json:"apply"`
	Referenced      int      `json:"referenced"`
	Candidates      int      `json:"candidates"`
	CandidateBytes  int64    `json:"candidate_bytes"`
	Removed         int      `json:"removed"`
	FreedBytes      int64    `json:"freed_bytes"`
	SkippedYoung    int      `json:"skipped_young"`
	CandidateHashes []string `json:"candidate_hashes"`
}

// retainedBlobRefs conservatively prevents deletion even for unreadable
// or withheld rows. These hints never authorize ownership or blob service.
func (n *Node) retainedBlobRefs() map[string]bool {
	refs := map[string]bool{}
	add := func(refsList []envelope.BlobRef) {
		for _, r := range refsList {
			if r.Hash != "" {
				refs[r.Hash] = true
			}
		}
	}
	addRaw := func(raw json.RawMessage) {
		var env struct {
			PayloadRefs []envelope.BlobRef `json:"payload_refs"`
		}
		if len(raw) > 0 && json.Unmarshal(raw, &env) == nil {
			add(env.PayloadRefs)
		}
	}
	for _, o := range n.st.ListOut(nil) {
		for _, h := range o.BlobHashes {
			if h != "" {
				refs[h] = true
			}
		}
		addRaw(o.Envelope)
	}
	for _, in := range n.st.ListIn(nil) {
		add(in.BlobRefs)
		addRaw(in.Envelope)
	}
	return refs
}

// gcBlobs reports (and with apply, removes) verified blobs that no current
// outbox or inbox row references and whose files are older than BlobGCGrace.
func (n *Node) gcBlobs(apply bool, now time.Time) (blobGCResult, error) {
	refs := n.retainedBlobRefs()
	res := blobGCResult{Apply: apply, CandidateHashes: []string{}}
	root := filepath.Join(n.dataDir, "blobs", "sha256")
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		name := d.Name()
		if len(name) != 64 || !isHex(name) {
			return nil
		}
		hash := "sha256:" + name
		info, err := d.Info()
		if err != nil {
			return err
		}
		if refs[hash] {
			res.Referenced++
			return nil
		}
		if now.Sub(info.ModTime()) < BlobGCGrace {
			res.SkippedYoung++
			return nil
		}
		res.Candidates++
		res.CandidateBytes += info.Size()
		res.CandidateHashes = append(res.CandidateHashes, hash)
		if apply {
			if err := os.Remove(path); err != nil {
				return err
			}
			_, _ = fsutil.SyncDir(filepath.Dir(path))
			res.Removed++
			res.FreedBytes += info.Size()
		}
		return nil
	})
	if err != nil {
		return res, err
	}
	sort.Strings(res.CandidateHashes)
	return res, nil
}

func isHex(s string) bool {
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f':
		default:
			return false
		}
	}
	return true
}

// cleanupStaleBlobs removes partials whose inbox owner is gone/terminal or
// past deadline+BlobGCGrace, and sweeps blobs/tmp. At startup any temp file is
// safe to remove; during runtime only files older than blobTmpGrace go.
func (n *Node) cleanupStaleBlobs(now time.Time, startup bool) (partials, tmps int) {
	partialDir := filepath.Join(n.dataDir, "blobs", "partial")
	entries, err := os.ReadDir(partialDir)
	if err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".part.json") {
				continue
			}
			jsonPath := filepath.Join(partialDir, e.Name())
			partPath := strings.TrimSuffix(jsonPath, ".part.json") + ".part"
			var p blob.Partial
			if fsutil.ReadJSON(jsonPath, &p) != nil {
				info, ierr := e.Info()
				if ierr == nil && now.Sub(info.ModTime()) > blobOrphanGrace {
					os.Remove(jsonPath)
					os.Remove(partPath)
					partials++
				}
				continue
			}
			if n.partialStillOwned(&p, now) {
				continue
			}
			os.Remove(jsonPath)
			os.Remove(partPath)
			partials++
		}
		// A .part without a sidecar has no owner to prove it belongs; only
		// remove it once it is older than the maximum message lifetime + grace.
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".part") {
				continue
			}
			jsonPath := filepath.Join(partialDir, strings.TrimSuffix(e.Name(), ".part")+".part.json")
			if _, err := os.Stat(jsonPath); !os.IsNotExist(err) {
				continue
			}
			info, ierr := e.Info()
			if ierr == nil && now.Sub(info.ModTime()) > blobOrphanGrace {
				os.Remove(filepath.Join(partialDir, e.Name()))
				partials++
			}
		}
	}
	tmpDir := filepath.Join(n.dataDir, "blobs", "tmp")
	if entries, err := os.ReadDir(tmpDir); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			info, ierr := e.Info()
			if ierr != nil {
				continue
			}
			if startup || now.Sub(info.ModTime()) > blobTmpGrace {
				if os.Remove(filepath.Join(tmpDir, e.Name())) == nil {
					tmps++
				}
			}
		}
	}
	return partials, tmps
}

func (n *Node) partialStillOwned(p *blob.Partial, now time.Time) bool {
	if p.MsgID == "" || p.From == "" {
		return false
	}
	for _, r := range n.st.FindInAll(p.MsgID) {
		if !ordinaryIn(r) || r.From != p.From {
			continue
		}
		if r.State != envelope.RxAccepted && r.State != envelope.RxBlobWaiting {
			return false
		}
		return now.Before(r.Deadline.Add(BlobGCGrace))
	}
	return false
}

// apiBlobGC is POST /local/v1/blob/gc. It is operator-only because apply
// deletes verified blobs; a missing apply field is a dry run.
func (n *Node) apiBlobGC(r *http.Request) (any, error) {
	if err := operatorOnly(r, "blob gc"); err != nil {
		return nil, err
	}
	var req struct {
		Apply bool `json:"apply"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			return nil, apiErr(localapi.CodeBadRequest, "expected {\"apply\":true|false}")
		}
	}
	return n.gcBlobs(req.Apply, wallClock(time.Now()))
}
