package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/doctor"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
)

// queueObservability summarizes local queues and lifetime counters for the
// health endpoint. It deliberately reads only local state and in-memory
// counters; it does no network work and collects no payload content.
func (n *Node) queueObservability(now time.Time) map[string]any {
	outByState := map[string]int{}
	outBytesByState := map[string]int64{}
	inByState := map[string]int{}
	inBytesByState := map[string]int64{}
	oldestOut := int64(-1)
	oldestIn := int64(-1)
	retries := 0
	for _, o := range n.st.ListOut(ordinaryOut) {
		state := string(o.State)
		if state == "" {
			state = "UNKNOWN"
		}
		outByState[state]++
		outBytesByState[state] += int64(len(o.Envelope))
		retries += o.RetryCount
		if !o.State.Final() {
			if age := ageSinceString(o.CreatedAt, now); age > oldestOut {
				oldestOut = age
			}
		}
	}
	rejected, expired, duplicates := 0, 0, 0
	for _, r := range n.st.ListIn(ordinaryIn) {
		state := string(r.State)
		if r.Rejected {
			state = "REJECTED"
			rejected++
		} else if state == "" {
			state = "UNKNOWN"
		}
		inByState[state]++
		inBytesByState[state] += int64(len(r.Envelope))
		if r.DuplicateOf != "" {
			duplicates++
		}
		if r.State == envelope.RxExpired {
			expired++
		}
		if !r.Rejected && r.State != envelope.RxCompleted && r.State != envelope.RxExpired {
			if age := ageSinceString(r.CreatedAt, now); age > oldestIn {
				oldestIn = age
			}
		}
	}
	n.mu.Lock()
	var quotaRefused int64
	for _, p := range n.peers {
		quotaRefused += p.quotaRefused
	}
	n.mu.Unlock()
	openConns := 0
	if n.conns != nil {
		openConns = n.conns.OpenCount()
	}
	diskFree, diskErr := doctor.FreeBytes(n.dataDir)
	if diskErr != nil {
		diskFree = -1
	}
	res := map[string]any{
		"disk_free_bytes":             diskFree,
		"disk_low":                    diskLow(diskFree),
		"outbox_by_state":             outByState,
		"outbox_bytes_by_state":       outBytesByState,
		"inbox_by_state":              inByState,
		"inbox_bytes_by_state":        inBytesByState,
		"oldest_outbox_pending_age_s": oldestOut,
		"oldest_inbox_pending_age_s":  oldestIn,
		"outbox_retries_total":        retries,
		"outbox_rejected_total":       outByState[string(envelope.Rejected)],
		"inbox_rejected_total":        rejected,
		"inbox_expired_total":         expired,
		"inbox_duplicates_total":      duplicates,
		"quota_refused_total":         quotaRefused,
		"connections_open":            openConns,
		"outbound_sessions_in_use":    len(n.outSem),
		"inbound_sessions_in_use":     len(n.inSem),
		"store_problems":              len(n.st.Problems()),
	}
	for k, v := range storageUsage(n.dataDir) {
		res[k] = v
	}
	return res
}

// storageUsage reads directory sizes only; it never opens queue rows or
// payloads. Missing directories count as zero.
func storageUsage(dataDir string) map[string]any {
	dirFilesBytes := func(dir string) (files int, bytes int64) {
		_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if info, ierr := d.Info(); ierr == nil {
				files++
				bytes += info.Size()
			}
			return nil
		})
		return files, bytes
	}
	blobFiles, blobBytes := dirFilesBytes(filepath.Join(dataDir, "blobs", "sha256"))
	partFiles, partBytes := dirFilesBytes(filepath.Join(dataDir, "blobs", "partial"))
	tmpFiles, tmpBytes := dirFilesBytes(filepath.Join(dataDir, "blobs", "tmp"))
	var auditBytes, archiveBytes int64
	if info, err := os.Stat(filepath.Join(dataDir, "log", "audit.log")); err == nil {
		auditBytes = info.Size()
	}
	if ents, err := os.ReadDir(filepath.Join(dataDir, "log")); err == nil {
		for _, e := range ents {
			if e.IsDir() || !strings.HasPrefix(e.Name(), "audit-") ||
				(!strings.HasSuffix(e.Name(), ".jsonl.gz") && !strings.HasSuffix(e.Name(), ".jsonl")) {
				continue
			}
			if info, ierr := e.Info(); ierr == nil {
				archiveBytes += info.Size()
			}
		}
	}
	return map[string]any{
		"storage_blob_files":          blobFiles,
		"storage_blob_bytes":          blobBytes,
		"storage_partial_files":       partFiles,
		"storage_partial_bytes":       partBytes,
		"storage_tmp_files":           tmpFiles,
		"storage_tmp_bytes":           tmpBytes,
		"storage_audit_bytes":         auditBytes,
		"storage_audit_archive_bytes": archiveBytes,
	}
}

func diskLow(free int64) bool { return free >= 0 && free < doctor.DiskReserve }

func ageSinceString(s string, now time.Time) int64 {
	t, err := ids.Parse(s)
	if err != nil {
		return -1
	}
	age := int64(now.Sub(t) / time.Second)
	if age < 0 {
		return 0
	}
	return age
}
