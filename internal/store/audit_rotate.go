package store

import (
	"bufio"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

// Audit log retention (Mark, 2026-12-20): rotate at 100 MiB or 30 days,
// whichever comes first, keep at most 10 compressed archives. Older trace is
// outside the retained window.
const (
	AuditRotateBytes int64 = 100 << 20
	AuditRetainAge         = 30 * 24 * time.Hour
	AuditMaxArchives       = 10
)

// rotateAuditLocked rotates log/audit.log when it reaches maxBytes or is older
// than maxAge. The caller holds auditMu. A failed rotation leaves the current
// log readable; the caller may still append to it.
func (s *Store) rotateAuditLocked(now time.Time, maxBytes int64, maxAge time.Duration) error {
	if maxBytes <= 0 {
		maxBytes = AuditRotateBytes
	}
	if maxAge <= 0 {
		maxAge = AuditRetainAge
	}
	info, err := os.Stat(s.auditLog)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Size() == 0 {
		return nil
	}
	if info.Size() < maxBytes && now.Sub(info.ModTime()) < maxAge {
		return nil
	}
	dir := filepath.Dir(s.auditLog)
	stamp := now.UTC().Format("20060102T150405.000000000Z")
	raw := filepath.Join(dir, "audit-"+stamp+".jsonl")
	if err := os.Rename(s.auditLog, raw); err != nil {
		return err
	}
	if _, err := fsutil.SyncDir(dir); err != nil {
		// The rename has happened; the raw archive remains readable.
		return err
	}
	if err := compressAuditFile(raw); err != nil {
		// Keep the uncompressed rotated file; audit readers include both.
		return err
	}
	if err := os.Remove(raw); err != nil && !os.IsNotExist(err) {
		return err
	}
	if _, err := fsutil.SyncDir(dir); err != nil {
		return err
	}
	pruneAuditArchives(dir, AuditMaxArchives)
	return nil
}

func compressAuditFile(raw string) error {
	in, err := os.Open(raw)
	if err != nil {
		return err
	}
	defer in.Close()
	dir := filepath.Dir(raw)
	tmp, err := os.CreateTemp(dir, "audit-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	zw := gzip.NewWriter(tmp)
	if _, err := io.Copy(zw, in); err != nil {
		zw.Close()
		tmp.Close()
		return err
	}
	if err := zw.Close(); err != nil {
		tmp.Close()
		return err
	}
	if err := fsutil.SyncFile(tmp); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	dst := raw + ".gz"
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	_, err = fsutil.SyncDir(dir)
	return err
}

// auditArchiveNames returns archive base names (without .gz/.jsonl) oldest
// first. A crash between rename and compression leaves both; readers prefer
// the compressed copy.
func auditArchiveNames(dir string) (names []string, set map[string]bool) {
	set = map[string]bool{}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, set
	}
	for _, e := range ents {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "audit-") {
			continue
		}
		n := e.Name()
		switch {
		case strings.HasSuffix(n, ".jsonl.gz"):
			n = strings.TrimSuffix(n, ".jsonl.gz")
		case strings.HasSuffix(n, ".jsonl"):
			n = strings.TrimSuffix(n, ".jsonl")
		default:
			continue
		}
		if !set[n] {
			set[n] = true
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names, set
}

func pruneAuditArchives(dir string, keep int) {
	names, _ := auditArchiveNames(dir)
	if len(names) <= keep {
		return
	}
	removed := false
	for _, n := range names[:len(names)-keep] {
		for _, ext := range []string{".jsonl.gz", ".jsonl"} {
			if err := os.Remove(filepath.Join(dir, n+ext)); err == nil {
				removed = true
			}
		}
	}
	if removed {
		_, _ = fsutil.SyncDir(dir)
	}
}

// scanAuditFiles calls fn for every line in retained audit archives and the
// current audit.log, oldest first. A compressed copy wins when both a crash
// left a raw and a compressed archive for the same rotation.
func scanAuditFiles(dataDir string, fn func([]byte)) error {
	dir := filepath.Join(dataDir, "log")
	names, _ := auditArchiveNames(dir)
	var files []string
	for _, n := range names {
		gz := filepath.Join(dir, n+".jsonl.gz")
		if _, err := os.Stat(gz); err == nil {
			files = append(files, gz)
			continue
		}
		files = append(files, filepath.Join(dir, n+".jsonl"))
	}
	cur := filepath.Join(dir, "audit.log")
	if _, err := os.Stat(cur); err == nil {
		files = append(files, cur)
	}
	if len(files) == 0 {
		return os.ErrNotExist
	}
	for _, path := range files {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		var r io.Reader = f
		var zr *gzip.Reader
		if strings.HasSuffix(path, ".gz") {
			zr, err = gzip.NewReader(f)
			if err != nil {
				f.Close()
				return err
			}
			r = zr
		}
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 1<<20), 1<<24)
		for sc.Scan() {
			fn(append([]byte(nil), sc.Bytes()...))
		}
		serr := sc.Err()
		if zr != nil {
			zr.Close()
		}
		f.Close()
		if serr != nil {
			return serr
		}
	}
	return nil
}
