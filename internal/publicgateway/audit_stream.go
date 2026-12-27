package publicgateway

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/jcs"
)

const (
	// MaxAuditEventBytes bounds one closed event before integrity metadata is
	// added. The durable line bound allows for the chain fields.
	MaxAuditEventBytes = 16 * 1024
	// MaxAuditRecordBytes bounds one durable JSON line including chain data.
	MaxAuditRecordBytes = 32 * 1024
	// AuditStreamRotateBytes is the default per-file rotation ceiling.
	AuditStreamRotateBytes int64 = 100 << 20
	// AuditStreamRetainAge is the default rotation age and minimum retention
	// window, matching the repository 30-day audit policy. The bounded archive
	// count cap (AuditStreamMaxArchives, or maxArchives from
	// ConfigureRetention) is enforced as the stricter storage policy: when
	// rotation produces more archives than the cap allows, the oldest
	// generations are pruned even if they are younger than retainAge.
	AuditStreamRetainAge = 30 * 24 * time.Hour
	// AuditStreamMaxArchives bounds rotated archive count.
	AuditStreamMaxArchives = 10
	auditStreamMaxOpenScan = int64(1 << 30)
	auditStreamDirName     = "log"
	auditAnchorName        = ".a2a-public-gateway-audit-state"
	auditAnchorMagic       = "A2AWGAS1"
	auditAnchorMaxSize     = len(auditAnchorMagic) + 2 + 64 + 16 + 8 + sha256.Size + 8 + 8 + sha256.Size
	auditStreamIDSize      = 16
	auditArchiveScanLimit  = 10000
)

var (
	// ErrAuditUnavailable means the durable gateway audit stream cannot
	// accept a durably recorded event. Authenticated sends must fail closed.
	ErrAuditUnavailable = errors.New("public_gateway.audit.event_stream: audit storage unavailable")
	// ErrAuditRejected means the event is not in the closed redacted schema.
	ErrAuditRejected = errors.New("gateway audit event rejected")
)

// AuditStream is a durable, bounded, append-only JSON-lines audit stream for
// the closed AuditEvent model. Each record carries a sequence number, the
// previous record digest and its own canonical integrity digest. Opening an
// existing stream verifies every line; corruption, truncation, replacement or
// permissive storage permissions fail closed with ErrAuditUnavailable.
//
// The stream lives under <dataDir>/log/<event_stream>.jsonl with owner-only
// permissions and rotates into <event_stream>-<timestamp>-<seq>.jsonl.gz
// archives bounded by a byte ceiling, age and archive count.
type AuditStream struct {
	mu          sync.Mutex
	root        *pinnedRoot
	dirRel      string
	dirFile     *os.File
	dirInfo     os.FileInfo
	stream      string
	streamRel   string
	path        string
	file        *os.File
	fileInfo    os.FileInfo
	fileSize    int64
	fileModTime time.Time
	closed      bool
	broken      bool
	now         func() time.Time
	metrics     *Metrics
	headSeq     uint64
	headDigest  string
	rotateBytes int64
	retainAge   time.Duration
	maxArchives int
	streamID    [auditStreamIDSize]byte
	anchor      auditAnchor
	failureCode string
}

// auditAnchor is the protected checkpoint kept outside the mutable audit log
// directory. It binds the stream name and generated identity to the last
// durable head sequence/digest and the retained archive generation range.
type auditAnchor struct {
	stream            string
	streamID          [auditStreamIDSize]byte
	headSeq           uint64
	headDigest        [sha256.Size]byte
	archiveGeneration uint64
	archiveBase       uint64
}

func digestBytes(digest string) [sha256.Size]byte {
	var out [sha256.Size]byte
	if len(digest) == 7+64 && strings.HasPrefix(digest, "sha256:") {
		if raw, err := hex.DecodeString(digest[7:]); err == nil && len(raw) == sha256.Size {
			copy(out[:], raw)
		}
	}
	return out
}

func digestString(digest [sha256.Size]byte) string {
	allZero := true
	for _, b := range digest {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return ""
	}
	return "sha256:" + hex.EncodeToString(digest[:])
}

func sealAuditAnchor(a auditAnchor) []byte {
	body := []byte(auditAnchorMagic)
	body = binary.BigEndian.AppendUint16(body, uint16(len(a.stream)))
	body = append(body, a.stream...)
	body = append(body, a.streamID[:]...)
	body = binary.BigEndian.AppendUint64(body, a.headSeq)
	body = append(body, a.headDigest[:]...)
	body = binary.BigEndian.AppendUint64(body, a.archiveGeneration)
	body = binary.BigEndian.AppendUint64(body, a.archiveBase)
	sum := sha256.Sum256(body)
	return append(body, sum[:]...)
}

func parseAuditAnchor(data []byte) (auditAnchor, bool) {
	var a auditAnchor
	fixed := len(auditAnchorMagic) + 2 + auditStreamIDSize + 8 + sha256.Size + 8 + 8 + sha256.Size
	if len(data) < fixed || len(data) > auditAnchorMaxSize || string(data[:len(auditAnchorMagic)]) != auditAnchorMagic {
		return a, false
	}
	body := data[:len(data)-sha256.Size]
	sum := sha256.Sum256(body)
	if !bytes.Equal(data[len(body):], sum[:]) {
		return a, false
	}
	off := len(auditAnchorMagic)
	nameLen := int(binary.BigEndian.Uint16(data[off:]))
	off += 2
	if nameLen == 0 || nameLen > 64 || len(data) != fixed+nameLen {
		return a, false
	}
	a.stream = string(data[off : off+nameLen])
	off += nameLen
	if !validGatewayID(a.stream) {
		return a, false
	}
	copy(a.streamID[:], data[off:off+auditStreamIDSize])
	off += auditStreamIDSize
	nonZero := false
	for _, b := range a.streamID {
		if b != 0 {
			nonZero = true
			break
		}
	}
	if !nonZero {
		return a, false
	}
	a.headSeq = binary.BigEndian.Uint64(data[off:])
	off += 8
	copy(a.headDigest[:], data[off:off+sha256.Size])
	off += sha256.Size
	a.archiveGeneration = binary.BigEndian.Uint64(data[off:])
	off += 8
	a.archiveBase = binary.BigEndian.Uint64(data[off:])
	if a.headSeq == 0 {
		if digestString(a.headDigest) != "" {
			return a, false
		}
	} else if digestString(a.headDigest) == "" {
		return a, false
	}
	if a.archiveGeneration == 0 {
		if a.archiveBase != 0 {
			return a, false
		}
	} else if a.archiveBase == 0 || a.archiveBase > a.archiveGeneration ||
		a.archiveGeneration-a.archiveBase+1 > auditArchiveScanLimit {
		return a, false
	}
	return a, true
}

func readAuditAnchor(root *os.Root) (auditAnchor, bool, error) {
	if _, err := root.Lstat(auditAnchorName); errors.Is(err, fs.ErrNotExist) {
		return auditAnchor{}, false, nil
	} else if err != nil {
		return auditAnchor{}, false, ErrAuditUnavailable
	}
	data, err := readRegularAt(root, auditAnchorName, privateState, int64(auditAnchorMaxSize))
	if err != nil {
		return auditAnchor{}, false, ErrAuditUnavailable
	}
	a, ok := parseAuditAnchor(data)
	if !ok {
		return auditAnchor{}, false, ErrAuditUnavailable
	}
	return a, true, nil
}

func replaceAuditAnchorAt(root *os.Root, previous, next auditAnchor) error {
	const perm = 0o600
	var f *os.File
	var tmp string
	for attempt := 0; attempt < 8; attempt++ {
		var randBytes [12]byte
		if _, err := rand.Read(randBytes[:]); err != nil {
			return err
		}
		tmp = ".gateway-audit-tmp-" + hex.EncodeToString(randBytes[:])
		var err error
		f, err = root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	if f == nil {
		return errUnsafeFile
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmp)
		}
	}()
	if err := writeSyncClose(f, sealAuditAnchor(next), perm); err != nil {
		return err
	}
	if err := exchangeAuditAnchor(root, tmp); err != nil {
		return err
	}
	raw, err := readRegularAt(root, tmp, privateState, int64(auditAnchorMaxSize))
	if err != nil {
		return ErrAuditUnavailable
	}
	if displaced, ok := parseAuditAnchor(raw); !ok || displaced != previous {
		return ErrAuditUnavailable
	}
	if err := root.Remove(tmp); err != nil {
		return err
	}
	cleanup = false
	return syncDirectoryAt(root, ".")
}

// NewAuditStream opens or prepares the durable gateway audit stream for an
// enabled gateway configuration. A disabled or invalid configuration returns
// an error and creates nothing.
func NewAuditStream(dataDir string, cfg config.PublicGatewayConfig, now func() time.Time) (*AuditStream, error) {
	if cfg.ParseError() != nil || !cfg.Enabled || !cfg.Audit.Enabled || !cfg.Audit.FailClosedOnUnavailable ||
		!validGatewayID(cfg.Audit.EventStream) || dataDir == "" {
		return nil, ErrAuditUnavailable
	}
	pinned, err := pinDataRoot(dataDir)
	if err != nil {
		return nil, ErrAuditUnavailable
	}
	s := &AuditStream{
		root:        pinned,
		dirRel:      auditStreamDirName,
		stream:      cfg.Audit.EventStream,
		streamRel:   filepath.Join(auditStreamDirName, cfg.Audit.EventStream+".jsonl"),
		now:         clockOrDefault(now),
		rotateBytes: AuditStreamRotateBytes,
		retainAge:   AuditStreamRetainAge,
		maxArchives: AuditStreamMaxArchives,
	}
	s.path = filepath.Join(pinned.abs, s.streamRel)
	cleanup := true
	defer func() {
		if cleanup {
			s.closeLocked()
		}
	}()
	before, err := pinned.root.Lstat(s.dirRel)
	if err != nil || !before.IsDir() {
		return nil, ErrAuditUnavailable
	}
	dir, err := pinned.root.Open(s.dirRel)
	if err != nil {
		return nil, ErrAuditUnavailable
	}
	info, err := dir.Stat()
	if err != nil || !os.SameFile(before, info) || !info.IsDir() || checkDirectoryProtection(dir, info) != nil {
		_ = dir.Close()
		return nil, ErrAuditUnavailable
	}
	s.dirFile, s.dirInfo = dir, info
	// Validate that the configured directory path still names this protected
	// directory.
	if err := s.verifyDirectoryLocked(); err != nil {
		return nil, ErrAuditUnavailable
	}
	// If a current stream file exists, verify its permissions and full chain
	// before admitting a single event. The protected external anchor is the
	// authority on stream identity, head and archive generations: a missing
	// anchor with existing files, or an anchor whose head/archives disagree
	// with the stream, fails closed instead of treating deletion as fresh.
	anchor, found, aerr := readAuditAnchor(pinned.root)
	if aerr != nil {
		return nil, ErrAuditUnavailable
	}
	if !found {
		if _, err := pinned.root.Lstat(s.streamRel); !errors.Is(err, fs.ErrNotExist) {
			return nil, ErrAuditUnavailable
		}
		archives, lerr := s.listArchivesLocked()
		if lerr != nil || len(archives) > 0 {
			return nil, ErrAuditUnavailable
		}
		var id [auditStreamIDSize]byte
		if _, err := rand.Read(id[:]); err != nil {
			return nil, ErrAuditUnavailable
		}
		anchor = auditAnchor{stream: s.stream, streamID: id}
		if err := createFileExclusiveAt(pinned.root, auditAnchorName, sealAuditAnchor(anchor), 0o600); err != nil {
			return nil, ErrAuditUnavailable
		}
	}
	if anchor.stream != s.stream {
		return nil, ErrAuditUnavailable
	}
	s.anchor = anchor
	s.streamID = anchor.streamID
	if err := s.verifyHistoryLocked(); err != nil {
		return nil, ErrAuditUnavailable
	}
	cleanup = false
	return s, nil
}

// SetMetrics attaches shared failure counters to the stream.
func (s *AuditStream) SetMetrics(m *Metrics) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.metrics = m
	s.mu.Unlock()
}

// EmitAdministrative durably appends one administrative or failure event from
// the closed administrative set. It never accepts payload, credential or
// caller-request fields for administrative events: those are redacted by the
// closed schema and this helper additionally refuses a non-administrative name.
func (s *AuditStream) EmitAdministrative(ctx context.Context, event AuditEvent) error {
	if !IsAdministrativeAuditEvent(event.Event) {
		return ErrAuditRejected
	}
	event.Side = "gateway"
	event.CallerAuthenticated = false
	event.CallerPrincipal = ""
	event.CallerKeyID = ""
	event.SourceAddress = ""
	event.TrustedProxy = false
	event.DestinationNode = ""
	event.DestinationAgent = ""
	event.Kind = ""
	event.ContentType = ""
	event.PayloadBytes = 0
	event.Deadline = ""
	event.JSONRPCIDDigest = ""
	event.Rule = ""
	event.ReplayOutcome = ""
	event.IdempotencyOutcome = ""
	event.NativeMessageID = ""
	if event.Decision == "" {
		if event.Outcome == "failure" || event.ErrorCode != "" {
			event.Decision = AuditDecisionFailure
		} else {
			event.Decision = AuditDecisionSuccess
		}
	}
	return s.Emit(ctx, event)
}

// ConfigureRetention replaces the rotation and archive bounds. It exists for
// reusable local configuration and deterministic tests; invalid values are
// refused leaving the previous bounds in force. maxAge is the active-stream
// rotation age and minimum retention window; maxArchives is a strict count
// cap, so pruning may remove an archive younger than maxAge to keep the
// retained set bounded.
func (s *AuditStream) ConfigureRetention(maxBytes int64, maxAge time.Duration, maxArchives int) error {
	if s == nil {
		return ErrAuditUnavailable
	}
	if maxBytes < 512 || maxBytes > 1<<30 || maxAge <= 0 || maxAge > 10*365*24*time.Hour ||
		maxArchives < 1 || maxArchives > 1000 {
		return ErrAuditUnavailable
	}
	s.mu.Lock()
	s.rotateBytes = maxBytes
	s.retainAge = maxAge
	s.maxArchives = maxArchives
	s.mu.Unlock()
	return nil
}

// StreamPath returns the current stream file path for local diagnostics.
func (s *AuditStream) StreamPath() string {
	if s == nil {
		return ""
	}
	return s.path
}

// StreamName returns the configured event stream name.
func (s *AuditStream) StreamName() string {
	if s == nil {
		return ""
	}
	return s.stream
}

// Healthy reports whether the stream is open and has not failed closed.
func (s *AuditStream) Healthy() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.closed && !s.broken
}

// AuditStreamStatus is a bounded local diagnostic snapshot of the durable
// stream state. It carries no path, content or credential fields.
type AuditStreamStatus struct {
	Healthy           bool   `json:"healthy"`
	Closed            bool   `json:"closed"`
	Broken            bool   `json:"broken"`
	Reason            string `json:"reason,omitempty"`
	HeadSequence      uint64 `json:"head_sequence"`
	ArchiveGeneration uint64 `json:"archive_generation"`
}

// Status returns a bounded diagnostic snapshot for local health reporting.
func (s *AuditStream) Status() AuditStreamStatus {
	if s == nil {
		return AuditStreamStatus{Broken: true, Reason: "unavailable"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	reason := s.failureCode
	if s.closed && reason == "" {
		reason = "closed"
	}
	if s.broken && reason == "" {
		reason = "audit_unavailable"
	}
	return AuditStreamStatus{
		Healthy:           !s.closed && !s.broken,
		Closed:            s.closed,
		Broken:            s.broken,
		Reason:            reason,
		HeadSequence:      s.headSeq,
		ArchiveGeneration: s.anchor.archiveGeneration,
	}
}

func (s *AuditStream) verifyDirectoryLocked() error {
	if s.root == nil || s.dirFile == nil || s.dirInfo == nil {
		return ErrAuditUnavailable
	}
	current, err := s.root.root.Lstat(s.dirRel)
	if err != nil || !current.IsDir() || !os.SameFile(current, s.dirInfo) {
		return ErrAuditUnavailable
	}
	info, err := s.dirFile.Stat()
	if err != nil || !info.IsDir() || !os.SameFile(info, s.dirInfo) || checkDirectoryProtection(s.dirFile, info) != nil {
		return ErrAuditUnavailable
	}
	return nil
}

type auditChain struct {
	count      int
	firstSeq   uint64
	firstPrev  string
	lastSeq    uint64
	lastDigest string
}

type auditArchiveEntry struct {
	base string
	gen  uint64
	rel  string
	gz   bool
}

func scanAuditChain(reader io.Reader) (auditChain, error) {
	var c auditChain
	br := bufio.NewReaderSize(reader, MaxAuditRecordBytes+1)
	var prevSeq uint64
	var prevDigest string
	seen := false
	total := int64(0)
	for {
		line, err := br.ReadBytes('\n')
		if err == io.EOF && len(line) == 0 {
			break
		}
		if err != nil || len(line) == 0 || line[len(line)-1] != '\n' || len(line) > MaxAuditRecordBytes {
			return auditChain{}, ErrAuditUnavailable
		}
		total += int64(len(line))
		if total > auditStreamMaxOpenScan {
			return auditChain{}, ErrAuditUnavailable
		}
		ev, err := parseAuditRecord(line[:len(line)-1])
		if err != nil {
			return auditChain{}, ErrAuditUnavailable
		}
		if !seen {
			if ev.Sequence == 0 {
				return auditChain{}, ErrAuditUnavailable
			}
			if ev.Sequence == 1 {
				if ev.PrevDigest != "" {
					return auditChain{}, ErrAuditUnavailable
				}
			} else if !validAuditDigest(ev.PrevDigest, 64) {
				return auditChain{}, ErrAuditUnavailable
			}
			c.firstSeq, c.firstPrev = ev.Sequence, ev.PrevDigest
		} else if ev.Sequence != prevSeq+1 || ev.PrevDigest != prevDigest {
			return auditChain{}, ErrAuditUnavailable
		}
		seen = true
		c.count++
		prevSeq, prevDigest = ev.Sequence, ev.Integrity
	}
	if seen {
		c.lastSeq, c.lastDigest = prevSeq, prevDigest
	}
	return c, nil
}

// scanAuditFile verifies every line of the current stream file. It rejects a
// partial trailing line, duplicate/unknown members, a broken chain or an
// integrity mismatch.
func scanAuditFile(f *os.File, size int64) (uint64, string, error) {
	chain, err := scanAuditFileChain(f, size)
	if err != nil {
		return 0, "", err
	}
	return chain.lastSeq, chain.lastDigest, nil
}

func scanAuditFileChain(f *os.File, size int64) (auditChain, error) {
	if size < 0 || size > auditStreamMaxOpenScan {
		return auditChain{}, ErrAuditUnavailable
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return auditChain{}, ErrAuditUnavailable
	}
	chain, err := scanAuditChain(io.NewSectionReader(f, 0, size))
	if err != nil {
		return auditChain{}, err
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return auditChain{}, ErrAuditUnavailable
	}
	return chain, nil
}

func (s *AuditStream) listArchivesLocked() ([]auditArchiveEntry, error) {
	d, err := s.root.root.Open(s.dirRel)
	if err != nil {
		return nil, ErrAuditUnavailable
	}
	names, err := d.Readdirnames(-1)
	closeErr := d.Close()
	if err != nil || closeErr != nil {
		return nil, ErrAuditUnavailable
	}
	prefix := s.stream + "-"
	byBase := map[string]auditArchiveEntry{}
	for _, name := range names {
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		var base string
		gz := false
		switch {
		case strings.HasSuffix(name, ".jsonl.gz"):
			base = strings.TrimSuffix(name, ".jsonl.gz")
			gz = true
		case strings.HasSuffix(name, ".jsonl"):
			base = strings.TrimSuffix(name, ".jsonl")
		default:
			continue
		}
		if _, dup := byBase[base]; dup {
			return nil, ErrAuditUnavailable
		}
		rest := strings.TrimPrefix(base, prefix)
		idx := strings.LastIndexByte(rest, '-')
		if idx <= 0 || idx >= len(rest)-1 {
			return nil, ErrAuditUnavailable
		}
		stamp := rest[:idx]
		seqText := rest[idx+1:]
		if stamp == "" || len(seqText) == 0 || len(seqText) > 20 {
			return nil, ErrAuditUnavailable
		}
		for i := 0; i < len(seqText); i++ {
			if seqText[i] < '0' || seqText[i] > '9' {
				return nil, ErrAuditUnavailable
			}
		}
		gen, perr := strconv.ParseUint(seqText, 10, 64)
		if perr != nil || gen == 0 {
			return nil, ErrAuditUnavailable
		}
		rel := filepath.Join(s.dirRel, name)
		byBase[base] = auditArchiveEntry{base: base, gen: gen, rel: rel, gz: gz}
	}
	entries := make([]auditArchiveEntry, 0, len(byBase))
	for _, e := range byBase {
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].gen == entries[j].gen {
			return entries[i].base < entries[j].base
		}
		return entries[i].gen < entries[j].gen
	})
	for i := 1; i < len(entries); i++ {
		if entries[i].gen == entries[i-1].gen {
			return nil, ErrAuditUnavailable
		}
	}
	return entries, nil
}

func scanAuditArchiveAt(root *os.Root, rel string, gz bool) (auditChain, error) {
	before, err := root.Lstat(rel)
	if err != nil || !before.Mode().IsRegular() {
		return auditChain{}, ErrAuditUnavailable
	}
	f, err := root.Open(rel)
	if err != nil {
		return auditChain{}, ErrAuditUnavailable
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) || !info.Mode().IsRegular() ||
		checkFileProtection(f, info, privateState) != nil {
		return auditChain{}, ErrAuditUnavailable
	}
	var reader io.Reader = f
	var zr *gzip.Reader
	if gz {
		zr, err = gzip.NewReader(f)
		if err != nil {
			return auditChain{}, ErrAuditUnavailable
		}
		reader = zr
	}
	chain, err := scanAuditChain(reader)
	if zr != nil {
		closeErr := zr.Close()
		if err == nil && closeErr != nil {
			err = ErrAuditUnavailable
		}
	}
	if err != nil {
		return auditChain{}, ErrAuditUnavailable
	}
	return chain, nil
}

func (s *AuditStream) verifyArchivesLocked(anchor *auditAnchor) (lastSeq uint64, lastDigest string, havePrev bool, err error) {
	entries, err := s.listArchivesLocked()
	if err != nil {
		return 0, "", false, ErrAuditUnavailable
	}
	if anchor.archiveGeneration == 0 {
		if len(entries) != 0 || anchor.archiveBase != 0 {
			return 0, "", false, ErrAuditUnavailable
		}
		return 0, "", false, nil
	}
	expected := anchor.archiveGeneration - anchor.archiveBase + 1
	if expected == 0 || expected > auditArchiveScanLimit || uint64(len(entries)) != expected {
		return 0, "", false, ErrAuditUnavailable
	}
	byGen := make(map[uint64]auditArchiveEntry, len(entries))
	for _, e := range entries {
		if e.gen < anchor.archiveBase || e.gen > anchor.archiveGeneration {
			return 0, "", false, ErrAuditUnavailable
		}
		if _, dup := byGen[e.gen]; dup {
			return 0, "", false, ErrAuditUnavailable
		}
		byGen[e.gen] = e
	}
	for gen := anchor.archiveBase; gen <= anchor.archiveGeneration; gen++ {
		e, ok := byGen[gen]
		if !ok {
			return 0, "", false, ErrAuditUnavailable
		}
		chain, err := scanAuditArchiveAt(s.root.root, e.rel, e.gz)
		if err != nil || chain.count == 0 {
			return 0, "", false, ErrAuditUnavailable
		}
		if havePrev {
			if chain.firstSeq != lastSeq+1 || chain.firstPrev != lastDigest {
				return 0, "", false, ErrAuditUnavailable
			}
		} else if anchor.archiveBase == 1 {
			if chain.firstSeq != 1 || chain.firstPrev != "" {
				return 0, "", false, ErrAuditUnavailable
			}
		} else if chain.firstSeq <= 1 || !validAuditDigest(chain.firstPrev, 64) {
			return 0, "", false, ErrAuditUnavailable
		}
		lastSeq, lastDigest, havePrev = chain.lastSeq, chain.lastDigest, true
	}
	return lastSeq, lastDigest, havePrev, nil
}

func verifyAuditContinuity(chain auditChain, prevSeq uint64, prevDigest string, havePrev bool) error {
	if chain.count == 0 {
		return nil
	}
	if havePrev {
		if chain.firstSeq != prevSeq+1 || chain.firstPrev != prevDigest {
			return ErrAuditUnavailable
		}
		return nil
	}
	if chain.firstSeq != 1 || chain.firstPrev != "" {
		return ErrAuditUnavailable
	}
	return nil
}

func (s *AuditStream) verifyHistoryLocked() error {
	if err := s.verifyDirectoryLocked(); err != nil {
		return ErrAuditUnavailable
	}
	anchor := s.anchor
	prevSeq, prevDigest, havePrev, err := s.verifyArchivesLocked(&anchor)
	if err != nil {
		return ErrAuditUnavailable
	}
	history := anchor.headSeq > 0 || anchor.archiveGeneration > 0
	before, lerr := s.root.root.Lstat(s.streamRel)
	if lerr != nil {
		if !errors.Is(lerr, fs.ErrNotExist) || history || havePrev {
			return ErrAuditUnavailable
		}
		s.file, s.fileInfo = nil, nil
		s.fileSize, s.fileModTime = 0, time.Time{}
		s.headSeq, s.headDigest = 0, ""
		return nil
	}
	if !before.Mode().IsRegular() {
		return ErrAuditUnavailable
	}
	f, err := s.root.root.OpenFile(s.streamRel, os.O_RDWR|os.O_APPEND, 0)
	if err != nil {
		return ErrAuditUnavailable
	}
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) || !info.Mode().IsRegular() ||
		checkFileProtection(f, info, privateState) != nil {
		_ = f.Close()
		return ErrAuditUnavailable
	}
	chain, err := scanAuditFileChain(f, info.Size())
	if err != nil {
		_ = f.Close()
		return ErrAuditUnavailable
	}
	if chain.count == 0 {
		if history || havePrev || anchor.headSeq != 0 || digestString(anchor.headDigest) != "" {
			_ = f.Close()
			return ErrAuditUnavailable
		}
	} else {
		if err := verifyAuditContinuity(chain, prevSeq, prevDigest, havePrev); err != nil {
			_ = f.Close()
			return ErrAuditUnavailable
		}
		if chain.lastSeq != anchor.headSeq || chain.lastDigest != digestString(anchor.headDigest) {
			_ = f.Close()
			return ErrAuditUnavailable
		}
	}
	s.file, s.fileInfo = f, info
	s.fileSize, s.fileModTime = info.Size(), info.ModTime()
	s.headSeq = anchor.headSeq
	s.headDigest = digestString(anchor.headDigest)
	if anchor.headSeq == 0 {
		s.headDigest = ""
	}
	return nil
}

func (s *AuditStream) openEmptyCurrentLocked() error {
	if s.file != nil {
		return nil
	}
	before, err := s.root.root.Lstat(s.streamRel)
	if err != nil || !before.Mode().IsRegular() {
		return ErrAuditUnavailable
	}
	f, err := s.root.root.OpenFile(s.streamRel, os.O_RDWR|os.O_APPEND, 0)
	if err != nil {
		return ErrAuditUnavailable
	}
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) || !info.Mode().IsRegular() ||
		checkFileProtection(f, info, privateState) != nil || info.Size() != 0 {
		_ = f.Close()
		return ErrAuditUnavailable
	}
	s.file, s.fileInfo = f, info
	s.fileSize, s.fileModTime = info.Size(), info.ModTime()
	return nil
}

func parseAuditRecord(raw []byte) (AuditEvent, error) {
	var ev AuditEvent
	if len(raw) == 0 || len(raw) > MaxAuditRecordBytes {
		return AuditEvent{}, ErrAuditUnavailable
	}
	if jcs.Unmarshal(raw, &ev) != nil {
		return AuditEvent{}, ErrAuditUnavailable
	}
	integrity := ev.Integrity
	if !validAuditDigest(integrity, 64) || ev.Sequence == 0 || !validAuditDigest(ev.PrevDigest, 64) && ev.PrevDigest != "" {
		return AuditEvent{}, ErrAuditUnavailable
	}
	expected, err := auditRecordIntegrity(ev)
	if err != nil || expected != integrity {
		return AuditEvent{}, ErrAuditUnavailable
	}
	clean := SanitizeAuditEvent(ev)
	clean.Sequence, clean.PrevDigest, clean.Integrity = ev.Sequence, ev.PrevDigest, ev.Integrity
	if clean != ev || ValidateAuditEvent(clean) != nil {
		return AuditEvent{}, ErrAuditUnavailable
	}
	return ev, nil
}

// auditRecordIntegrity computes the canonical digest and canonical JSON of an
// event including its sequence and previous digest but excluding Integrity.
func auditRecordIntegrity(ev AuditEvent) (string, error) {
	ev.Integrity = ""
	canonical, err := jcs.Marshal(ev)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func sealAuditRecord(ev AuditEvent) ([]byte, string, error) {
	digest, err := auditRecordIntegrity(ev)
	if err != nil {
		return nil, "", err
	}
	ev.Integrity = digest
	canonical, err := jcs.Marshal(ev)
	if err != nil {
		return nil, "", err
	}
	if len(canonical)+1 > MaxAuditRecordBytes {
		return nil, "", ErrAuditRejected
	}
	return append(canonical, '\n'), digest, nil
}

// Emit validates, redacts, chains and durably appends one closed audit event.
// It returns only after the line is synced to stable storage. Any storage,
// permission, rotation or integrity failure returns ErrAuditUnavailable.
func (s *AuditStream) Emit(ctx context.Context, event AuditEvent) error {
	if s == nil {
		return ErrAuditUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return ErrAuditUnavailable
	}
	event = SanitizeAuditEvent(event)
	if event.Event == "" {
		return ErrAuditRejected
	}
	if event.EventTime == "" {
		event.EventTime = timestampNow(s.now())
	}
	if event.EventID == "" {
		event.EventID = ids.UUIDv7()
	}
	if err := ValidateAuditEvent(event); err != nil {
		return ErrAuditRejected
	}
	// Bound the event before chain metadata is added.
	event.Sequence, event.PrevDigest, event.Integrity = 0, "", ""
	canonical, err := jcs.Marshal(event)
	if err != nil || len(canonical) > MaxAuditEventBytes {
		return ErrAuditRejected
	}
	if err := s.lockContext(ctx); err != nil {
		return ErrAuditUnavailable
	}
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return ErrAuditUnavailable
	}
	if s.closed || s.broken {
		return ErrAuditUnavailable
	}
	if err := s.verifyDirectoryLocked(); err != nil {
		s.failLocked("directory_invalid")
		return ErrAuditUnavailable
	}
	if s.file == nil {
		if err := ctx.Err(); err != nil {
			return ErrAuditUnavailable
		}
		if _, err := s.root.root.Lstat(s.streamRel); !errors.Is(err, fs.ErrNotExist) {
			// A file appearing after open was not verified by us.
			s.failLocked("stream_replaced")
			return ErrAuditUnavailable
		}
		if err := createFileExclusiveAt(s.root.root, s.streamRel, nil, 0o600); err != nil {
			s.failMetricsLocked()
			return ErrAuditUnavailable
		}
		if err := s.openEmptyCurrentLocked(); err != nil {
			s.failMetricsLocked()
			return ErrAuditUnavailable
		}
	}
	if err := s.verifyFileLocked(); err != nil {
		s.failLocked("stream_invalid")
		return ErrAuditUnavailable
	}
	if s.headSeq == math.MaxUint64 {
		return ErrAuditUnavailable
	}
	event.Sequence = s.headSeq + 1
	event.PrevDigest = s.headDigest
	line, digest, err := sealAuditRecord(event)
	if err != nil {
		return err
	}
	now := s.now()
	if err := ctx.Err(); err != nil {
		return ErrAuditUnavailable
	}
	if s.shouldRotateLocked(now, int64(len(line))) {
		if err := s.rotateLocked(now); err != nil {
			s.failLocked("rotation_failed")
			return ErrAuditUnavailable
		}
		if err := s.ensureFreshFileLocked(); err != nil {
			s.failLocked("stream_create_failed")
			return ErrAuditUnavailable
		}
	}
	if err := s.verifyFileLocked(); err != nil {
		s.failLocked("stream_invalid")
		return ErrAuditUnavailable
	}
	info, err := s.file.Stat()
	if err != nil {
		s.failLocked("stream_stat_failed")
		return ErrAuditUnavailable
	}
	before := info.Size()
	if before > 0 && before+int64(len(line)) > s.rotateBytes {
		// The line length was checked against rotation above; a concurrent
		// external append could still grow the file. Rotate once more and
		// retry the sealed line.
		if err := s.rotateLocked(now); err != nil {
			s.failLocked("rotation_failed")
			return ErrAuditUnavailable
		}
		if err := s.ensureFreshFileLocked(); err != nil {
			s.failLocked("stream_create_failed")
			return ErrAuditUnavailable
		}
		if info, err = s.file.Stat(); err != nil {
			s.failLocked("stream_stat_failed")
			return ErrAuditUnavailable
		}
		before = info.Size()
	}
	if err := ctx.Err(); err != nil {
		return ErrAuditUnavailable
	}
	n, werr := s.file.Write(line)
	if werr == nil && n != len(line) {
		werr = io.ErrShortWrite
	}
	if werr == nil {
		if err := ctx.Err(); err != nil {
			s.rollbackAppendLocked(before, "context_cancelled")
			return ErrAuditUnavailable
		}
	}
	if werr == nil {
		werr = s.file.Sync()
	}
	if werr != nil {
		s.rollbackAppendLocked(before, "append_failed")
		return ErrAuditUnavailable
	}
	// Re-stat so the in-memory identity check sees the grown file.
	if info, err := s.file.Stat(); err == nil {
		s.fileInfo = info
		s.fileSize, s.fileModTime = info.Size(), info.ModTime()
	} else {
		s.failLocked("stream_stat_failed")
		return ErrAuditUnavailable
	}
	s.headSeq = event.Sequence
	s.headDigest = digest
	nextAnchor := s.anchor
	nextAnchor.headSeq = event.Sequence
	nextAnchor.headDigest = digestBytes(digest)
	if err := replaceAuditAnchorAt(s.root.root, s.anchor, nextAnchor); err != nil {
		s.failLocked("anchor_update_failed")
		return ErrAuditUnavailable
	}
	s.anchor = nextAnchor
	return nil
}

func (s *AuditStream) lockContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return ErrAuditUnavailable
	}
	if s.mu.TryLock() {
		if ctx.Err() != nil {
			s.mu.Unlock()
			return ErrAuditUnavailable
		}
		return nil
	}
	timer := time.NewTimer(time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ErrAuditUnavailable
		case <-timer.C:
			if s.mu.TryLock() {
				if ctx.Err() != nil {
					s.mu.Unlock()
					return ErrAuditUnavailable
				}
				return nil
			}
			timer.Reset(time.Millisecond)
		}
	}
}

func (s *AuditStream) failLocked(reason string) {
	s.broken = true
	s.failureCode = reason
	s.failMetricsLocked()
}

func (s *AuditStream) rollbackAppendLocked(before int64, reason string) {
	rollback := s.file.Truncate(before)
	if rollback == nil {
		rollback = s.file.Sync()
	}
	if rollback != nil {
		// The stream can no longer prove a clean append tail; fail closed
		// until a verified reopen.
		s.failLocked("rollback_failed")
		_ = s.file.Close()
		s.file, s.fileInfo = nil, nil
		return
	}
	if info, err := s.file.Stat(); err == nil {
		s.fileInfo = info
		s.fileSize, s.fileModTime = info.Size(), info.ModTime()
	}
	if reason == "append_failed" {
		s.failMetricsLocked()
	}
}

func (s *AuditStream) failMetricsLocked() {
	if s.metrics != nil {
		s.metrics.IncAuditFailure()
	}
}

func (s *AuditStream) verifyFileLocked() error {
	if s.file == nil || s.fileInfo == nil {
		return ErrAuditUnavailable
	}
	current, err := s.root.root.Lstat(s.streamRel)
	if err != nil || !current.Mode().IsRegular() || !os.SameFile(current, s.fileInfo) {
		return ErrAuditUnavailable
	}
	info, err := s.file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(info, s.fileInfo) ||
		checkFileProtection(s.file, info, privateState) != nil {
		return ErrAuditUnavailable
	}
	if info.Size() != s.fileSize || !info.ModTime().Equal(s.fileModTime) {
		return ErrAuditUnavailable
	}
	// For bounded-sized active streams, re-verify the complete chain before
	// every append so same-size in-place tampering is detected immediately as
	// well as on reopen. Larger streams rely on the open-time verification and
	// identity/size/time checks to keep append cost constant.
	const fullVerifyLimit = 1 << 20
	if s.fileSize <= fullVerifyLimit {
		chain, err := scanAuditFileChain(s.file, s.fileSize)
		if err != nil {
			return ErrAuditUnavailable
		}
		if chain.count == 0 {
			return nil
		}
		if chain.lastSeq != s.headSeq || chain.lastDigest != s.headDigest {
			return ErrAuditUnavailable
		}
	}
	return nil
}

func (s *AuditStream) shouldRotateLocked(now time.Time, lineLen int64) bool {
	if s.file == nil || s.fileInfo == nil {
		return false
	}
	info, err := s.file.Stat()
	if err != nil || info.Size() == 0 {
		return false
	}
	if info.Size()+lineLen > s.rotateBytes {
		return true
	}
	return now.Sub(info.ModTime()) >= s.retainAge
}

func (s *AuditStream) ensureFreshFileLocked() error {
	if s.file != nil {
		return nil
	}
	if _, err := s.root.root.Lstat(s.streamRel); !errors.Is(err, fs.ErrNotExist) {
		return ErrAuditUnavailable
	}
	if err := createFileExclusiveAt(s.root.root, s.streamRel, nil, 0o600); err != nil {
		return ErrAuditUnavailable
	}
	return s.openEmptyCurrentLocked()
}

func (s *AuditStream) verifyForRotationLocked() error {
	if err := s.verifyDirectoryLocked(); err != nil {
		return ErrAuditUnavailable
	}
	fresh, found, err := readAuditAnchor(s.root.root)
	if err != nil || !found || fresh != s.anchor {
		return ErrAuditUnavailable
	}
	prevSeq, prevDigest, havePrev, err := s.verifyArchivesLocked(&fresh)
	if err != nil {
		return ErrAuditUnavailable
	}
	if err := s.verifyFileLocked(); err != nil {
		return ErrAuditUnavailable
	}
	chain, err := scanAuditFileChain(s.file, s.fileSize)
	if err != nil || chain.count == 0 || chain.lastSeq != s.headSeq || chain.lastDigest != s.headDigest {
		return ErrAuditUnavailable
	}
	if err := verifyAuditContinuity(chain, prevSeq, prevDigest, havePrev); err != nil {
		return ErrAuditUnavailable
	}
	return nil
}

func (s *AuditStream) rotateLocked(now time.Time) error {
	if s.file == nil {
		return nil
	}
	if err := s.verifyForRotationLocked(); err != nil {
		return ErrAuditUnavailable
	}
	gen := s.anchor.archiveGeneration + 1
	archiveBase := s.anchor.archiveBase
	if archiveBase == 0 {
		archiveBase = gen
	}
	stamp := now.UTC().Format("20060102T150405.000000000Z")
	base := s.stream + "-" + stamp + "-" + padArchiveSeq(gen)
	gzRel := filepath.Join(s.dirRel, base+".jsonl.gz")
	rawRel := filepath.Join(s.dirRel, base+".jsonl")
	if _, err := s.root.root.Lstat(rawRel); !errors.Is(err, fs.ErrNotExist) {
		return ErrAuditUnavailable
	}
	if _, err := s.root.root.Lstat(gzRel); !errors.Is(err, fs.ErrNotExist) {
		return ErrAuditUnavailable
	}
	if err := s.writeArchiveLocked(s.file, gzRel); err != nil {
		return ErrAuditUnavailable
	}
	if err := s.file.Close(); err != nil {
		s.file, s.fileInfo = nil, nil
		return ErrAuditUnavailable
	}
	s.file, s.fileInfo = nil, nil
	if err := s.root.root.Remove(s.streamRel); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return ErrAuditUnavailable
	}
	if err := syncDirectoryAt(s.root.root, s.dirRel); err != nil {
		return ErrAuditUnavailable
	}
	newBase, err := s.pruneArchivesLocked(gen)
	if err != nil {
		return ErrAuditUnavailable
	}
	if newBase != 0 {
		archiveBase = newBase
	}
	nextAnchor := s.anchor
	nextAnchor.archiveGeneration = gen
	nextAnchor.archiveBase = archiveBase
	if err := replaceAuditAnchorAt(s.root.root, s.anchor, nextAnchor); err != nil {
		return ErrAuditUnavailable
	}
	s.anchor = nextAnchor
	return nil
}

func padArchiveSeq(n uint64) string {
	const width = 6
	s := formatUint(n)
	if len(s) >= width {
		return s
	}
	return strings.Repeat("0", width-len(s)) + s
}

func formatUint(n uint64) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func (s *AuditStream) writeArchiveLocked(src *os.File, gzRel string) error {
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return ErrAuditUnavailable
	}
	dst, err := s.root.root.OpenFile(gzRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return ErrAuditUnavailable
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = dst.Close()
			_ = s.root.root.Remove(gzRel)
		}
	}()
	zw := gzip.NewWriter(dst)
	if _, err := io.Copy(zw, src); err != nil {
		_ = zw.Close()
		return ErrAuditUnavailable
	}
	if err := zw.Close(); err != nil {
		return ErrAuditUnavailable
	}
	if err := dst.Chmod(0o600); err != nil {
		return ErrAuditUnavailable
	}
	if err := dst.Sync(); err != nil {
		return ErrAuditUnavailable
	}
	info, err := dst.Stat()
	if err != nil || checkFileProtection(dst, info, privateState) != nil {
		return ErrAuditUnavailable
	}
	if err := dst.Close(); err != nil {
		return ErrAuditUnavailable
	}
	if err := syncDirectoryAt(s.root.root, s.dirRel); err != nil {
		return ErrAuditUnavailable
	}
	cleanup = false
	return nil
}

func (s *AuditStream) archiveBasesLocked() ([]string, error) {
	entries, err := s.listArchivesLocked()
	if err != nil {
		return nil, ErrAuditUnavailable
	}
	bases := make([]string, 0, len(entries))
	for _, e := range entries {
		bases = append(bases, e.base)
	}
	return bases, nil
}

func (s *AuditStream) pruneArchivesLocked(generation uint64) (uint64, error) {
	entries, err := s.listArchivesLocked()
	if err != nil {
		return 0, ErrAuditUnavailable
	}
	// Enforce the strict bounded archive count. An archive older than the
	// retained generation window is pruned regardless of its age, so storage
	// stays bounded even when high volume produces more than maxArchives
	// rotations inside retainAge.
	keepFrom := uint64(1)
	if uint64(s.maxArchives) < generation {
		keepFrom = generation - uint64(s.maxArchives) + 1
	}
	oldestKept := generation
	removed := false
	for _, e := range entries {
		if e.gen >= keepFrom {
			if e.gen < oldestKept {
				oldestKept = e.gen
			}
			continue
		}
		for _, ext := range []string{".jsonl.gz", ".jsonl"} {
			name := filepath.Join(s.dirRel, e.base+ext)
			if err := s.root.root.Remove(name); err == nil {
				removed = true
			} else if !errors.Is(err, fs.ErrNotExist) {
				return 0, ErrAuditUnavailable
			}
		}
	}
	if removed {
		if err := syncDirectoryAt(s.root.root, s.dirRel); err != nil {
			return 0, ErrAuditUnavailable
		}
	}
	return oldestKept, nil
}

// ArchiveNames returns the retained archive base names oldest first. It is a
// bounded local diagnostic helper, not a listener or admin surface.
func (s *AuditStream) ArchiveNames() ([]string, error) {
	if s == nil {
		return nil, ErrAuditUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.broken {
		return nil, ErrAuditUnavailable
	}
	if err := s.verifyDirectoryLocked(); err != nil {
		return nil, ErrAuditUnavailable
	}
	fresh, found, err := readAuditAnchor(s.root.root)
	if err != nil || !found || fresh != s.anchor {
		s.failLocked("anchor_invalid")
		return nil, ErrAuditUnavailable
	}
	if _, _, _, err := s.verifyArchivesLocked(&fresh); err != nil {
		s.failLocked("archive_invalid")
		return nil, ErrAuditUnavailable
	}
	return s.archiveBasesLocked()
}

// Close closes the stream and its pinned data root. It is idempotent and
// bounds how long it waits to acquire the stream lock so lifecycle shutdown
// cannot be held hostage by a stuck append.
func (s *AuditStream) Close() error {
	if s == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), auditAdminTimeout)
	defer cancel()
	if err := s.lockContext(ctx); err != nil {
		return ErrAuditUnavailable
	}
	defer s.mu.Unlock()
	return s.closeLocked()
}

func (s *AuditStream) closeLocked() error {
	if s.closed {
		return nil
	}
	s.closed = true
	var err error
	if s.file != nil {
		err = errors.Join(err, s.file.Close())
		s.file, s.fileInfo = nil, nil
	}
	if s.dirFile != nil {
		err = errors.Join(err, s.dirFile.Close())
		s.dirFile = nil
	}
	if s.root != nil {
		err = errors.Join(err, s.root.Close())
		s.root = nil
	}
	return err
}

// readAuditStreamLines reads all lines from the current file for local tests
// and diagnostics without exposing raw storage outside the package.
func readAuditStreamLines(path string) ([][]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	if raw[len(raw)-1] != '\n' {
		return nil, ErrAuditUnavailable
	}
	parts := bytes.Split(raw[:len(raw)-1], []byte{'\n'})
	out := make([][]byte, 0, len(parts))
	for _, p := range parts {
		out = append(out, append([]byte(nil), p...))
	}
	return out, nil
}
