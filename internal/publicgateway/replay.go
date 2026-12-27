package publicgateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/fsutil"
)

var (
	ErrReplay            = errors.New("gateway request already used")
	ErrReplayUnavailable = errors.New("public_gateway.auth.replay_store_dir: replay storage unavailable")
)

// A bounded, checksummed snapshot. The header holds the format version, the
// provisioned store identity, the committed generation, and the last admission
// time. Fixed-size (digest, expiry) records follow, then a checksum. No raw
// nonce or caller data is stored.
const (
	replayMagic        = "A2ARP002"
	replayMarkerName   = "ledger.lock"
	replayLedgerName   = "ledger"
	replayStoreIDSize  = 16
	replayMarkerSize   = len(replayMagic) + replayStoreIDSize
	replayHeader       = len(replayMagic) + replayStoreIDSize + 8 + 8
	replayRecord       = sha256.Size + 8
	replayCapacity     = 65536
	replayMaxBytes     = replayHeader + replayCapacity*replayRecord + sha256.Size
	replayMaxDirLength = 4096
)

// Durable provisioning state lives outside the replay directory. It binds the
// replay path and policy to a provisioned store identity and the latest
// committed ledger generation and digest. Its presence distinguishes first
// provisioning from recovery after the ledger directory or replay files have
// disappeared; its continuity checks detect replacement or stale restoration.
const (
	replayAnchorName    = ".a2a-public-gateway-replay-state"
	replayAnchorMagic   = "A2ARPST2"
	replayAnchorMaxSize = len(replayAnchorMagic) + 2 + replayMaxDirLength + 8 + 8 + replayStoreIDSize + 8 + sha256.Size + sha256.Size
)

type replayAnchor struct {
	replayDir    string
	maxSkew      uint64
	retention    uint64
	storeID      [replayStoreIDSize]byte
	generation   uint64
	ledgerDigest [sha256.Size]byte
}

// Replay policy is fixed at provisioning. Changing it requires clearing the
// anchor and replay directory offline so no live records are migrated.
func (a replayAnchor) matchesPolicy(dir string, skew, retention uint64) bool {
	return a.replayDir == dir && a.maxSkew == skew && a.retention == retention
}

type ReplayStore struct {
	root              *os.Root
	pinned            *pinnedRoot
	ownsRoot          bool
	dirRel, dirSlash  string
	markerRel         string
	pathRel           string
	dir, marker, path string
	dirFile           *os.File
	dirInfo           os.FileInfo
	lockInfo          os.FileInfo
	storeID           [replayStoreIDSize]byte
	skewSeconds       uint64
	retentionSeconds  uint64
	retention         time.Duration
	now               func() time.Time
	publishAnchor     func(*os.Root, replayAnchor, replayAnchor) error
	capacity          int
	life              sync.RWMutex
	closed            bool
}

func sealReplayAnchor(a replayAnchor) []byte {
	body := []byte(replayAnchorMagic)
	body = binary.BigEndian.AppendUint16(body, uint16(len(a.replayDir)))
	body = append(body, a.replayDir...)
	body = binary.BigEndian.AppendUint64(body, a.maxSkew)
	body = binary.BigEndian.AppendUint64(body, a.retention)
	body = append(body, a.storeID[:]...)
	body = binary.BigEndian.AppendUint64(body, a.generation)
	body = append(body, a.ledgerDigest[:]...)
	sum := sha256.Sum256(body)
	return append(body, sum[:]...)
}

func parseReplayAnchor(data []byte) (replayAnchor, bool) {
	fixed := len(replayAnchorMagic) + 2 + 8 + 8 + replayStoreIDSize + 8 + sha256.Size + sha256.Size
	if len(data) < fixed || len(data) > replayAnchorMaxSize || string(data[:len(replayAnchorMagic)]) != replayAnchorMagic {
		return replayAnchor{}, false
	}
	body := data[:len(data)-sha256.Size]
	sum := sha256.Sum256(body)
	if !bytes.Equal(data[len(body):], sum[:]) {
		return replayAnchor{}, false
	}
	dirLen := int(binary.BigEndian.Uint16(data[len(replayAnchorMagic):]))
	if dirLen == 0 || dirLen > replayMaxDirLength || len(data) != fixed+dirLen {
		return replayAnchor{}, false
	}
	off := len(replayAnchorMagic) + 2
	dir := string(data[off : off+dirLen])
	if dir == "" || dir == "." || dir == ".." || strings.HasPrefix(dir, "../") || strings.HasPrefix(dir, "/") ||
		path.Clean(dir) != dir {
		return replayAnchor{}, false
	}
	off += dirLen
	skew := binary.BigEndian.Uint64(data[off:])
	off += 8
	retention := binary.BigEndian.Uint64(data[off:])
	off += 8
	var storeID [replayStoreIDSize]byte
	copy(storeID[:], data[off:off+replayStoreIDSize])
	off += replayStoreIDSize
	generation := binary.BigEndian.Uint64(data[off:])
	off += 8
	var digest [sha256.Size]byte
	copy(digest[:], data[off:off+sha256.Size])
	if skew < 1 || skew > MaxClockSkewSeconds || retention < 1 || retention > uint64(math.MaxInt64/int64(time.Second)) {
		return replayAnchor{}, false
	}
	nonZero := false
	for _, b := range storeID {
		if b != 0 {
			nonZero = true
			break
		}
	}
	if !nonZero {
		return replayAnchor{}, false
	}
	return replayAnchor{
		replayDir: dir, maxSkew: skew, retention: retention,
		storeID: storeID, generation: generation, ledgerDigest: digest,
	}, true
}

func readReplayAnchor(root *os.Root) (replayAnchor, bool, error) {
	if _, err := root.Lstat(replayAnchorName); errors.Is(err, fs.ErrNotExist) {
		return replayAnchor{}, false, nil
	} else if err != nil {
		return replayAnchor{}, false, ErrReplayUnavailable
	}
	data, err := readRegularAt(root, replayAnchorName, privateState, int64(replayAnchorMaxSize))
	if err != nil {
		return replayAnchor{}, false, ErrReplayUnavailable
	}
	anchor, ok := parseReplayAnchor(data)
	if !ok {
		return replayAnchor{}, false, ErrReplayUnavailable
	}
	return anchor, true, nil
}

func sealReplayMarker(storeID [replayStoreIDSize]byte) []byte {
	data := make([]byte, 0, replayMarkerSize)
	data = append(data, replayMagic...)
	data = append(data, storeID[:]...)
	return data
}

func parseReplayMarker(data []byte) ([replayStoreIDSize]byte, bool) {
	var storeID [replayStoreIDSize]byte
	if len(data) != replayMarkerSize || string(data[:len(replayMagic)]) != replayMagic {
		return storeID, false
	}
	copy(storeID[:], data[len(replayMagic):])
	return storeID, true
}

type replayLedger struct {
	body       []byte
	generation uint64
}

func buildReplayLedger(storeID [replayStoreIDSize]byte, generation, lastAdmission uint64, records []byte) ([]byte, [sha256.Size]byte, []byte) {
	body := make([]byte, 0, replayHeader+len(records))
	body = append(body, replayMagic...)
	body = append(body, storeID[:]...)
	body = binary.BigEndian.AppendUint64(body, generation)
	body = binary.BigEndian.AppendUint64(body, lastAdmission)
	body = append(body, records...)
	sealed := sealLedger(body)
	return sealed, sha256.Sum256(sealed), body
}

func initialReplayLedger(storeID [replayStoreIDSize]byte) ([]byte, [sha256.Size]byte) {
	sealed, digest, _ := buildReplayLedger(storeID, 0, 0, nil)
	return sealed, digest
}

func parseReplayLedger(data []byte, storeID [replayStoreIDSize]byte, anchor *replayAnchor, now int64) (replayLedger, error) {
	if now <= 0 || len(data) < replayHeader+sha256.Size || len(data) > replayMaxBytes ||
		(len(data)-replayHeader-sha256.Size)%replayRecord != 0 || string(data[:len(replayMagic)]) != replayMagic {
		return replayLedger{}, ErrReplayUnavailable
	}
	body := data[:len(data)-sha256.Size]
	sum := sha256.Sum256(body)
	if !bytes.Equal(data[len(body):], sum[:]) {
		return replayLedger{}, ErrReplayUnavailable
	}
	var gotID [replayStoreIDSize]byte
	copy(gotID[:], data[len(replayMagic):len(replayMagic)+replayStoreIDSize])
	genOff := len(replayMagic) + replayStoreIDSize
	generation := binary.BigEndian.Uint64(data[genOff:])
	lastAdmission := binary.BigEndian.Uint64(data[genOff+8:])
	if gotID != storeID || lastAdmission > uint64(now) {
		return replayLedger{}, ErrReplayUnavailable
	}
	digest := sha256.Sum256(data)
	if anchor != nil && (generation != anchor.generation || digest != anchor.ledgerDigest) {
		return replayLedger{}, ErrReplayUnavailable
	}
	return replayLedger{body: body, generation: generation}, nil
}

func OpenReplayStore(root string, cfg config.PublicGatewayConfig, now func() time.Time) (*ReplayStore, error) {
	pinned, err := pinDataRoot(root)
	if err != nil {
		return nil, ErrReplayUnavailable
	}
	s, err := openReplayStoreAt(pinned, true, cfg, now)
	if err != nil {
		_ = pinned.Close()
		return nil, ErrReplayUnavailable
	}
	return s, nil
}

// A store lock cannot serialize provisioning in a different replay directory.
// Lock the pinned data root itself, which survives anchor replacement.
func lockReplayRoot(root *os.Root) (*os.File, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, ErrReplayUnavailable
	}
	if err := lockReplay(dir, false); err != nil {
		_ = dir.Close()
		return nil, ErrReplayUnavailable
	}
	return dir, nil
}

func replaySupported() bool {
	return replayLockSupported && fsutil.PlatformDurability() == fsutil.DurabilityFull
}

func openReplayStoreAt(pinned *pinnedRoot, ownsRoot bool, cfg config.PublicGatewayConfig, now func() time.Time) (*ReplayStore, error) {
	a := cfg.Auth
	handling := cfg.Limits.HandlerTimeoutSeconds
	if !cfg.Enabled || a.Mode != "signed_request" || a.MaxClockSkewSeconds < 1 || a.MaxClockSkewSeconds > MaxClockSkewSeconds ||
		handling < 1 || handling > MaxTimeoutSeconds || a.NonceRetentionSeconds < 2*a.MaxClockSkewSeconds+handling ||
		int64(a.NonceRetentionSeconds) > math.MaxInt64/int64(time.Second) || !replaySupported() {
		return nil, ErrReplayUnavailable
	}
	dirRel, dirSlash, err := confinedRelative(pinned.abs, a.ReplayStoreDir)
	if err != nil || dirSlash == "." {
		return nil, ErrReplayUnavailable
	}
	skew := uint64(a.MaxClockSkewSeconds)
	retentionSeconds := uint64(a.NonceRetentionSeconds)
	clock := clockOrDefault(now)
	nowNs := clock().UnixNano()
	if nowNs <= 0 {
		return nil, ErrReplayUnavailable
	}
	preAnchor, found, err := readReplayAnchor(pinned.root)
	if err != nil {
		return nil, ErrReplayUnavailable
	}
	if found && !preAnchor.matchesPolicy(dirSlash, skew, retentionSeconds) {
		return nil, ErrReplayUnavailable
	}
	if !found {
		guard, err := lockReplayRoot(pinned.root)
		if err != nil {
			return nil, err
		}
		defer guard.Close()
		// The anchor may have been between names during the first read.
		if _, err := pinned.root.Lstat(replayAnchorName); !errors.Is(err, fs.ErrNotExist) {
			return nil, ErrReplayUnavailable
		}
		exists, empty, derr := checkReplayDirectory(pinned.root, dirRel)
		if derr != nil || (exists && !empty) {
			return nil, ErrReplayUnavailable
		}
		if err := ensureDirectoryAt(pinned.root, dirRel); err != nil {
			return nil, ErrReplayUnavailable
		}
	}
	dirFile, dirInfo, err := openPinnedReplayDirectory(pinned.root, dirRel)
	if err != nil {
		return nil, ErrReplayUnavailable
	}
	cleanupDir := true
	defer func() {
		if cleanupDir {
			_ = dirFile.Close()
		}
	}()
	s := &ReplayStore{
		root:          pinned.root,
		pinned:        pinned,
		ownsRoot:      ownsRoot,
		dirRel:        dirRel,
		dirSlash:      dirSlash,
		markerRel:     replayMarkerRel(dirRel),
		pathRel:       replayLedgerRel(dirRel),
		dir:           filepath.Join(pinned.abs, dirRel),
		marker:        filepath.Join(pinned.abs, replayMarkerRel(dirRel)),
		path:          filepath.Join(pinned.abs, replayLedgerRel(dirRel)),
		dirFile:       dirFile,
		dirInfo:       dirInfo,
		retention:     time.Duration(a.NonceRetentionSeconds) * time.Second,
		now:           clock,
		capacity:      replayCapacity,
		publishAnchor: replaceReplayAnchorAt,
	}
	if !found {
		var storeID [replayStoreIDSize]byte
		if _, err := rand.Read(storeID[:]); err != nil {
			return nil, ErrReplayUnavailable
		}
		initialSealed, initialDigest := initialReplayLedger(storeID)
		initialAnchor := replayAnchor{
			replayDir: dirSlash, maxSkew: skew, retention: retentionSeconds,
			storeID: storeID, generation: 0, ledgerDigest: initialDigest,
		}
		// The anchor is created before the replay files. If provisioning is
		// interrupted after this point, the next open sees the anchor and fails
		// closed instead of silently treating the missing files as fresh.
		if err := createFileExclusiveAt(pinned.root, replayAnchorName, sealReplayAnchor(initialAnchor), 0o600); err != nil {
			return nil, ErrReplayUnavailable
		}
		if err := createFileExclusiveDir(dirFile, s.dir, replayMarkerName, sealReplayMarker(storeID), 0o600); err != nil {
			return nil, ErrReplayUnavailable
		}
		if err := createFileExclusiveDir(dirFile, s.dir, replayLedgerName, initialSealed, 0o600); err != nil {
			return nil, ErrReplayUnavailable
		}
	}

	lock, lockInfo, markerID, err := s.openLock(true)
	if err != nil {
		return nil, ErrReplayUnavailable
	}
	defer lock.Close()

	anchor, found, err := readReplayAnchor(pinned.root)
	if err != nil || !found || !anchor.matchesPolicy(dirSlash, skew, retentionSeconds) {
		return nil, ErrReplayUnavailable
	}
	s.storeID = anchor.storeID
	if markerID != anchor.storeID {
		return nil, ErrReplayUnavailable
	}
	s.lockInfo = lockInfo
	if err := s.verifyLocked(lock); err != nil {
		return nil, err
	}
	if _, err := s.readLedgerLocked(nowNs, &anchor); err != nil {
		return nil, ErrReplayUnavailable
	}
	if err := s.verifyLocked(lock); err != nil {
		return nil, err
	}
	s.skewSeconds = skew
	s.retentionSeconds = retentionSeconds
	cleanupDir = false
	return s, nil
}

func replayMarkerRel(dirRel string) string { return filepath.Join(dirRel, replayMarkerName) }
func replayLedgerRel(dirRel string) string { return filepath.Join(dirRel, replayLedgerName) }

func (s *ReplayStore) openLock(block bool) (*os.File, os.FileInfo, [replayStoreIDSize]byte, error) {
	var zero [replayStoreIDSize]byte
	if err := s.verifyDirectory(); err != nil {
		return nil, nil, zero, err
	}
	f, info, err := openRegularDir(s.dirFile, s.dir, replayMarkerName, privateState)
	if err != nil {
		return nil, nil, zero, ErrReplayUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(replayMarkerSize+1)))
	if err != nil {
		_ = f.Close()
		return nil, nil, zero, ErrReplayUnavailable
	}
	markerID, ok := parseReplayMarker(data)
	if !ok {
		_ = f.Close()
		return nil, nil, zero, ErrReplayUnavailable
	}
	if err := lockReplay(f, block); err != nil {
		_ = f.Close()
		return nil, nil, zero, ErrReplayUnavailable
	}
	if !dirEntrySame(s.dirFile, replayMarkerName, info) {
		_ = f.Close()
		return nil, nil, zero, ErrReplayUnavailable
	}
	if err := s.verifyDirectory(); err != nil {
		_ = f.Close()
		return nil, nil, zero, err
	}
	return f, info, markerID, nil
}

func (s *ReplayStore) verifyDirectory() error {
	if s.root == nil || s.dirFile == nil || s.dirInfo == nil {
		return ErrReplayUnavailable
	}
	current, err := s.root.Lstat(s.dirRel)
	if err != nil || !current.IsDir() || !os.SameFile(current, s.dirInfo) {
		return ErrReplayUnavailable
	}
	info, err := s.dirFile.Stat()
	if err != nil || !info.IsDir() || !os.SameFile(info, s.dirInfo) || checkDirectoryProtection(s.dirFile, info) != nil {
		return ErrReplayUnavailable
	}
	return nil
}

func (s *ReplayStore) verifyLocked(lock *os.File) error {
	if err := s.verifyDirectory(); err != nil {
		return err
	}
	if lock == nil || s.lockInfo == nil {
		return ErrReplayUnavailable
	}
	info, err := lock.Stat()
	if err != nil || !os.SameFile(info, s.lockInfo) || !dirEntrySame(s.dirFile, replayMarkerName, info) {
		return ErrReplayUnavailable
	}
	data := make([]byte, replayMarkerSize)
	if _, err := lock.ReadAt(data, 0); err != nil {
		return ErrReplayUnavailable
	}
	markerID, ok := parseReplayMarker(data)
	if !ok || markerID != s.storeID {
		return ErrReplayUnavailable
	}
	return nil
}

func (s *ReplayStore) readAnchorLocked() (replayAnchor, error) {
	anchor, found, err := readReplayAnchor(s.root)
	if err != nil || !found || anchor.storeID != s.storeID || !anchor.matchesPolicy(s.dirSlash, s.skewSeconds, s.retentionSeconds) {
		return replayAnchor{}, ErrReplayUnavailable
	}
	return anchor, nil
}

func sealLedger(data []byte) []byte {
	sum := sha256.Sum256(data)
	return append(data, sum[:]...)
}

func (s *ReplayStore) readLedgerLocked(now int64, anchor *replayAnchor) (replayLedger, error) {
	f, info, err := openRegularDir(s.dirFile, s.dir, replayLedgerName, privateState)
	if err != nil {
		return replayLedger{}, ErrReplayUnavailable
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(replayMaxBytes+1)))
	if err != nil || len(data) > replayMaxBytes {
		return replayLedger{}, ErrReplayUnavailable
	}
	ledger, err := parseReplayLedger(data, s.storeID, anchor, now)
	if err != nil || !dirEntrySame(s.dirFile, replayLedgerName, info) {
		return replayLedger{}, ErrReplayUnavailable
	}
	return ledger, nil
}

func (s *ReplayStore) writeLedgerLocked(sealed []byte) error {
	return writeFileAtomicDir(s.dirFile, s.dir, replayLedgerName, sealed, 0o600)
}

// Reserve returns success only after the new record and the external anchor
// are durable. The time high-water mark prevents a clock rollback from
// reopening a pruned window. Every admission revalidates the anchor, policy,
// store identity, pinned directory, and lock file identity under the lock.
func (s *ReplayStore) Reserve(ctx context.Context, gateway, key, nonce string) error {
	if !validGatewayID(gateway) || !validGatewayID(key) || !validNonce(nonce) {
		return ErrUnauthorized
	}
	if ctx.Err() != nil {
		return ErrReplayUnavailable
	}
	s.life.RLock()
	defer s.life.RUnlock()
	if s.closed {
		return ErrReplayUnavailable
	}
	lock, lockInfo, markerID, err := s.openLock(false)
	if err != nil {
		return err
	}
	defer lock.Close()
	if markerID != s.storeID || s.lockInfo == nil || !os.SameFile(lockInfo, s.lockInfo) {
		return ErrReplayUnavailable
	}
	now := s.now().UnixNano()
	if now <= 0 || now > math.MaxInt64-int64(s.retention) {
		return ErrReplayUnavailable
	}
	if err := s.verifyLocked(lock); err != nil {
		return err
	}
	anchor, err := s.readAnchorLocked()
	if err != nil {
		return err
	}
	ledger, err := s.readLedgerLocked(now, &anchor)
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(gateway + "\n" + key + "\n" + nonce))
	live := make([]byte, 0, len(ledger.body)-replayHeader+replayRecord)
	for records := ledger.body[replayHeader:]; len(records) > 0; records = records[replayRecord:] {
		if binary.BigEndian.Uint64(records[sha256.Size:]) <= uint64(now) {
			continue
		}
		if bytes.Equal(records[:sha256.Size], digest[:]) {
			return ErrReplay
		}
		live = append(live, records[:replayRecord]...)
	}
	if len(live)+replayRecord > s.capacity*replayRecord || ctx.Err() != nil {
		return ErrReplayUnavailable
	}
	live = append(live, digest[:]...)
	live = binary.BigEndian.AppendUint64(live, uint64(now+int64(s.retention)))
	nextGeneration := ledger.generation + 1
	sealed, nextDigest, _ := buildReplayLedger(s.storeID, nextGeneration, uint64(now), live)
	if err := s.verifyLocked(lock); err != nil {
		return err
	}
	// Acquire before changing the ledger so contention cannot split a commit.
	guard, err := lockReplayRoot(s.root)
	if err != nil {
		return err
	}
	defer guard.Close()
	if err := s.writeLedgerLocked(sealed); err != nil {
		return ErrReplayUnavailable
	}
	current, err := s.readAnchorLocked()
	if err != nil || current != anchor {
		return ErrReplayUnavailable
	}
	if err := s.verifyLocked(lock); err != nil {
		return err
	}
	nextAnchor := anchor
	nextAnchor.generation = nextGeneration
	nextAnchor.ledgerDigest = nextDigest
	if err := s.publishAnchor(s.root, anchor, nextAnchor); err != nil {
		return ErrReplayUnavailable
	}
	if _, err := s.readLedgerLocked(now, &nextAnchor); err != nil {
		return ErrReplayUnavailable
	}
	published, err := s.readAnchorLocked()
	if err != nil || published != nextAnchor {
		return ErrReplayUnavailable
	}
	return s.verifyLocked(lock)
}

// Close releases the pinned replay directory and any data root owned by this
// store. A shared root is closed by its lifecycle owner after both users stop.
func (s *ReplayStore) Close() error {
	if s == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), auditAdminTimeout)
	defer cancel()
	if !lockRWMutexContext(&s.life, ctx) {
		return errLifecycleCloseTimeout
	}
	defer s.life.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var err error
	if s.dirFile != nil {
		err = errors.Join(err, s.dirFile.Close())
		s.dirFile = nil
	}
	if s.ownsRoot && s.pinned != nil {
		err = errors.Join(err, s.pinned.Close())
	}
	return err
}
