package delegationpolicy

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

// installedStore returns a store with seq 1 installed and the raw policy put
// there, so the refusal cases below start from a healthy chain.
func installedStore(t *testing.T, f fixture) (*Store, []byte) {
	t.Helper()
	s := createTestStore(t, privateTestDir(t), f.policyPub)
	raw := signedPolicy(t, f, nil)
	if _, err := s.Install(raw, f.policyPub); err != nil {
		t.Fatal(err)
	}
	return s, raw
}

func TestStorePolicyFileModeRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("privateMode is a Unix mode check")
	}
	f := newFixture(t)
	s, _ := installedStore(t, f)
	path := s.policyPath(1)
	requireError(t, os.Chmod(path, 0o644), nil)
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
	if _, err := s.Head(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("loose policy mode: got %v", err)
	}
	if _, err := s.VerifiedHead(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("verified head with loose policy mode: got %v", err)
	}
	requireError(t, os.Chmod(path, 0o600), nil)
	if head, err := s.Head(); err != nil || head == nil || head.Seq != 1 {
		t.Fatalf("head after restoring mode: %+v %v", head, err)
	}
}

func TestStoreUnreadableDirectoryRefused(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("directory permissions are not enforceable here")
	}
	f := newFixture(t)
	s, raw := installedStore(t, f)
	requireError(t, os.Chmod(s.dir, 0o000), nil)
	t.Cleanup(func() { _ = os.Chmod(s.dir, 0o700) })
	if _, err := s.History(); err == nil {
		t.Fatal("unreadable store directory listed")
	}
	if forked, err := s.Forked(); err == nil {
		t.Fatalf("fork state of unreadable store: forked=%v", forked)
	}
	if _, err := s.Head(); err == nil {
		t.Fatal("head read from an unreadable store directory")
	}
	// The lock file cannot be opened in an unreadable directory either, so
	// both locked entry points refuse before reading anything.
	if _, err := s.VerifiedHead(); err == nil {
		t.Fatal("verified head from an unreadable store directory")
	}
	if _, err := s.Install(raw, f.policyPub); err == nil {
		t.Fatal("install into an unreadable store directory")
	}
}

func TestResolveForkRefusesUndeletableMarker(t *testing.T) {
	f := newFixture(t)
	s, _ := installedStore(t, f)
	marker := s.forkPath()
	requireError(t, os.Mkdir(marker, 0o700), nil)
	putBytes(t, filepath.Join(marker, "keep"), []byte("x"))
	if err := s.ResolveFork(); err == nil {
		t.Fatal("fork marker removed although it is a non-empty directory")
	}
	if forked, err := s.Forked(); err != nil || !forked {
		t.Fatalf("fork state after failed resolve: %v %v", forked, err)
	}
}

func TestInstallConflictReportsUnwrittenForkMarker(t *testing.T) {
	f := newFixture(t)
	s := createTestStore(t, privateTestDir(t), f.policyPub)
	raws := chain(t, f, 2)
	for _, raw := range raws {
		if _, err := s.Install(raw, f.policyPub); err != nil {
			t.Fatal(err)
		}
	}
	// Another valid successor of seq 1: the same sequence as the installed head
	// with a different digest, so Install reaches the fork marker write itself.
	other := signedPolicy(t, f, func(p *Policy) {
		p.Seq = 2
		p.Prev = digestOf(t, raws[0], f.policyPub)
		p.Rules[0].DestinationAgent = "agent-c"
	})
	failure := errors.New("fork marker sync failed")
	restore := fsutil.InjectFileSyncFailure(s.dir, failure)
	_, err := s.Install(other, f.policyPub)
	restore()
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "fork marker not written") {
		t.Fatalf("conflict with an unwritable fork marker: %v", err)
	}
	if forked, err := s.Forked(); err != nil || forked {
		t.Fatalf("fork marker present after failed write: %v %v", forked, err)
	}
	// The same conflicting document is refused again with the marker now written.
	if _, err := s.Install(other, f.policyPub); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflict retry: %v", err)
	}
	if forked, err := s.Forked(); err != nil || !forked {
		t.Fatalf("fork marker after retry: %v %v", forked, err)
	}
}

func TestStoreRefusesDirectoryAtLockPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("lock file replacement is Unix specific")
	}
	f := newFixture(t)
	s, raw := installedStore(t, f)
	requireError(t, os.Remove(s.lockPath()), nil)
	requireError(t, os.Mkdir(s.lockPath(), 0o700), nil)
	if _, err := s.Install(raw, f.policyPub); err == nil {
		t.Fatal("install with a directory at the lock path")
	}
	if _, err := s.VerifiedHead(); err == nil {
		t.Fatal("verified head with a directory at the lock path")
	}
	if err := s.ResolveFork(); err == nil {
		t.Fatal("resolve fork with a directory at the lock path")
	}
	requireError(t, os.Remove(s.lockPath()), nil)
	if head, err := s.Head(); err != nil || head == nil || head.Seq != 1 {
		t.Fatalf("head after removing the blocking directory: %+v %v", head, err)
	}
}

func TestVerifiedHeadRefusesPolicyWithoutCheckpoint(t *testing.T) {
	f := newFixture(t)
	_, raw := installedStore(t, f)
	s := createTestStore(t, privateTestDir(t), f.policyPub)
	putBytes(t, s.policyPath(1), raw)
	if _, err := s.VerifiedHead(); !errors.Is(err, ErrStorageRollback) {
		t.Fatalf("policy present without a checkpoint: %v", err)
	}
}

func TestStoreRefusesCorruptCheckpoint(t *testing.T) {
	f := newFixture(t)
	s, raw := installedStore(t, f)
	putBytes(t, s.checkpointPath, []byte("{not json"))
	if _, err := s.VerifiedHead(); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("verified head with a corrupt checkpoint: %v", err)
	}
	if _, err := s.Install(raw, f.policyPub); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("install with a corrupt checkpoint: %v", err)
	}
}
