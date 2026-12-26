package publicgateway

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/fsutil"
)

func TestReplayUnavailableOnUnsupportedPlatform(t *testing.T) {
	f := newAuthFixture(t)
	if replaySupported() {
		defer fsutil.InjectNoDirSync()()
	}
	if s, err := f.openStore(f.cfg); s != nil || !errors.Is(err, ErrReplayUnavailable) {
		t.Fatalf("opened unsupported replay store: %v", err)
	}
	if a, err := f.openAuth(f.cfg); a != nil || !errors.Is(err, ErrReplayUnavailable) {
		t.Fatalf("constructed authenticator without replay protection: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(f.dir, replayAnchorName)); !os.IsNotExist(err) {
		t.Fatalf("unsupported platform provisioned replay state: %v", err)
	}
}

func TestReplayScopeCapacityAndRetention(t *testing.T) {
	f := newAuthFixture(t)
	f.cfg.Auth.NonceRetentionSeconds = 2*f.cfg.Auth.MaxClockSkewSeconds + f.cfg.Limits.HandlerTimeoutSeconds
	s := f.auth().replay
	s.capacity = 3
	reserve := func(gateway, key string, n int, want error) {
		t.Helper()
		err := s.Reserve(t.Context(), gateway, key, fmt.Sprintf("%032x", n))
		if !errors.Is(err, want) {
			t.Fatalf("reserve: got %v want %v", err, want)
		}
	}
	reserve("a", "k1", 1, nil)
	reserve("b", "k1", 1, nil)
	reserve("a", "k2", 1, nil)
	reserve("a", "k1", 2, ErrReplayUnavailable)
	f.now = f.now.Add(s.retention - time.Nanosecond)
	reserve("a", "k1", 1, ErrReplay)
	s = f.auth().replay
	reserve("a", "k1", 1, ErrReplay)
	f.now = f.now.Add(time.Nanosecond)
	reserve("a", "k1", 1, nil)
	info, err := os.Stat(s.path)
	if err != nil || info.Size() != int64(replayHeader+replayRecord+32) {
		t.Fatal("expired records were not compacted")
	}
	current := f.now
	f.now = current.Add(-time.Second)
	reserve("a", "k1", 2, ErrReplayUnavailable)
	f.now = current
	f.cfg.Auth.NonceRetentionSeconds--
	if _, err := f.openStore(f.cfg); err == nil {
		t.Fatal("accepted short retention")
	}
}

func TestReplayStorageLossFailsClosedAfterAdmission(t *testing.T) {
	for name, remove := range map[string]func(*ReplayStore) error{
		"both_files": func(s *ReplayStore) error {
			if err := os.Remove(s.path); err != nil {
				return err
			}
			return os.Remove(s.marker)
		},
		"whole_directory": func(s *ReplayStore) error {
			return os.RemoveAll(s.dir)
		},
		"replay_parent": func(s *ReplayStore) error {
			return os.RemoveAll(filepath.Dir(s.dir))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAuthFixture(t)
			a := f.auth()
			if _, err := a.Authenticate(f.signed(1, f.now, "a")); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(f.dir, replayAnchorName)); err != nil {
				t.Fatalf("durable provisioning anchor missing: %v", err)
			}
			if err := remove(a.replay); err != nil {
				t.Fatal(err)
			}
			if _, err := f.openStore(f.cfg); !errors.Is(err, ErrReplayUnavailable) {
				t.Fatalf("reopen after %s: %v", name, err)
			}
			if _, err := a.Authenticate(f.signed(2, f.now, "a")); !errors.Is(err, ErrReplayUnavailable) {
				t.Fatalf("admission after %s: %v", name, err)
			}
			if name == "whole_directory" {
				if _, err := os.Stat(a.replay.dir); !os.IsNotExist(err) {
					t.Fatalf("deleted replay directory was recreated: %v", err)
				}
			}
		})
	}
}

func TestReplayProvisioningAnchorBinding(t *testing.T) {
	t.Run("nonempty_directory_without_anchor", func(t *testing.T) {
		f := newAuthFixture(t)
		if err := os.WriteFile(filepath.Join(f.dir, f.cfg.Auth.ReplayStoreDir, "ledger"), []byte("unexpected"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := f.openStore(f.cfg); !errors.Is(err, ErrReplayUnavailable) {
			t.Fatalf("opened pre-existing replay storage as fresh: %v", err)
		}
	})
	t.Run("missing_anchor_with_existing_ledger", func(t *testing.T) {
		f := newAuthFixture(t)
		a := f.auth()
		if _, err := a.Authenticate(f.signed(1, f.now, "a")); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(f.dir, replayAnchorName)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Authenticate(f.signed(2, f.now, "a")); !errors.Is(err, ErrReplayUnavailable) {
			t.Fatalf("open authenticator admitted request without anchor: %v", err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("reservation recreated missing anchor: %v", err)
		}
		if _, err := f.openStore(f.cfg); !errors.Is(err, ErrReplayUnavailable) {
			t.Fatalf("recovered without provisioning anchor: %v", err)
		}
	})
	t.Run("corrupt_anchor", func(t *testing.T) {
		f := newAuthFixture(t)
		if err := f.auth().replay.Reserve(t.Context(), "a", "k1", fmt.Sprintf("%032x", 1)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(f.dir, replayAnchorName), []byte("corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := f.openStore(f.cfg); !errors.Is(err, ErrReplayUnavailable) {
			t.Fatalf("recovered with corrupt anchor: %v", err)
		}
	})
	t.Run("changed_replay_path", func(t *testing.T) {
		f := newAuthFixture(t)
		if err := f.auth().replay.Reserve(t.Context(), "a", "k1", fmt.Sprintf("%032x", 1)); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(f.dir, "state", "gateway", "replay-other"), 0o700); err != nil {
			t.Fatal(err)
		}
		f.cfg.Auth.ReplayStoreDir = "state/gateway/replay-other"
		if _, err := f.openStore(f.cfg); !errors.Is(err, ErrReplayUnavailable) {
			t.Fatalf("reconfigured empty replay path as fresh: %v", err)
		}
	})
}

func TestReplayRejectsSkewIncreaseAcrossRestart(t *testing.T) {
	f := newAuthFixture(t)
	f.cfg.Auth.MaxClockSkewSeconds = 10
	f.cfg.Auth.NonceRetentionSeconds = 2*10 + f.cfg.Limits.HandlerTimeoutSeconds
	a := f.auth()
	base := f.now
	request := f.signed(1, base.Add(10*time.Second), "a")
	if _, err := a.Authenticate(request); err != nil {
		t.Fatal(err)
	}
	// The original record expires at base+35s. At base+40s the signed
	// timestamp is still within a 60s skew, so without policy persistence the
	// pruned record would allow this request to replay.
	f.now = base.Add(40 * time.Second)
	f.cfg.Auth.MaxClockSkewSeconds = 60
	f.cfg.Auth.NonceRetentionSeconds = 2*60 + f.cfg.Limits.HandlerTimeoutSeconds
	if _, err := f.openAuth(f.cfg); !errors.Is(err, ErrReplayUnavailable) {
		t.Fatalf("accepted unsafe skew increase: %v", err)
	}
	if _, err := f.openStore(f.cfg); !errors.Is(err, ErrReplayUnavailable) {
		t.Fatalf("opened store after unsafe skew increase: %v", err)
	}
}

func TestReplayRejectsPolicyChangesAcrossRestart(t *testing.T) {
	f := newAuthFixture(t)
	f.cfg.Auth.MaxClockSkewSeconds = 30
	a := f.auth()
	signedAt := f.now.Add(30 * time.Second)
	if _, err := a.Authenticate(f.signed(1, signedAt, "a")); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	// The request is still valid under the original skew, but migrating
	// to 35s retention would already have dropped its nonce.
	f.now = f.now.Add(50 * time.Second)
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	anchorPath := filepath.Join(f.dir, replayAnchorName)
	anchor, ledger := read(anchorPath), read(a.replay.path)
	for _, tc := range []struct {
		name            string
		skew, retention int
	}{
		{"shorter_window", 10, 35},
		{"less_skew", 10, 300},
		{"more_skew", 60, 300},
		{"shorter_retention", 30, 100},
		{"longer_retention", 30, 600},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := f.cfg
			cfg.Auth.MaxClockSkewSeconds = tc.skew
			cfg.Auth.NonceRetentionSeconds = tc.retention
			if _, err := f.openStore(cfg); !errors.Is(err, ErrReplayUnavailable) {
				t.Fatalf("reopened with changed policy: %v", err)
			}
			if !bytes.Equal(read(anchorPath), anchor) || !bytes.Equal(read(a.replay.path), ledger) {
				t.Fatal("refused policy change modified replay state")
			}
			restarted := f.auth()
			if _, err := restarted.Authenticate(f.signed(1, signedAt, "a")); !errors.Is(err, ErrReplay) {
				t.Fatalf("original policy reopened consumed request: %v", err)
			}
		})
	}
}

func TestReplayRestartRetainsConsumedNonce(t *testing.T) {
	f := newAuthFixture(t)
	a := f.auth()
	base := f.now
	if _, err := a.Authenticate(f.signed(1, base.Add(60*time.Second), "a")); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	f.now = base.Add(120 * time.Second)
	restarted := f.auth()
	if _, err := restarted.Authenticate(f.signed(1, base.Add(60*time.Second), "a")); !errors.Is(err, ErrReplay) {
		t.Fatalf("restart reopened consumed nonce: %v", err)
	}
}

func TestReplayConcurrentOpenDuringAnchorPublication(t *testing.T) {
	f := newAuthFixture(t)
	a := f.auth()
	if _, err := a.Authenticate(f.signed(1, f.now, "a")); err != nil {
		t.Fatal(err)
	}
	other := f.cfg
	other.Auth.ReplayStoreDir += "-other"
	if err := os.Mkdir(filepath.Join(f.dir, other.Auth.ReplayStoreDir), 0o700); err != nil {
		t.Fatal(err)
	}

	// Reproduce the fallback exchange interval even on hosts with atomic swap.
	// Wait for the competing opener before restoring the anchor name.
	publish := a.replay.publishAnchor
	a.replay.publishAnchor = func(root *os.Root, previous, next replayAnchor) error {
		const moved = replayAnchorName + ".moved"
		if err := root.Rename(replayAnchorName, moved); err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() {
			_, err := f.openStore(other)
			result <- err
		}()
		if err := <-result; !errors.Is(err, ErrReplayUnavailable) {
			t.Fatalf("provisioned another store during publication: %v", err)
		}
		if err := root.Rename(moved, replayAnchorName); err != nil {
			t.Fatal(err)
		}
		return publish(root, previous, next)
	}
	if _, err := a.Authenticate(f.signed(2, f.now, "a")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.auth().Authenticate(f.signed(1, f.now, "a")); !errors.Is(err, ErrReplay) {
		t.Fatalf("lost consumed nonce after concurrent open: %v", err)
	}
}

func TestReplayCommitRequiresExistingAnchor(t *testing.T) {
	f := newAuthFixture(t)
	a := f.auth()
	s := a.replay
	publish := s.publishAnchor
	s.publishAnchor = func(root *os.Root, previous, next replayAnchor) error {
		if err := root.Remove(replayAnchorName); err != nil {
			t.Fatal(err)
		}
		return publish(root, previous, next)
	}
	if err := s.Reserve(t.Context(), "a", "k1", fmt.Sprintf("%032x", 1)); !errors.Is(err, ErrReplayUnavailable) {
		t.Fatalf("commit without anchor: %v", err)
	}
	if _, err := s.root.Lstat(replayAnchorName); !os.IsNotExist(err) {
		t.Fatalf("missing anchor was recreated: %v", err)
	}
}

func TestReplayVerifiesPublishedCommit(t *testing.T) {
	for _, name := range []string{"anchor", "ledger"} {
		t.Run(name, func(t *testing.T) {
			f := newAuthFixture(t)
			a := f.auth()
			s := a.replay
			publish := s.publishAnchor
			replaced := false
			s.publishAnchor = func(root *os.Root, previous, next replayAnchor) error {
				if err := publish(root, previous, next); err != nil {
					t.Fatal(err)
				}
				// Both replacements have valid checksums and the correct store ID.
				if name == "anchor" {
					if err := publish(root, next, previous); err != nil {
						t.Fatal(err)
					}
				} else {
					empty, _, _ := buildReplayLedger(s.storeID, next.generation, uint64(f.now.UnixNano()), nil)
					if err := s.writeLedgerLocked(empty); err != nil {
						t.Fatal(err)
					}
				}
				replaced = true
				return nil
			}
			err := s.Reserve(t.Context(), "a", "k1", fmt.Sprintf("%032x", 1))
			if !replaced || !errors.Is(err, ErrReplayUnavailable) {
				t.Fatalf("commit with replaced %s: %v", name, err)
			}
		})
	}
}

func TestReplayAncestorReplacementCannotRedirectWrites(t *testing.T) {
	f := newAuthFixture(t)
	a := f.auth()
	if _, err := a.Authenticate(f.signed(1, f.now, "a")); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	outsideReplay := filepath.Join(outside, "gateway", "replay")
	if err := os.MkdirAll(outsideReplay, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ledger", "ledger.lock"} {
		raw, err := os.ReadFile(filepath.Join(a.replay.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outsideReplay, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.ReadFile(filepath.Join(outsideReplay, "ledger"))
	if err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(f.dir, "state")
	if err := os.Rename(stateDir, filepath.Join(f.dir, "state-moved")); err != nil {
		t.Fatal(err)
	}
	target, err := filepath.Rel(f.dir, outside)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, stateDir); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := a.Authenticate(f.signed(2, f.now, "a")); !errors.Is(err, ErrReplayUnavailable) {
		t.Fatalf("ancestor replacement redirected replay admission: %v", err)
	}
	after, err := os.ReadFile(filepath.Join(outsideReplay, "ledger"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("replay ledger outside the data root was modified")
	}
	if _, err := f.openStore(f.cfg); !errors.Is(err, ErrReplayUnavailable) {
		t.Fatalf("reopened through escaping ancestor symlink: %v", err)
	}
}

func TestReplayCorruptionFailsClosed(t *testing.T) {
	for name, damage := range map[string]func(*ReplayStore) error{
		"missing":     func(s *ReplayStore) error { return os.Remove(s.path) },
		"empty":       func(s *ReplayStore) error { return os.Truncate(s.path, 0) },
		"marker":      func(s *ReplayStore) error { return os.Remove(s.marker) },
		"permissions": func(s *ReplayStore) error { return os.Chmod(s.path, 0o644) },
		"checksum": func(s *ReplayStore) error {
			b, err := os.ReadFile(s.path)
			if err != nil {
				return err
			}
			b[replayHeader] ^= 1
			return os.WriteFile(s.path, b, 0o600)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAuthFixture(t)
			a := f.auth()
			if _, err := a.Authenticate(f.signed(1, f.now, "a")); err != nil {
				t.Fatal(err)
			}
			if err := damage(a.replay); err != nil {
				t.Fatal(err)
			}
			if _, err := a.Authenticate(f.signed(2, f.now, "a")); !errors.Is(err, ErrReplayUnavailable) {
				t.Fatalf("admission: %v", err)
			}
			if _, err := f.openStore(f.cfg); !errors.Is(err, ErrReplayUnavailable) {
				t.Fatalf("reopen: %v", err)
			}
		})
	}
}

func TestReplaySyncFailure(t *testing.T) {
	f := newAuthFixture(t)
	a := f.auth()
	restore := fsutil.InjectFileSyncFailure(a.replay.dir, errors.New("sync failed"))
	defer restore()
	if _, err := a.Authenticate(f.signed(1, f.now, "a")); !errors.Is(err, ErrReplayUnavailable) {
		t.Fatalf("unconfirmed durability: %v", err)
	}
}

func TestReplayRejectsOlderLedgerAtSamePath(t *testing.T) {
	f := newAuthFixture(t)
	a := f.auth()
	if _, err := a.Authenticate(f.signed(1, f.now, "a")); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(a.replay.path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Authenticate(f.signed(2, f.now, "a")); err != nil {
		t.Fatal(err)
	}
	// Restore a real, checksummed generation in place, leaving the current
	// anchor, directory and lock intact.
	if err := os.WriteFile(a.replay.path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Authenticate(f.signed(2, f.now, "a")); !errors.Is(err, ErrReplayUnavailable) {
		t.Fatalf("replayed against restored ledger: %v", err)
	}
	if _, err := f.openStore(f.cfg); !errors.Is(err, ErrReplayUnavailable) {
		t.Fatalf("reopened restored ledger: %v", err)
	}
}

func TestReplayRejectsOverlappingRetentionChange(t *testing.T) {
	f := newAuthFixture(t)
	a := f.auth()
	if _, err := a.Authenticate(f.signed(1, f.now, "a")); err != nil {
		t.Fatal(err)
	}
	for _, seconds := range []int{2*f.cfg.Auth.MaxClockSkewSeconds + f.cfg.Limits.HandlerTimeoutSeconds, 600} {
		cfg := f.cfg
		cfg.Auth.NonceRetentionSeconds = seconds
		if _, err := f.openAuth(cfg); !errors.Is(err, ErrReplayUnavailable) {
			t.Fatalf("opened overlapping authenticator with %ds retention: %v", seconds, err)
		}
	}
	for _, verifier := range []*Authenticator{a, f.auth()} {
		if _, err := verifier.Authenticate(f.signed(1, f.now, "a")); !errors.Is(err, ErrReplay) {
			t.Fatalf("consumed nonce lost after policy mismatch: %v", err)
		}
	}
	if _, err := a.Authenticate(f.signed(2, f.now, "a")); err != nil {
		t.Fatalf("original authenticator no longer usable: %v", err)
	}
}

func TestReplayConcurrentPolicyOpens(t *testing.T) {
	requireReplay(t)
	f := newAuthFixture(t)
	policies := [2]config.PublicGatewayConfig{f.cfg, f.cfg}
	policies[1].Auth.NonceRetentionSeconds *= 2
	var errs [2]error
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range policies {
		wg.Go(func() {
			<-start
			_, errs[i] = f.openStore(policies[i])
		})
	}
	close(start)
	wg.Wait()
	winner := 0
	if errs[0] != nil {
		winner = 1
	}
	if errs[winner] != nil || !errors.Is(errs[1-winner], ErrReplayUnavailable) {
		t.Fatalf("expected exactly one provisioned policy, got %v", errs)
	}
	if _, err := f.openStore(policies[1-winner]); !errors.Is(err, ErrReplayUnavailable) {
		t.Fatalf("opened conflicting policy after provisioning: %v", err)
	}
	if _, err := f.openStore(policies[winner]); err != nil {
		t.Fatalf("provisioned policy lost: %v", err)
	}
}

func TestReplayDirectoryReplacementDuringReservation(t *testing.T) {
	f := newAuthFixture(t)
	s := f.auth().replay
	// Stage a copy of the original state. Swap it into place while the
	// reservation holds the lock and has written the new ledger.
	replacement := s.dir + "-replacement"
	if err := os.Mkdir(replacement, 0o700); err != nil {
		t.Fatal(err)
	}
	// Preserve the lock inode so only the directory identity changes.
	if err := os.Link(s.marker, filepath.Join(replacement, replayMarkerName)); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(replacement, replayLedgerName), old, 0o600); err != nil {
		t.Fatal(err)
	}
	publish := s.publishAnchor
	replaced := false
	s.publishAnchor = func(root *os.Root, previous, next replayAnchor) error {
		if err := os.Rename(s.dir, s.dir+"-moved"); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(replacement, s.dir); err != nil {
			t.Fatal(err)
		}
		if err := publish(root, previous, next); err != nil {
			t.Fatal(err)
		}
		replaced = true
		return nil
	}
	if err := s.Reserve(t.Context(), "a", "k1", fmt.Sprintf("%032x", 1)); !replaced || !errors.Is(err, ErrReplayUnavailable) {
		t.Fatalf("reservation with replaced directory: %v", err)
	}
	if got, err := os.ReadFile(s.path); err != nil || !bytes.Equal(got, old) {
		t.Fatalf("replacement ledger modified: %v", err)
	}
}
