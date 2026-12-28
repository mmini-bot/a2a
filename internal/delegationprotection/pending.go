package delegationprotection

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
)

// PendingProtectionCommitted reports whether the protection journal contains
// the revision and digest named by a protection_apply pending record. A
// journal revision below the recorded one means the mutation never committed.
// A revision present with another digest is corrupt storage.
func PendingProtectionCommitted(insp *RecoveryInspection, revision uint64, digest string) (bool, error) {
	if insp == nil || revision < 2 || revision >= 1<<53 {
		return false, fmt.Errorf("%w: invalid protection pending target", ErrCorrupt)
	}
	if revision > insp.HeadSeq {
		return false, nil
	}
	if revision <= uint64(len(insp.PrefixDigests)) {
		if insp.PrefixDigests[revision-1] != digest {
			return false, fmt.Errorf("%w: protection pending revision %d digest does not match journal", ErrCorrupt, revision)
		}
		return true, nil
	}
	if revision == insp.HeadSeq && digest == insp.HeadDigest {
		return true, nil
	}
	return false, fmt.Errorf("%w: protection pending revision %d is outside the journal", ErrCorrupt, revision)
}

func protectionPendingDataDir(checkpointPath string) string {
	return filepath.Dir(filepath.Dir(checkpointPath))
}

func protectionPendingEvents(p *delegationwriteahead.Pending) ([]delegationwriteahead.PendingEvent, error) {
	if len(p.Events) == 0 {
		return nil, fmt.Errorf("%w: pending protection record %s carries no events", ErrInvalid, p.Record.EventID)
	}
	return p.Events, nil
}

// lockPendingProtection acquires the protection store's file lock for
// standalone pending-record resolution. It uses the same lock path as Store
// methods, so discovery, inspection, audit publication and removal cannot
// overlap an ApplyAudited call. When the protection store does not exist there
// is no writer to serialize against and no lock is taken.
func lockPendingProtection(dataDir string) (func(), error) {
	dir := filepath.Join(dataDir, "state", "protection")
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return func() {}, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w: protection store path is not a directory", ErrInvalid)
	}
	lockPath := filepath.Join(dir, ".lock")
	if err := checkFile(lockPath); err != nil {
		return nil, err
	}
	release, err := lockStore(lockPath)
	if err != nil {
		return nil, err
	}
	return release, nil
}

// ResolvePendingProtectionAudit resolves every protection_apply pending record
// against the protection journal and the administrative audit stream. A
// committed mutation appends its recorded event bytes idempotently and an
// absent mutation discards the record with a warning. It never regenerates
// event bytes and returns the number of resolved records. The protection store
// lock is held from pending-record discovery through every append or removal,
// serializing standalone resolution with ApplyAudited.
func ResolvePendingProtectionAudit(dataDir string, nodeKey ed25519.PrivateKey, warn func(string)) (int, error) {
	if dataDir == "" || len(nodeKey) != ed25519.PrivateKeySize {
		return 0, ErrInvalid
	}
	unlock, lerr := lockPendingProtection(dataDir)
	if lerr != nil {
		return 0, fmt.Errorf("%w: protection store lock: %w", delegationwriteahead.ErrStorageIntegrityFailure, lerr)
	}
	defer unlock()
	all, err := delegationwriteahead.ReadAll(dataDir, nodeKey)
	if err != nil {
		return 0, fmt.Errorf("%w: protection pending records: %w", delegationwriteahead.ErrStorageIntegrityFailure, err)
	}
	pending := make([]delegationwriteahead.Pending, 0)
	for i := range all {
		if all[i].Record.Locator.Type == delegationwriteahead.LocatorProtection {
			pending = append(pending, all[i])
		}
	}
	if len(pending) == 0 {
		return 0, nil
	}
	sort.Slice(pending, func(i, j int) bool {
		ri, rj := pending[i].Record.Locator.ProtectionRevision, pending[j].Record.Locator.ProtectionRevision
		if ri != rj {
			return ri < rj
		}
		return pending[i].Record.EventID < pending[j].Record.EventID
	})
	dir := filepath.Join(dataDir, "state", "protection")
	cp := filepath.Join(dataDir, "protected", "protection.head")
	adminDir := filepath.Join(dataDir, "state", "delegation-admin-audit")
	adminCP := filepath.Join(dataDir, "protected", "delegation-admin-audit.head")
	resolved := 0
	for i := range pending {
		p := &pending[i]
		loc := p.Record.Locator
		events, eerr := protectionPendingEvents(p)
		if eerr != nil {
			return resolved, eerr
		}
		insp, ierr := InspectRecovery(dir, cp, nodeKey)
		if ierr != nil {
			return resolved, fmt.Errorf("%w: protection store: %w", delegationwriteahead.ErrStorageIntegrityFailure, ierr)
		}
		if insp.Ahead {
			return resolved, fmt.Errorf("%w: %w: protection checkpoint lags journal",
				delegationwriteahead.ErrStorageIntegrityFailure, ErrRecoveryPending)
		}
		committed, cerr := PendingProtectionCommitted(insp, loc.ProtectionRevision, loc.ProtectionDigest)
		if cerr != nil {
			return resolved, fmt.Errorf("%w: %w", delegationwriteahead.ErrStorageIntegrityFailure, cerr)
		}
		if !committed {
			if rerr := delegationwriteahead.Remove(p.Path); rerr != nil {
				return resolved, rerr
			}
			if warn != nil {
				warn(fmt.Sprintf("discarding pending protection_apply %s: protection revision %d is absent", p.Record.EventID, loc.ProtectionRevision))
			}
			resolved++
			continue
		}
		s, oerr := delegationadminaudit.OpenNoRecovery(adminDir, adminCP, nodeKey)
		if oerr != nil {
			return resolved, fmt.Errorf("%w: admin audit open: %w", delegationwriteahead.ErrStorageIntegrityFailure, oerr)
		}
		var appendErr error
		for j := range events {
			pe := &events[j]
			if pe.Event == nil {
				appendErr = fmt.Errorf("%w: pending protection event is nil", delegationwriteahead.ErrStorageIntegrityFailure)
				break
			}
			existing, found, lerr := s.LookupDigest(pe.Event.EventID)
			if lerr != nil {
				appendErr = fmt.Errorf("%w: admin audit lookup: %w", delegationwriteahead.ErrStorageIntegrityFailure, lerr)
				break
			}
			if found {
				if existing != pe.Digest {
					conflictErr := fmt.Errorf("%w: %w: conflicting admin audit bytes for event %s",
						delegationwriteahead.ErrStorageIntegrityFailure, delegationadminaudit.ErrConflict, pe.Event.EventID)
					if ferr := appendProtectionIntegrityFailure(s, pe.Event, existing, pe.Digest); ferr != nil {
						appendErr = errors.Join(conflictErr, ferr)
					} else {
						appendErr = conflictErr
					}
					break
				}
				if serr := s.SyncCheckpoint(); serr != nil {
					appendErr = fmt.Errorf("%w: admin audit checkpoint: %w", delegationwriteahead.ErrStorageIntegrityFailure, serr)
					break
				}
				continue
			}
			if _, aerr := s.Append(*pe.Event); aerr != nil {
				if errors.Is(aerr, delegationadminaudit.ErrConflict) {
					conflictErr := fmt.Errorf("%w: %w: append admin audit event: %w",
						delegationwriteahead.ErrStorageIntegrityFailure, delegationadminaudit.ErrConflict, aerr)
					if existing, found, lerr := s.LookupDigest(pe.Event.EventID); lerr == nil && found && existing != pe.Digest {
						if ferr := appendProtectionIntegrityFailure(s, pe.Event, existing, pe.Digest); ferr != nil {
							appendErr = errors.Join(conflictErr, ferr)
						} else {
							appendErr = conflictErr
						}
					} else {
						appendErr = conflictErr
					}
				} else {
					appendErr = fmt.Errorf("%w: append admin audit event: %w", delegationwriteahead.ErrStorageIntegrityFailure, aerr)
				}
				break
			}
		}
		closeErr := s.Close()
		if appendErr != nil || closeErr != nil {
			if appendErr != nil && closeErr != nil {
				return resolved, errors.Join(appendErr, fmt.Errorf("%w: admin audit close: %w", delegationwriteahead.ErrStorageIntegrityFailure, closeErr))
			}
			if appendErr != nil {
				return resolved, appendErr
			}
			return resolved, fmt.Errorf("%w: admin audit close: %w", delegationwriteahead.ErrStorageIntegrityFailure, closeErr)
		}
		if rerr := delegationwriteahead.Remove(p.Path); rerr != nil {
			return resolved, rerr
		}
		resolved++
	}
	return resolved, nil
}
