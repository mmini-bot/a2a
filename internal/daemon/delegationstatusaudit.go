package daemon

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	ds "github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/delegationstatusaudit"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/jcs"
)

// signedStatusAuditRequired reports whether this node has a protected
// provisioning manifest or an admin audit store. Provisioned nodes must audit
// every status mutation under the section 5.1 write-ahead protocol; legacy
// nodes without a manifest keep their old warn-only behaviour.
func (n *Node) signedStatusAuditRequired() (bool, error) {
	if n == nil || n.dataDir == "" {
		return false, nil
	}
	adminDir := filepath.Join(n.dataDir, "state", "delegation-admin-audit")
	adminCP := filepath.Join(n.dataDir, "protected", "delegation-admin-audit.head")
	manifest := filepath.Join(n.dataDir, "protected", "provisioning.json")
	_, derr := os.Lstat(adminDir)
	_, cerr := os.Lstat(adminCP)
	_, merr := os.Lstat(manifest)
	dirMissing := errors.Is(derr, os.ErrNotExist)
	cpMissing := errors.Is(cerr, os.ErrNotExist)
	manifestMissing := errors.Is(merr, os.ErrNotExist)
	if derr != nil && !dirMissing || cerr != nil && !cpMissing || merr != nil && !manifestMissing {
		return false, errors.New("delegation admin audit storage is unavailable")
	}
	if dirMissing && cpMissing && manifestMissing {
		mode, _, _ := n.currentDelegationMode()
		if mode == "" || mode == delegationprovisioning.ModeUnprovisioned {
			return false, nil
		}
	}
	return true, nil
}

func statusAuditStoreIdentity(cfg ds.Config) (string, error) {
	return delegationadminaudit.StatusStoreIdentity(cfg.Domain, cfg.Issuer, cfg.RuleID, cfg.StatusNode, cfg.StatusKID)
}

func (n *Node) statusAuditSubject(s *ds.Store, credentialID string) (string, string) {
	if credentialID != "" {
		if rec, ok, err := s.CredentialRecordByID(credentialID); err == nil && ok {
			return rec.SubjectNode, rec.SubjectAgent
		}
	}
	cfg := s.Config()
	if n.delegationPolicy != nil {
		for i := range n.delegationPolicy.Rules {
			r := &n.delegationPolicy.Rules[i]
			if r.RuleID == cfg.RuleID && r.Issuer == cfg.Issuer {
				return r.SubjectNode, r.SubjectAgent
			}
		}
	}
	agent := "operator"
	if n.cfg != nil && n.cfg.NodeID != "" {
		return n.cfg.NodeID, agent
	}
	return cfg.StatusNode, agent
}

func (n *Node) statusAuditHeads(s *ds.Store) (ds.Heads, error) {
	return s.CopyHeads()
}

func (n *Node) appendPendingStatusEvent(ev *delegationadminaudit.Event, digest, conflictPrefix string) error {
	if conflictPrefix == "" {
		conflictPrefix = "status_pending_event_conflict"
	}
	stream, err := delegationadminaudit.OpenNoRecovery(
		filepath.Join(n.dataDir, "state", "delegation-admin-audit"),
		filepath.Join(n.dataDir, "protected", "delegation-admin-audit.head"), n.keys.Sign)
	if err != nil {
		return err
	}
	if _, _, err := stream.Head(); err != nil {
		_ = stream.Close()
		return err
	}
	if err := delegationstatusaudit.AppendEventWithActor(stream, n.cfg.NodeID, n.statusAuditActor(), ev, digest, conflictPrefix); err != nil {
		_ = stream.Close()
		return err
	}
	return stream.Close()
}

// resolvePresentStatusPending completes pending status mutations whose durable
// status journal entry is already present: the recorded event bytes are
// appended and the pending record removed. It never repairs status storage or
// advances an audit journal checkpoint.
func (n *Node) resolvePresentStatusPending(s *ds.Store) error {
	if _, err := s.CopyHeads(); err != nil {
		return err
	}
	all, err := delegationwriteahead.ReadAll(n.dataDir, n.keys.Sign)
	if err != nil {
		return err
	}
	hasStatus := false
	for i := range all {
		if all[i].Record.Locator.Type == delegationwriteahead.LocatorStatus {
			hasStatus = true
			break
		}
	}
	if !hasStatus {
		return nil
	}
	insp, err := ds.InspectRecovery(
		filepath.Join(n.dataDir, "state", "delegation-status"),
		filepath.Join(n.dataDir, "protected", "delegation-status.head"), n.keys.Sign)
	if err != nil {
		return err
	}
	if insp.NeedsRecovery {
		return errors.New("delegation status storage requires recovery before pending audit resolution")
	}
	present := make(map[string]bool, len(insp.PrefixDigests))
	for _, d := range insp.PrefixDigests {
		present[d] = true
	}
	for i := range all {
		pending := &all[i]
		if pending.Record.Locator.Type != delegationwriteahead.LocatorStatus {
			continue
		}
		if !present[pending.Record.Locator.EntryDigest] {
			continue
		}
		if err := n.appendPendingStatusEvent(pending.Event, pending.Digest, "status_pending_event_conflict"); err != nil {
			return err
		}
		if err := delegationwriteahead.Remove(pending.Path); err != nil {
			return err
		}
	}
	return nil
}

func (n *Node) pendingStatusForEntry(entryDigest string) (*delegationwriteahead.Pending, error) {
	all, err := delegationwriteahead.ReadAll(n.dataDir, n.keys.Sign)
	if err != nil {
		return nil, err
	}
	var found *delegationwriteahead.Pending
	for i := range all {
		p := &all[i]
		if p.Record.Locator.Type != delegationwriteahead.LocatorStatus ||
			p.Record.Locator.EntryDigest != entryDigest {
			continue
		}
		if found != nil {
			return nil, errors.New("multiple pending status records for entry")
		}
		cp := *p
		found = &cp
	}
	return found, nil
}

// executeStatusMutation wraps delegationstatusaudit.Execute with the daemon's
// node identity and path. When an interrupted mutation wrote its pending record
// but did not apply yet, the retry reuses the recorded event bytes instead of
// regenerating them.
func (n *Node) executeStatusMutation(s *ds.Store, previewKind string, previewPayload any, build func(entryDigest string) (*delegationadminaudit.Event, delegationwriteahead.Locator, func() error, error)) error {
	entryDigest, err := s.PreviewEntryDigest(previewKind, previewPayload)
	if err != nil {
		return err
	}
	pending, perr := n.pendingStatusForEntry(entryDigest)
	if perr != nil {
		return perr
	}
	if pending != nil {
		if err := n.checkStatusAuditReader(); err != nil {
			return err
		}
		_, _, apply, berr := build(entryDigest)
		if berr != nil {
			return berr
		}
		if apply == nil {
			return delegationadminaudit.ErrInvalid
		}
		if err := apply(); err != nil {
			return err
		}
		if err := n.appendPendingStatusEvent(pending.Event, pending.Digest, "status_pending_event_conflict"); err != nil {
			return err
		}
		return delegationwriteahead.Remove(pending.Path)
	}
	return delegationstatusaudit.Execute(n.dataDir, n.cfg.NodeID, n.keys.Sign, func() (*delegationadminaudit.Event, delegationwriteahead.Locator, func() error, error) {
		return build(entryDigest)
	}, delegationstatusaudit.Hooks{ConflictPrefix: "status_pending_event_conflict"})
}

func (n *Node) statusAuditActor() string {
	return identity.Fingerprint(n.keys.Sign.Public().(ed25519.PublicKey))
}

func (n *Node) checkStatusAuditReader() error {
	s, err := delegationadminaudit.OpenNoRecovery(
		filepath.Join(n.dataDir, "state", "delegation-admin-audit"),
		filepath.Join(n.dataDir, "protected", "delegation-admin-audit.head"), n.keys.Sign)
	if err != nil {
		return err
	}
	_, _, headErr := s.Head()
	closeErr := s.Close()
	if headErr != nil {
		return headErr
	}
	return closeErr
}

func canonicalCredential(raw []byte) (*credential.CredentialV2, string, []byte, error) {
	c, err := credential.ParseV2(raw)
	if err != nil {
		return nil, "", nil, err
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return nil, "", nil, err
	}
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(canonical))
	return c, digest, canonical, nil
}
