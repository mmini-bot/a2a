package delegationcheck

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationcaller"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/roster"
)

func lstat(path string) (os.FileInfo, error) { return os.Lstat(path) }

// Offline computes the read-only `protected check --offline` report. The
// caller holds run/daemon.lock; this function itself never writes, locks,
// repairs, promotes or appends.
func Offline(dataDir, since string) (*OfflineReport, error) {
	cfg, err := config.Load(dataDir)
	if err != nil {
		return nil, err
	}
	keys, err := identity.Load(dataDir)
	if err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	policyPub, policyPubErr := cfg.PolicyPublicKey()
	report := newOfflineReport()
	switches := delegationprovisioning.SwitchesFromConfig(cfg)

	mi, merr := delegationprovisioning.InspectManifest(dataDir, cfg.NodeID, keys.Sign, switches)
	var entries []delegationprovisioning.Entry
	var roles []delegationprovisioning.Role
	evalMode := delegationprovisioning.Mode("")
	manifestKnown := false
	if policyPubErr != nil && merr == nil && mi.Mode != delegationprovisioning.ModeUnprovisioned {
		report.addInconsistent("storage_integrity_failure", "config", "delegation_policy_key: "+policyPubErr.Error())
	}
	if merr != nil {
		report.addInconsistent(inspectionErrorKind(merr), "manifest", merr.Error())
	} else {
		manifestKnown = true
		report.Mode = string(mi.Mode)
		roles = mi.Roles
		for _, r := range roles {
			report.Roles = append(report.Roles, roleName(r))
		}
		// P1 promotes a valid .next successor before later phases evaluate
		// storage, pending records or cross-checks. The report's manifest and
		// mode stay the current on-disk view; predictions use the projected
		// post-P1 manifest.
		entries = mi.Entries
		evalMode = mi.Mode
		if mi.NextPresent && (mi.NextAction == "promote_existing" || mi.NextAction == "promote_lone") {
			entries = mi.NextEntries
			if mi.EffectiveMode != "" {
				evalMode = mi.EffectiveMode
			}
		}
		if evalMode == delegationprovisioning.ModeProvisioning {
			report.ExpectedBeforeStart = append(report.ExpectedBeforeStart, ExpectedBeforeStart{
				Kind: "provisioning_incomplete", Detail: "run `a2a protected init` to resume provisioning",
			})
		}
		if mi.Present {
			report.Manifest.Present = true
			report.Manifest.Mode = string(mi.Mode)
			report.Manifest.HeadSeq = len(mi.Entries)
			report.Manifest.HeadDigest = mi.EntryDigests[len(mi.Entries)-1]
		}
		if mi.NextPresent {
			report.Manifest.NextPending = true
			report.Manifest.NextAction = mi.NextAction
			report.ExpectedBeforeStart = append(report.ExpectedBeforeStart, ExpectedBeforeStart{
				Kind: "manifest_next", Phase: PhaseP1, Detail: "manifest_next:" + mi.NextAction,
			})
		}
		// Manifest checklist entries (filtered by --since when it names a
		// manifest entry digest).
		manifestEntries := mi.Entries
		digests := mi.EntryDigests
		if !mi.Present {
			manifestEntries = mi.NextEntries
			digests = nil
			for i := range manifestEntries {
				d, derr := manifestEntries[i].Digest()
				if derr != nil {
					break
				}
				digests = append(digests, d)
			}
		}
		all := make([]ManifestEntryInfo, 0, len(manifestEntries))
		for i := range manifestEntries {
			prev := manifestEntries[i].Prev
			all = append(all, ManifestEntryInfo{Seq: i + 1, Kind: string(manifestEntries[i].Kind), Digest: digests[i], Prev: prev})
		}
		start := 0
		if since != "" {
			if since == delegationprovisioning.GenesisDigest {
				report.Manifest.SinceFound = true
			} else {
				for i := range all {
					if all[i].Digest == since {
						start = i + 1
						report.Manifest.SinceFound = true
						break
					}
				}
			}
		}
		report.Manifest.Since = since
		report.Manifest.Entries = append(report.Manifest.Entries, all[start:]...)
		if report.Manifest.Entries == nil {
			report.Manifest.Entries = []ManifestEntryInfo{}
		}
	}

	// Admin audit inspection (read-only, allowing a journal ahead of its
	// checkpoint so P2 recovery can be reported rather than called corrupt).
	adminDir := filepath.Join(dataDir, "state", "delegation-admin-audit")
	adminCP := filepath.Join(dataDir, "protected", "delegation-admin-audit.head")
	dirFi, dirErr := lstat(adminDir)
	cpFi, cpErr := lstat(adminCP)
	_ = dirFi
	_ = cpFi
	adminExists := dirErr == nil && cpErr == nil
	var adminInsp *delegationadminaudit.Inspection
	adminRecorded := false
	if manifestKnown && len(entries) > 0 {
		for _, e := range entries {
			if e.Kind == delegationprovisioning.KindStoreCreated && e.Store == string(delegationprovisioning.StoreAdminAudit) {
				adminRecorded = true
			}
		}
		if evalMode != delegationprovisioning.ModeProvisioning && evalMode != delegationprovisioning.ModeUnprovisioned {
			adminRecorded = true
		}
	}
	if dirErr != nil && !os.IsNotExist(dirErr) {
		report.addInconsistent("storage_integrity_failure", "admin-audit", dirErr.Error())
	} else if cpErr != nil && !os.IsNotExist(cpErr) {
		report.addInconsistent("storage_integrity_failure", "admin-audit", cpErr.Error())
	} else if dirErr == nil || cpErr == nil {
		if !adminExists {
			report.addInconsistent("storage_integrity_failure", "admin-audit", "missing admin audit store")
		} else {
			insp, ierr := delegationadminaudit.InspectAllowAhead(adminDir, adminCP, keys.Sign)
			if ierr != nil {
				report.addInconsistent(inspectionErrorKind(ierr), "admin-audit", ierr.Error())
			} else {
				adminInsp = insp
				report.setAudit(insp, since)
				if insp.Ahead {
					report.RecoveryPending = append(report.RecoveryPending, RecoveryPending{
						Store: "admin-audit", Phase: PhaseP2,
						Detail:        "admin audit journal ahead of checkpoint",
						CheckpointSeq: insp.CheckpointSeq, CheckpointDigest: insp.CheckpointDigest,
						HeadSeq: insp.HeadSeq, HeadDigest: insp.HeadDigest,
					})
				}
			}
		}
	} else if adminRecorded {
		report.addInconsistent("storage_integrity_failure", "admin-audit", "missing recorded admin audit store")
	}

	// Pending records are inspected read-only and validated below.
	pending, perr := delegationwriteahead.Inspect(dataDir, keys.Sign)
	if perr != nil {
		report.addInconsistent("storage_integrity_failure", "admin-pending", perr.Error())
		pending = nil
	}

	// Store read-only inspections in canonical recovery order.
	var order []delegationprovisioning.StoreName
	for _, s := range provisioningStoreOrder() {
		order = append(order, s)
	}
	intended := map[delegationprovisioning.StoreName]bool{}
	recorded := map[delegationprovisioning.StoreName]bool{}
	recordedDigest := map[delegationprovisioning.StoreName]string{}
	beginPolicyDigest := ""
	if manifestKnown && len(entries) > 0 {
		begin := entries[0]
		for _, s := range begin.IntendedStores {
			intended[delegationprovisioning.StoreName(s)] = true
		}
		for _, e := range entries {
			if e.Kind == delegationprovisioning.KindStoreCreated {
				recorded[delegationprovisioning.StoreName(e.Store)] = true
				recordedDigest[delegationprovisioning.StoreName(e.Store)] = e.GenesisHeadDigest
			}
		}
		beginPolicyDigest = begin.PolicyDigest
	}
	_ = beginPolicyDigest
	recoverySet := map[string]bool{"admin-audit": true, "policy": true}
	for _, r := range roles {
		switch r {
		case delegationprovisioning.RoleSender:
			recoverySet["intents"] = true
		case delegationprovisioning.RoleIssuer:
			recoverySet["protection"] = true
			recoverySet["status"] = true
			recoverySet["issuance"] = true
		case delegationprovisioning.RoleReceiver:
			recoverySet["protection"] = true
			recoverySet["receiver-audit"] = true
			recoverySet["admission"] = true
			recoverySet["availability"] = true
			recoverySet["clock"] = true
		}
	}
	stores := map[string]*storeInspection{}
	for _, store := range order {
		label := roleLabelForStore(store)
		if !delegationprovisioning.StoreArtifactExists(dataDir, store) {
			if manifestKnown {
				if recorded[store] {
					report.addInconsistent("storage_integrity_failure", label, "missing recorded store")
				} else if intended[store] && evalMode != delegationprovisioning.ModeProvisioning {
					report.addInconsistent("storage_integrity_failure", label, "missing intended store")
				}
			}
			continue
		}
		si := inspectContainedStore(dataDir, keys.Sign, policyPub, store)
		stores[label] = si
		if si.err != nil {
			report.addInconsistent(inspectionErrorKind(si.err), label, si.err.Error())
			continue
		}
		if manifestKnown {
			if !intended[store] {
				report.addInconsistent("cross_check", label, "unrecorded store artifact")
			} else if !recorded[store] && evalMode != delegationprovisioning.ModeProvisioning {
				report.addInconsistent("cross_check", label, "unrecorded store outside resumption")
			}
		}
		if si.needsRec {
			detail := "journal ahead of checkpoint"
			if si.storeName == delegationprovisioning.StoreStatus || si.storeName == delegationprovisioning.StoreAdmission {
				detail = "journal ahead of checkpoint or partial tail"
			}
			report.RecoveryPending = append(report.RecoveryPending, RecoveryPending{
				Store: label, Phase: PhaseP3, Detail: detail,
				CheckpointSeq: si.cpSeq, CheckpointDigest: si.cpDigest,
				HeadSeq: si.headSeq, HeadDigest: si.headDigest, Journals: si.journals,
			})
		}
	}

	// Manifest inventory and recorded genesis digest cross-checks.
	if manifestKnown && len(entries) > 0 {
		begin := entries[0]
		if norm, nerr := delegationprovisioning.NormalizeRoles(roles); nerr != nil {
			report.addInconsistent("cross_check", "manifest", "begin roles: "+nerr.Error())
		} else {
			expected := delegationprovisioning.StoresForRoles(norm)
			expectedSet := map[string]bool{}
			for _, s := range expected {
				expectedSet[string(s)] = true
			}
			intendedSet := map[string]bool{}
			for _, s := range begin.IntendedStores {
				intendedSet[s] = true
			}
			if !sameStringSet(intendedSet, expectedSet) {
				report.addInconsistent("cross_check", "manifest", "begin intended stores do not match the role inventory")
			}
			for _, e := range entries {
				if e.Kind != delegationprovisioning.KindStoreCreated {
					continue
				}
				if !expectedSet[e.Store] {
					report.addInconsistent("cross_check", "manifest", fmt.Sprintf("store_created names %q outside the role inventory", e.Store))
				}
			}
			if evalMode != delegationprovisioning.ModeProvisioning {
				for _, s := range expected {
					if !recorded[s] {
						report.addInconsistent("cross_check", roleLabelForStore(s), "missing recorded store")
					}
				}
			}
		}
		for _, e := range entries {
			if e.Kind != delegationprovisioning.KindStoreCreated {
				continue
			}
			store := delegationprovisioning.StoreName(e.Store)
			label := roleLabelForStore(store)
			si := stores[label]
			if si == nil || !si.inspected {
				continue
			}
			got := genesisDigestFor(si)
			if got != e.GenesisHeadDigest {
				report.addInconsistent("cross_check", label,
					fmt.Sprintf("recorded genesis digest %s does not match store genesis %s", e.GenesisHeadDigest, got))
			}
		}
	}

	// Map pending records, validate locators and collect recovery/lifecycle
	// expectations.
	adminIndex := map[string]string{} // eventID -> event digest
	adminLink := map[string]string{}  // eventID -> record link
	adminEventByID := map[string]delegationadminaudit.Record{}
	if adminInsp != nil {
		for _, rec := range adminInsp.Records {
			d, derr := rec.Event.Digest()
			if derr != nil {
				continue
			}
			adminIndex[rec.Event.EventID] = d
			adminLink[rec.Event.EventID] = rec.Link
			adminEventByID[rec.Event.EventID] = rec
		}
	}
	lifecyclePending := map[int]*delegationwriteahead.Pending{}
	policyPendingBySeq := map[uint64][]delegationwriteahead.Pending{}
	recoveryIndex := map[string]int{}
	for i := range report.RecoveryPending {
		recoveryIndex[report.RecoveryPending[i].Store] = i
	}
	for i := range pending {
		p := &pending[i]
		loc := p.Record.Locator
		phase := PhaseP4
		switch loc.Type {
		case delegationwriteahead.LocatorRecovery:
			if loc.Store == "admin-audit" || loc.Store == "admin_audit" {
				phase = PhaseP2
			} else {
				phase = PhaseP3
			}
		}
		report.AdminPending = append(report.AdminPending, AdminPending{
			EventID: p.Record.EventID, LocatorType: loc.Type, Kind: loc.Kind,
			Store: loc.Store, Sequence: loc.Sequence, Phase: phase, Digest: p.Digest,
		})
		switch loc.Type {
		case delegationwriteahead.LocatorRecovery:
			label, ok := canonicalRecoveryLabel(loc.Store)
			if !ok || !recoverySet[label] {
				report.addInconsistent("storage_integrity_failure", "admin-pending",
					fmt.Sprintf("storage_recovery pending record %s names store %q outside the role recovery set", p.Record.EventID, loc.Store))
				continue
			}
			if p.Event.ReceiverNode != cfg.NodeID || p.Event.ActorKID != keys.KeyID() {
				report.addInconsistent("storage_integrity_failure", label,
					fmt.Sprintf("storage_recovery pending record %s does not match node identity", p.Record.EventID))
				continue
			}
			if label == "admin-audit" {
				if err := checkAdminRecoveryTarget(adminInsp, loc); err != nil {
					report.addInconsistent("storage_integrity_failure", label, err.Error())
					continue
				}
			} else {
				si := stores[label]
				if si == nil || !si.inspected {
					report.addInconsistent("storage_integrity_failure", label,
						fmt.Sprintf("storage_recovery pending record %s cannot be validated against store", p.Record.EventID))
					continue
				}
				if err := checkStoreRecoveryTarget(si, loc); err != nil {
					report.addInconsistent("storage_integrity_failure", label, err.Error())
					continue
				}
			}
			if idx, exists := recoveryIndex[label]; exists {
				if report.RecoveryPending[idx].PendingEventID == "" {
					report.RecoveryPending[idx].PendingEventID = p.Record.EventID
				}
			} else {
				report.RecoveryPending = append(report.RecoveryPending, RecoveryPending{
					Store: label, Phase: phase, Detail: "pending storage_recovery record",
					PendingEventID: p.Record.EventID,
				})
				recoveryIndex[label] = len(report.RecoveryPending) - 1
			}
		case delegationwriteahead.LocatorLifecycle:
			if !manifestKnown {
				report.addInconsistent("storage_integrity_failure", "manifest",
					fmt.Sprintf("pending lifecycle record %s exists without a verifiable manifest", p.Record.EventID))
				continue
			}
			seq := int(loc.Sequence)
			if seq >= 1 && seq <= len(entries) {
				e := entries[seq-1]
				d, derr := e.Digest()
				if derr != nil || loc.Kind != string(e.Kind) || loc.Prev != e.Prev || loc.EntryDigest != d {
					report.addInconsistent("storage_integrity_failure", "admin-pending",
						fmt.Sprintf("pending lifecycle record %s does not name manifest entry %d", p.Record.EventID, seq))
					continue
				}
				want, werr := delegationprovisioning.LifecycleEventAt(entries, seq-1)
				wantRaw, cerr := want.Canonical()
				if werr != nil || cerr != nil || want.EventID != p.Record.EventID || !bytes.Equal(wantRaw, p.Raw) {
					report.addInconsistent("storage_integrity_failure", "admin-pending",
						fmt.Sprintf("pending lifecycle record %s event does not match manifest entry %d", p.Record.EventID, seq))
					continue
				}
				if existing := lifecyclePending[seq-1]; existing != nil {
					report.addInconsistent("storage_integrity_failure", "admin-pending",
						fmt.Sprintf("duplicate pending lifecycle records for manifest entry %d", seq))
					continue
				}
				lifecyclePending[seq-1] = p
				detail := "apply_pending_lifecycle_event"
				if adminIndex[p.Record.EventID] != "" {
					if adminIndex[p.Record.EventID] != p.Digest {
						report.addInconsistent("storage_integrity_failure", "admin-audit",
							fmt.Sprintf("conflicting admin audit bytes for event %s", p.Record.EventID))
						continue
					}
					detail = "remove_pending_after_lifecycle_event"
				}
				report.ExpectedBeforeStart = append(report.ExpectedBeforeStart, ExpectedBeforeStart{
					Kind: "lifecycle_transition", Phase: PhaseP4, Detail: detail,
					EventID: p.Record.EventID, Sequence: loc.Sequence, Digest: p.Digest,
				})
			} else if seq == len(entries)+1 {
				prev := delegationprovisioning.GenesisDigest
				if len(entries) > 0 {
					prev, _ = entries[len(entries)-1].Digest()
				}
				if loc.Prev != prev {
					report.addInconsistent("storage_integrity_failure", "admin-pending",
						fmt.Sprintf("pending lifecycle record %s does not extend the manifest", p.Record.EventID))
					continue
				}
				if adminIndex[p.Record.EventID] != "" {
					report.addInconsistent("storage_integrity_failure", "admin-audit",
						fmt.Sprintf("pending lifecycle event %s is in the admin audit without its manifest entry", p.Record.EventID))
					continue
				}
				report.ExpectedBeforeStart = append(report.ExpectedBeforeStart, ExpectedBeforeStart{
					Kind: "lifecycle_transition", Phase: PhaseP4, Detail: "discard_pending_lifecycle_record",
					EventID: p.Record.EventID, Sequence: loc.Sequence, Digest: p.Digest,
				})
			} else {
				report.addInconsistent("storage_integrity_failure", "admin-pending",
					fmt.Sprintf("pending lifecycle record %s names manifest sequence %d", p.Record.EventID, loc.Sequence))
			}
		case delegationwriteahead.LocatorProtection:
			si := stores["protection"]
			if si == nil || !si.inspected {
				report.addInconsistent("storage_integrity_failure", "protection",
					fmt.Sprintf("pending protection record %s cannot be validated against store", p.Record.EventID))
				continue
			}
			rev := loc.ProtectionRevision
			if rev <= si.headSeq {
				if rev == 0 || rev > uint64(len(si.prefix)) || si.prefix[rev-1] != loc.ProtectionDigest {
					report.addInconsistent("storage_integrity_failure", "admin-pending",
						fmt.Sprintf("pending protection record %s revision %d does not prefix the protection journal", p.Record.EventID, rev))
					continue
				}
				for _, pe := range p.Events {
					if pe.Event == nil {
						continue
					}
					if existing, ok := adminIndex[pe.Event.EventID]; ok && existing != pe.Digest {
						report.addInconsistent("storage_integrity_failure", "admin-audit",
							fmt.Sprintf("conflicting admin audit bytes for event %s", pe.Event.EventID))
					}
				}
			}
		case delegationwriteahead.LocatorPolicy:
			policyPendingBySeq[loc.PolicySeq] = append(policyPendingBySeq[loc.PolicySeq], *p)
		case delegationwriteahead.LocatorIssuance, delegationwriteahead.LocatorActivation, delegationwriteahead.LocatorStatus:
			// Admin pending only; P4 resolves these against recovered stores.
		}
	}

	// Admin audit lifecycle events correspond one to one with manifest entries,
	// except entries authorized by a matching pending lifecycle record.
	if adminInsp != nil && manifestKnown && len(entries) > 0 {
		var events []delegationadminaudit.Event
		for _, rec := range adminInsp.Records {
			if rec.Event.Kind == "lifecycle_transition" {
				events = append(events, rec.Event)
			}
		}
		if len(events) > len(entries) {
			report.addInconsistent("cross_check", "admin-audit",
				fmt.Sprintf("manifest has %d entries but admin audit has %d lifecycle_transition events", len(entries), len(events)))
		}
		limit := len(events)
		if limit > len(entries) {
			limit = len(entries)
		}
		for i := 0; i < limit; i++ {
			want, werr := delegationprovisioning.LifecycleEventAt(entries, i)
			wantRaw, cerr := want.Canonical()
			gotRaw, gerr := events[i].Canonical()
			if werr != nil || cerr != nil || gerr != nil || events[i].EventID != want.EventID || !bytes.Equal(wantRaw, gotRaw) {
				report.addInconsistent("cross_check", "admin-audit",
					fmt.Sprintf("lifecycle_transition event %d does not match manifest entry %d", i+1, i+1))
				break
			}
		}
		if len(events) < len(entries) {
			for i := len(events); i < len(entries); i++ {
				if lifecyclePending[i] != nil {
					continue
				}
				if evalMode == delegationprovisioning.ModeProvisioning {
					continue
				}
				report.addInconsistent("cross_check", "admin-audit",
					fmt.Sprintf("manifest entry %d has no lifecycle_transition event and no pending record", i+1))
			}
		}
		// Pending lifecycle cleanup for an entry whose event is already present
		// is reported as expected_before_start above; a pending extra event set
		// is validated by ReadAll's locator rules.
	}

	// Policy chain audit (P5): every installed policy sequence has exactly its
	// policy_installation event, unless a matching pending policy record will
	// publish or discard it at P4.
	if adminInsp != nil && manifestKnown && len(entries) > 0 && len(policyPub) == ed25519.PublicKeySize {
		psi := stores["policy"]
		if psi != nil && psi.inspected {
			headSeq := int64(psi.headSeq)
			for seq := int64(1); seq <= headSeq; seq++ {
				p, perr := delegationpolicy.InspectPolicyAt(
					filepath.Join(dataDir, "state", "delegation-policy"),
					filepath.Join(dataDir, "protected", "delegation-policy.head"),
					keys.Sign, policyPub, seq)
				if perr != nil || p == nil {
					if perr != nil {
						report.addInconsistent("storage_integrity_failure", "policy",
							fmt.Sprintf("policy seq %d cannot be inspected: %v", seq, perr))
					}
					break
				}
				digest, derr := p.Digest()
				if derr != nil {
					report.addInconsistent("storage_integrity_failure", "policy", derr.Error())
					break
				}
				wantID, ierr := delegationadminaudit.PolicyInstallationEventID(p.Domain, cfg.NodeID, uint64(seq), p.IssuedAt, digest)
				if ierr != nil {
					report.addInconsistent("storage_integrity_failure", "policy", ierr.Error())
					break
				}
				var found []delegationadminaudit.Event
				for _, rec := range adminInsp.Records {
					if rec.Event.Kind == "policy_installation" && rec.Event.PolicySeq == uint64(seq) {
						found = append(found, rec.Event)
					}
				}
				if len(found) == 0 {
					matchedPending := false
					for _, pp := range policyPendingBySeq[uint64(seq)] {
						loc := pp.Record.Locator
						if loc.PolicyDigest == digest && pp.Event.EventID == wantID && pp.Event.DetailDigest == digest {
							matchedPending = true
							break
						}
					}
					if !matchedPending {
						report.addInconsistent("cross_check", "policy",
							fmt.Sprintf("policy seq %d has no policy_installation audit event", seq))
					}
					continue
				}
				if len(found) > 1 {
					report.addInconsistent("cross_check", "policy",
						fmt.Sprintf("policy seq %d has %d policy_installation audit events", seq, len(found)))
					continue
				}
				ev := found[0]
				if ev.EventID != wantID || ev.EventTime != p.IssuedAt || ev.ReceiverNode != cfg.NodeID ||
					ev.ActorKID != keys.KeyID() || ev.Domain != p.Domain || ev.DetailDigest != digest {
					report.addInconsistent("cross_check", "policy",
						fmt.Sprintf("policy seq %d audit event does not match the installed policy", seq))
				}
			}
			for _, rec := range adminInsp.Records {
				if rec.Event.Kind != "policy_installation" {
					continue
				}
				if int64(rec.Event.PolicySeq) > headSeq {
					report.addInconsistent("cross_check", "policy",
						fmt.Sprintf("policy_installation event for seq %d has no installed policy", rec.Event.PolicySeq))
				}
			}
		}
	}

	// Caller requests and activations are inspected read-only where their
	// verification inputs are available. Activation verification is the
	// read-only P5-equivalent check: installed rule scope digest, active key
	// presence/validity and registration audit event digests, respecting a
	// durable pending activation.
	if manifestKnown && len(entries) > 0 && len(policyPub) == ed25519.PublicKeySize {
		if adminInsp != nil {
			if psi := stores["policy"]; psi != nil && psi.inspected && psi.headSeq > 0 {
				polDir, polCP := delegationprovisioning.StorePaths(dataDir, delegationprovisioning.StorePolicy)
				if head, herr := delegationpolicy.InspectPolicyAt(polDir, polCP, keys.Sign, policyPub, int64(psi.headSeq)); herr != nil {
					report.addInconsistent("storage_integrity_failure", "caller-activations", herr.Error())
				} else if head != nil {
					if aerr := delegationcaller.InspectInstalledActivations(dataDir, cfg.NodeID, keys.Sign, policyPub, head, adminInsp.Records); aerr != nil {
						report.addInconsistent("storage_integrity_failure", "caller-activations", aerr.Error())
					}
				}
			}
		}
		if kr, kerr := cfg.Keyring(); kerr == nil {
			if rs, rerr := roster.OpenStoreReadOnly(dataDir, kr); rerr == nil {
				r, _ := rs.Current()
				if r != nil {
					if psi := stores["policy"]; psi != nil && psi.inspected {
						if head, herr := delegationpolicy.InspectPolicyAt(
							filepath.Join(dataDir, "state", "delegation-policy"),
							filepath.Join(dataDir, "protected", "delegation-policy.head"),
							keys.Sign, policyPub, int64(psi.headSeq)); herr == nil && head != nil {
							opts := delegationcaller.VerifyRequestOptions{
								NodeID: cfg.NodeID, NodeKey: keys.Sign, Roster: r, Policy: head,
								Now: time.Now().UTC(),
							}
							if _, _, qerr := delegationcaller.InspectRequests(dataDir, opts); qerr != nil {
								report.addInconsistent("storage_integrity_failure", "caller-requests", qerr.Error())
							}
						}
					}
				}
			}
		}
	}

	report.finalize(since)
	return report, nil
}

func provisioningStoreOrder() []delegationprovisioning.StoreName {
	return []delegationprovisioning.StoreName{
		delegationprovisioning.StorePolicy, delegationprovisioning.StoreProtection,
		delegationprovisioning.StoreStatus, delegationprovisioning.StoreIssuance,
		delegationprovisioning.StoreIntents, delegationprovisioning.StoreAudit,
		delegationprovisioning.StoreAdmission, delegationprovisioning.StoreAvailability,
		delegationprovisioning.StoreClock,
	}
}

func sameStringSet(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func genesisDigestFor(si *storeInspection) string {
	switch si.storeName {
	case delegationprovisioning.StorePolicy, delegationprovisioning.StoreProtection, delegationprovisioning.StoreStatus:
		return si.firstDig
	case delegationprovisioning.StoreAudit:
		return "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	default:
		return si.genesis
	}
}

func checkAdminRecoveryTarget(insp *delegationadminaudit.Inspection, loc delegationwriteahead.Locator) error {
	if insp == nil {
		return errors.New("storage_recovery target cannot be validated: admin audit unavailable")
	}
	check := func(seq uint64, digest string) error {
		if seq == 0 {
			if digest == delegationadminaudit.GenesisLink {
				return nil
			}
			return fmt.Errorf("storage_recovery target seq 0 digest does not prefix admin audit")
		}
		if seq == insp.CheckpointSeq {
			if digest != insp.CheckpointDigest {
				return fmt.Errorf("storage_recovery target seq %d digest does not prefix admin audit", seq)
			}
			return nil
		}
		if seq == insp.HeadSeq {
			if digest != insp.HeadDigest {
				return fmt.Errorf("storage_recovery target seq %d digest does not prefix admin audit", seq)
			}
			return nil
		}
		if seq > insp.HeadSeq || int(seq) > len(insp.Records) {
			return fmt.Errorf("storage_recovery target seq %d is beyond admin audit head %d", seq, insp.HeadSeq)
		}
		if insp.Records[seq-1].Link != digest {
			return fmt.Errorf("storage_recovery target seq %d digest does not prefix admin audit", seq)
		}
		return nil
	}
	if err := check(loc.FromSeq, loc.FromDigest); err != nil {
		return err
	}
	return check(loc.ToSeq, loc.ToDigest)
}

func checkStoreTargetSeq(si *storeInspection, seq uint64, digest string) error {
	if seq == 0 {
		if digest == si.genesis {
			return nil
		}
		return fmt.Errorf("storage_recovery target seq 0 digest does not prefix store %s", si.label)
	}
	if seq == si.headSeq && digest == si.headDigest {
		return nil
	}
	if seq == si.cpSeq && digest == si.cpDigest {
		return nil
	}
	if si.predDigest != "" && seq == si.predSeq && digest == si.predDigest {
		return nil
	}
	if seq <= uint64(len(si.prefix)) && si.prefix[seq-1] == digest {
		return nil
	}
	if seq > si.headSeq {
		return fmt.Errorf("storage_recovery target seq %d is beyond store %s head %d", seq, si.label, si.headSeq)
	}
	return fmt.Errorf("storage_recovery target seq %d digest does not prefix store %s", seq, si.label)
}

func checkStoreRecoveryTarget(si *storeInspection, loc delegationwriteahead.Locator) error {
	if len(si.journals) == 0 {
		if len(loc.Journals) != 0 {
			return fmt.Errorf("storage_recovery record names journals for single-journal store %s", si.label)
		}
		if err := checkStoreTargetSeq(si, loc.FromSeq, loc.FromDigest); err != nil {
			return err
		}
		return checkStoreTargetSeq(si, loc.ToSeq, loc.ToDigest)
	}
	if len(loc.Journals) != len(si.journals) {
		return fmt.Errorf("storage_recovery admission journal target count does not match store")
	}
	byName := map[string]JournalInfo{}
	for _, j := range si.journals {
		byName[j.Name] = j
	}
	seen := map[string]bool{}
	matchedTop := false
	for _, jt := range loc.Journals {
		j, ok := byName[jt.Journal]
		if !ok || seen[jt.Journal] {
			return fmt.Errorf("storage_recovery names unknown or duplicate journal %q", jt.Journal)
		}
		seen[jt.Journal] = true
		if err := checkJournalTarget(si, j, jt.FromSeq, jt.FromDigest); err != nil {
			return err
		}
		if err := checkJournalTarget(si, j, jt.ToSeq, jt.ToDigest); err != nil {
			return err
		}
		if jt.FromSeq == loc.FromSeq && jt.FromDigest == loc.FromDigest && jt.ToSeq == loc.ToSeq && jt.ToDigest == loc.ToDigest {
			matchedTop = true
		}
	}
	var missing []string
	for name := range byName {
		if !seen[name] {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("storage_recovery is missing journal %q", missing[0])
	}
	if !matchedTop {
		return fmt.Errorf("storage_recovery target does not match any admission journal target")
	}
	return nil
}

func checkJournalTarget(si *storeInspection, j JournalInfo, seq uint64, digest string) error {
	if seq == 0 {
		if digest == si.genesis {
			return nil
		}
		return fmt.Errorf("storage_recovery target seq 0 digest does not prefix journal %s", j.Name)
	}
	if seq == j.HeadSeq && digest == j.HeadDigest {
		return nil
	}
	if seq == j.CheckpointSeq && digest == j.CheckpointDigest {
		return nil
	}
	if seq > j.HeadSeq {
		return fmt.Errorf("storage_recovery target seq %d is beyond journal %s head %d", seq, j.Name, j.HeadSeq)
	}
	return fmt.Errorf("storage_recovery target seq %d digest does not prefix journal %s", seq, j.Name)
}
