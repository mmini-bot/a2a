package delegationrecovery

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationstatus"
	"github.com/mmini-bot/a2a/internal/delegationstatusaudit"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

func automaticStatusRule(opts *Options, p *delegationpolicy.Policy) (*delegationpolicy.Rule, error) {
	var found *delegationpolicy.Rule
	for i := range p.Rules {
		r := &p.Rules[i]
		matches := opts.StatusRuleID != "" && r.RuleID == opts.StatusRuleID
		if opts.StatusRuleID == "" && r.Enabled && r.StatusNode == opts.NodeID && r.Issuer == r.StatusNode {
			matches = true
		}
		if matches {
			if found != nil {
				return nil, fmt.Errorf("%w: duplicate status rule", delegationprovisioning.ErrInvalid)
			}
			found = r
		}
	}
	if found == nil {
		return nil, nil
	}
	return found, nil
}

func statusConfigForRule(p *delegationpolicy.Policy, rule *delegationpolicy.Rule) (delegationstatus.Config, error) {
	pub, err := identity.ParseSignKey(rule.StatusKey)
	if err != nil {
		return delegationstatus.Config{}, fmt.Errorf("%w: status key: %v", delegationprovisioning.ErrInvalid, err)
	}
	return delegationstatus.Config{
		Domain: p.Domain, Issuer: rule.Issuer, RuleID: rule.RuleID,
		StatusNode: rule.StatusNode, StatusKID: identity.Fingerprint(pub),
	}, nil
}

func statusStoreIdentity(cfg delegationstatus.Config) (string, error) {
	return delegationadminaudit.StatusStoreIdentity(cfg.Domain, cfg.Issuer, cfg.RuleID, cfg.StatusNode, cfg.StatusKID)
}

// automaticMutations runs the normal-mode automatic status mutations of design
// sections 5.2 and 11.2 under the write-ahead protocol of section 5.1:
// SetHeads to the installed policy heads, then SetRuleEnabled(false) when the
// installed policy disables the rule. It returns true when it changed state.
func automaticMutations(opts *Options, st *state, ctx *P6Context) (bool, error) {
	if st.mode != delegationprovisioning.ModeNormal || !st.recoverySet[labelStatus] {
		return false, nil
	}
	if ctx == nil || ctx.Policy == nil {
		return false, nil
	}
	rule, err := automaticStatusRule(opts, ctx.Policy)
	if err != nil {
		return false, fmt.Errorf("%w: %w: %v", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	if rule == nil || rule.StatusNode != opts.NodeID {
		return false, nil
	}
	cfg, err := statusConfigForRule(ctx.Policy, rule)
	if err != nil {
		return false, fmt.Errorf("%w: %w: %v", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	storeID, err := statusStoreIdentity(cfg)
	if err != nil {
		return false, fmt.Errorf("%w: %w: status store identity: %v", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	dir, cp := storePaths(opts.DataDir, labelStatus)
	store, err := delegationstatus.OpenStore(dir, cp, opts.NodeKey, cfg)
	if err != nil {
		return false, fmt.Errorf("%w: %w: status automatic mutation open: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	defer store.Close()
	actorKID := identity.Fingerprint(opts.NodeKey.Public().(ed25519.PublicKey))
	changed := false
	pd, err := ctx.Policy.Digest()
	if err != nil {
		return false, err
	}
	heads := delegationstatus.Heads{
		RosterSeq: ctx.Policy.RosterSeq, RosterDigest: ctx.Policy.RosterDigest,
		PolicySeq: ctx.Policy.Seq, PolicyDigest: pd,
	}
	current, err := store.CopyHeads()
	if err != nil {
		return false, fmt.Errorf("%w: %w: status heads: %w", delegationprovisioning.ErrInconsistent,
			delegationprovisioning.ErrStorageIntegrityFailure, err)
	}
	run := func(kind, reason string, policySeq uint64, detail string, previewPayload any, apply func() error) error {
		hooks := delegationstatusaudit.Hooks{
			AfterPendingWrite: func(ev *delegationadminaudit.Event) error {
				if faultAfterPendingWrite != nil {
					return faultAfterPendingWrite(labelStatus, ev)
				}
				return nil
			},
			AfterApply: func(ev *delegationadminaudit.Event) error {
				if faultAfterStoreComplete != nil {
					return faultAfterStoreComplete(labelStatus)
				}
				return nil
			},
			AfterEventAppend: func(ev *delegationadminaudit.Event) error {
				if faultAfterPendingEventAppend != nil {
					return faultAfterPendingEventAppend("status", ev)
				}
				return nil
			},
			BeforePendingRemoval: func(ev *delegationadminaudit.Event) error {
				if faultBeforePendingRemoval != nil {
					return faultBeforePendingRemoval(labelStatus, ev)
				}
				return nil
			},
			ConflictPrefix: "status_pending_event_conflict",
		}
		return delegationstatusaudit.Execute(opts.DataDir, opts.NodeID, opts.NodeKey, func() (*delegationadminaudit.Event, delegationwriteahead.Locator, func() error, error) {
			eventTime := ids.Now()
			ev, err := delegationadminaudit.NewAutomaticStatusChangeEvent(opts.NodeID, actorKID, cfg.Domain,
				"", "", storeID, reason, policySeq, detail, eventTime)
			if err != nil {
				return nil, delegationwriteahead.Locator{}, nil, err
			}
			entryDigest, err := store.PreviewEntryDigest(kind, previewPayload)
			if err != nil {
				return nil, delegationwriteahead.Locator{}, nil, err
			}
			loc := delegationwriteahead.Locator{
				Type: delegationwriteahead.LocatorStatus, Kind: ev.Kind,
				PolicySeq: policySeq, EntryDigest: entryDigest,
			}
			return ev, loc, apply, nil
		}, hooks)
	}
	if current != heads {
		hd, err := heads.Digest()
		if err != nil {
			return false, fmt.Errorf("%w: %w: heads digest: %v", delegationprovisioning.ErrInconsistent,
				delegationprovisioning.ErrStorageIntegrityFailure, err)
		}
		err = run("set_heads", "set_heads", uint64(heads.PolicySeq), hd, heads, func() error {
			return store.SetHeads(heads)
		})
		if err != nil {
			if errors.Is(err, delegationadminaudit.ErrConflict) {
				return false, fmt.Errorf("%w: %w: automatic set_heads audit conflict: %w",
					delegationprovisioning.ErrInconsistent, delegationprovisioning.ErrStorageIntegrityFailure, err)
			}
			return false, err
		}
		changed = true
	}
	if !rule.Enabled {
		enabled, err := store.RuleEnabled()
		if err != nil {
			return false, fmt.Errorf("%w: %w: status rule state: %w", delegationprovisioning.ErrInconsistent,
				delegationprovisioning.ErrStorageIntegrityFailure, err)
		}
		if enabled {
			entryDigest, err := store.PreviewEntryDigest("set_rule", false)
			if err != nil {
				return false, fmt.Errorf("%w: %w: status rule preview: %w", delegationprovisioning.ErrInconsistent,
					delegationprovisioning.ErrStorageIntegrityFailure, err)
			}
			err = run("set_rule", "set_rule", uint64(heads.PolicySeq), entryDigest, false, func() error {
				return store.SetRuleEnabled(false)
			})
			if err != nil {
				if errors.Is(err, delegationadminaudit.ErrConflict) {
					return false, fmt.Errorf("%w: %w: automatic set_rule audit conflict: %w",
						delegationprovisioning.ErrInconsistent, delegationprovisioning.ErrStorageIntegrityFailure, err)
				}
				return false, err
			}
			changed = true
		}
	}
	if changed {
		insp, ierr := delegationstatus.InspectRecovery(dir, cp, opts.NodeKey)
		if ierr == nil && insp != nil && insp.NeedsRecovery {
			return false, fmt.Errorf("%w: %w: status store %s requires recovery after automatic mutation",
				delegationprovisioning.ErrInconsistent, delegationprovisioning.ErrStorageIntegrityFailure,
				filepath.Join(dir, "journal.jsonl"))
		}
	}
	return changed, nil
}
