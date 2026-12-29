package delegationprovisioning

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationfirstprofile"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/roster"
)

// NodeCheckOptions gathers the node predicates passed to firstprofile.Check.
type NodeCheckOptions struct {
	DataDir   string
	NodeID    string
	NodeKey   ed25519.PrivateKey
	Policy    *delegationpolicy.Policy
	Roster    *roster.Roster
	RosterRaw []byte
	// PinnedRosterRaw is the optional authenticated raw document of the
	// roster at Policy.RosterSeq (from roster.Store.Get). When supplied,
	// CheckNode accepts an exact pin match or a pure renewal of that pinned
	// roster; when absent, the exact pin check is unchanged.
	PinnedRosterRaw []byte
	Mode             Mode
	Roles            []Role
	Protection       *delegationprotection.Change
	Switches         Switches
	ContainedRuleID  string
	StatusRuleID     string
	IssuerRuleID     string
	RequireLocalKeys bool
	Warn             func(string)
}

func (s Switches) toFirstProfile() delegationfirstprofile.Switches {
	return delegationfirstprofile.Switches{
		DelegationPolicy:   s.DelegationPolicy,
		DelegationStatus:   s.DelegationStatus,
		DelegationIssuer:   s.DelegationIssuer,
		DelegationReceiver: s.DelegationReceiver,
		DelegationClock:    s.DelegationClock,
		Protection:         s.Protection,
	}
}

// CheckNode runs the first-deployment role predicates for one node.
func CheckNode(opts NodeCheckOptions) error {
	if opts.Policy == nil || opts.Roster == nil {
		return fmt.Errorf("%w: policy and roster are required for role predicates", ErrInvalid)
	}
	if len(opts.RosterRaw) > 0 {
		pinnedRaw := opts.PinnedRosterRaw
		var err error
		if len(pinnedRaw) > 0 {
			err = delegationfirstprofile.CheckRosterPinsWithHistory(opts.Policy, opts.RosterRaw, opts.Roster, pinnedRaw)
		} else {
			err = delegationfirstprofile.CheckRosterPins(opts.Policy, opts.RosterRaw, opts.Roster)
		}
		if err != nil {
			return fmt.Errorf("%w: %w", ErrProfileViolation, err)
		}
	}
	roles := make([]string, 0, len(opts.Roles))
	for _, r := range opts.Roles {
		roles = append(roles, string(r))
	}
	err := delegationfirstprofile.CheckWithOptions(opts.Policy, opts.Roster, delegationfirstprofile.CheckOptions{
		Mode: string(opts.Mode), NodeID: opts.NodeID, Roles: roles,
		Protection: opts.Protection, Switches: opts.Switches.toFirstProfile(),
		ContainedRuleID: opts.ContainedRuleID, DataDir: opts.DataDir, NodeKey: opts.NodeKey,
		RequireLocalKeys: opts.RequireLocalKeys, StatusRuleID: opts.StatusRuleID,
		IssuerRuleID: opts.IssuerRuleID, Warn: opts.Warn,
	})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrProfileViolation, err)
	}
	return nil
}

// ContainedRuleID returns the rule named by the manifest's latest containment
// entry, or "" when the manifest has none.
func ContainedRuleID(m *Manifest) string {
	if m == nil {
		return ""
	}
	for i := len(m.entries) - 1; i >= 0; i-- {
		if m.entries[i].Kind == KindContainment {
			return m.entries[i].RuleID
		}
	}
	return ""
}

// RolesOf returns the canonical role list recorded in the begin entry.
func RolesOf(m *Manifest) ([]Role, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: missing manifest", ErrStorageIntegrityFailure)
	}
	return rolesFromStrings(m.Begin().Roles)
}

// LoadProtectionHead reads and verifies the current protection head when the
// store exists, including that every non-genesis transition is audited. It
// returns (nil, nil) when no protection store artifact exists.
func LoadProtectionHead(dataDir string, nodeKey ed25519.PrivateKey) (*delegationprotection.Change, error) {
	if _, err := delegationprotection.ResolvePendingProtectionAudit(dataDir, nodeKey, nil); err != nil {
		return nil, fmt.Errorf("%w: protection pending recovery: %w", ErrStorageIntegrityFailure, err)
	}
	dir, cp := storePaths(dataDir, StoreProtection)
	if !lstatExists(dir) && !lstatExists(cp) {
		return nil, nil
	}
	s, err := delegationprotection.OpenStoreNoRecovery(dir, cp, nodeKey)
	if err != nil {
		return nil, fmt.Errorf("%w: protection store: %w", ErrStorageIntegrityFailure, err)
	}
	head, _, curErr := s.Current()
	var verifyErr error
	if curErr == nil && head != nil && head.Revision > 1 {
		adminDir, adminCP := storePaths(dataDir, StoreAdminAudit)
		if !lstatExists(adminDir) || !lstatExists(adminCP) {
			verifyErr = fmt.Errorf("%w: protection head audit: missing admin audit store", ErrStorageIntegrityFailure)
		} else {
			audit, aerr := delegationadminaudit.OpenNoRecovery(adminDir, adminCP, nodeKey)
			if aerr != nil {
				verifyErr = fmt.Errorf("%w: protection head audit: %w", ErrStorageIntegrityFailure, aerr)
			} else {
				if verr := s.VerifyHeadAudit(audit); verr != nil {
					verifyErr = fmt.Errorf("%w: protection head audit: %w", ErrStorageIntegrityFailure, verr)
				}
				if cerr := audit.Close(); cerr != nil && verifyErr == nil {
					verifyErr = fmt.Errorf("%w: protection head audit close: %w", ErrStorageIntegrityFailure, cerr)
				}
			}
		}
	}
	closeErr := s.Close()
	if curErr != nil {
		return nil, fmt.Errorf("%w: protection head: %w", ErrStorageIntegrityFailure, curErr)
	}
	if verifyErr != nil {
		return nil, verifyErr
	}
	if closeErr != nil {
		return nil, fmt.Errorf("%w: protection close: %w", ErrStorageIntegrityFailure, closeErr)
	}
	return head, nil
}

// IsAllDisabled reports whether a protection head disables every tuple and the
// default.
func IsAllDisabled(head *delegationprotection.Change) bool {
	if head == nil {
		return true
	}
	if head.DefaultState != delegationprotection.Disabled {
		return false
	}
	for _, r := range head.Rules {
		if r.State != delegationprotection.Disabled {
			return false
		}
	}
	return true
}

// ErrProfileViolation wrappers from CheckNode are matched with errors.Is; this
// helper preserves the existing sentinel.
func IsProfileViolation(err error) bool {
	return errors.Is(err, ErrProfileViolation)
}
