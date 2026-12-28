// Package delegationprovisioning implements the protected delegation
// provisioning manifest, lifecycle mode derivation, staged request handling and
// local cross-checks described by Stage 4.1 operator enablement sections 2,
// 4.1-4.5 and 7.1.
//
// The manifest is the JSON array at protected/provisioning.json. Each entry is
// signed by the node key. An entry digest is SHA-256 over the canonical JCS
// body of the entry with the "sig" member omitted, and each entry's "prev"
// carries the digest of the previous entry (or the empty digest for begin).
package delegationprovisioning

import (
	"errors"
	"fmt"
	"strings"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
)

var (
	ErrInvalid                  = errors.New("invalid provisioning state")
	ErrStorageIntegrityFailure  = delegationwriteahead.ErrStorageIntegrityFailure
	ErrAdminOperationIncomplete = errors.New("admin_operation_incomplete")
	ErrUnsupportedLocator       = delegationwriteahead.ErrUnsupportedLocator
	ErrInconsistent             = errors.New("inconsistent")
	ErrProvisioningIncomplete   = errors.New("provisioning_incomplete")
	ErrPolicyKeyChanged         = errors.New("policy_key_changed")
	ErrConflict                 = delegationadminaudit.ErrConflict
	// ErrCallerRequestVerifierUnavailable is retained for compatibility; slice
	// 4 replaces it with the strict caller request verifier.
	ErrCallerRequestVerifierUnavailable = errors.New("caller_request_verifier_unavailable")
	ErrStagedRequestNotListed           = errors.New("staged_caller_request_not_listed")
	ErrProfileViolation                 = errors.New("profile_violation")
)

// Mode is the lifecycle mode derived from the latest manifest entry.
type Mode string

const (
	ModeUnprovisioned Mode = "unprovisioned"
	ModeProvisioning  Mode = "provisioning"
	ModeNormal        Mode = "normal"
	ModeContained     Mode = "contained"
	ModeReleased      Mode = "released"
	ModeRetired       Mode = "retired"
)

// ModeRefusal reports a start or init refusal in a lifecycle mode whose
// operations belong to later slices.
type ModeRefusal struct {
	Mode Mode
}

func (e *ModeRefusal) Error() string {
	return fmt.Sprintf("protected delegation refused in %s mode", e.Mode)
}

// Role is an internal provisioning role: S sender, I issuer, R receiver.
type Role string

const (
	RoleSender   Role = "S"
	RoleIssuer   Role = "I"
	RoleReceiver Role = "R"
)

var roleOrder = []Role{RoleSender, RoleIssuer, RoleReceiver}

// ParseRole maps an operator role name to its internal role.
func ParseRole(s string) (Role, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "sender", "s":
		return RoleSender, nil
	case "issuer", "i":
		return RoleIssuer, nil
	case "receiver", "r":
		return RoleReceiver, nil
	}
	return "", fmt.Errorf("%w: unknown role %q (want sender, issuer or receiver)", ErrInvalid, s)
}

// ParseRoleList parses a comma- or space-separated role list into canonical
// role order without duplicates.
func ParseRoleList(list string) ([]Role, error) {
	fields := strings.FieldsFunc(list, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	if len(fields) == 0 {
		return nil, fmt.Errorf("%w: --roles is required", ErrInvalid)
	}
	seen := map[Role]bool{}
	for _, f := range fields {
		r, err := ParseRole(f)
		if err != nil {
			return nil, err
		}
		if seen[r] {
			return nil, fmt.Errorf("%w: duplicate role %q", ErrInvalid, f)
		}
		seen[r] = true
	}
	var out []Role
	for _, r := range roleOrder {
		if seen[r] {
			out = append(out, r)
		}
	}
	return out, nil
}

// NormalizeRoles validates, removes duplicates and returns canonical role
// order. It is used when checking role lists read back from a manifest.
func NormalizeRoles(roles []Role) ([]Role, error) {
	if len(roles) == 0 {
		return nil, fmt.Errorf("%w: empty role list", ErrInvalid)
	}
	seen := map[Role]bool{}
	for _, r := range roles {
		switch r {
		case RoleSender, RoleIssuer, RoleReceiver:
		default:
			return nil, fmt.Errorf("%w: unknown role %q", ErrInvalid, r)
		}
		if seen[r] {
			return nil, fmt.Errorf("%w: duplicate role %q", ErrInvalid, r)
		}
		seen[r] = true
	}
	var out []Role
	for _, r := range roleOrder {
		if seen[r] {
			out = append(out, r)
		}
	}
	return out, nil
}

// Switches are the delegation and protection switches of config.Config.
type Switches struct {
	DelegationPolicy   bool
	DelegationStatus   bool
	DelegationIssuer   bool
	DelegationReceiver bool
	DelegationClock    bool
	Protection         bool
}

// SwitchesFromConfig reads the delegation switches from a loaded config.
func SwitchesFromConfig(c *config.Config) Switches {
	if c == nil {
		return Switches{}
	}
	return Switches{
		DelegationPolicy:   c.DelegationPolicyEnabled,
		DelegationStatus:   c.DelegationStatusEnabled,
		DelegationIssuer:   c.DelegationIssuerEnabled,
		DelegationReceiver: c.DelegationReceiverEnabled,
		DelegationClock:    c.DelegationClockEnabled,
		Protection:         c.ProtectionEnabled,
	}
}

// Any reports whether any delegation or protection switch is on.
func (s Switches) Any() bool {
	return s.DelegationPolicy || s.DelegationStatus || s.DelegationIssuer ||
		s.DelegationReceiver || s.DelegationClock || s.Protection
}
