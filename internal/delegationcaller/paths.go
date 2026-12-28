// Package delegationcaller implements Stage 4.1 operator enablement slice 4:
// caller registration requests on S, the approval ledger on the policy
// workstation, caller activation records on S, and activation verification
// (design sections 4.1, 6.1-6.4, 10.1 and 11.1).
package delegationcaller

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"path/filepath"
)

var (
	// ErrInvalid marks malformed or unauthenticated caller registration
	// material.
	ErrInvalid = errors.New("invalid caller registration")
	// ErrInvalidRequest marks a malformed or unauthenticated caller request.
	ErrInvalidRequest = fmt.Errorf("%w: invalid caller request", ErrInvalid)
	// ErrExpired marks an expired registration challenge.
	ErrExpired = fmt.Errorf("%w: challenge expired", ErrInvalid)
	// ErrReplay marks a challenge id already recorded in the approval ledger
	// with different approval content.
	ErrReplay = fmt.Errorf("%w: replay", ErrInvalid)
	// ErrConfirm marks missing or mismatched --confirm.
	ErrConfirm = fmt.Errorf("%w: confirmation", ErrInvalid)
	// ErrAlreadyActivated marks a completed activation rerun.
	ErrAlreadyActivated = errors.New("already_activated")
	// ErrCallerKeyNotActivated marks an unavailable caller key whose activation
	// cannot be verified.
	ErrCallerKeyNotActivated = errors.New("caller_key_not_activated")
	// ErrLedgerTruncated marks a ledger whose tail is incomplete.
	ErrLedgerTruncated = fmt.Errorf("%w: truncated approval ledger tail", ErrInvalid)
	// ErrStagedConflict marks a staged key or request conflict.
	ErrStagedConflict = fmt.Errorf("%w: staged caller key or request conflict", ErrInvalid)
	// ErrAdminOperationIncomplete marks a pending activation whose recorded
	// events cannot cover the mutation that must be resumed.
	ErrAdminOperationIncomplete = errors.New("admin_operation_incomplete")
)

func keysDir(dataDir string) string      { return filepath.Join(dataDir, "keys") }
func retiredDir(dataDir string) string   { return filepath.Join(dataDir, "keys", "retired") }
func protectedDir(dataDir string) string { return filepath.Join(dataDir, "protected") }

// CallerKeyPath is keys/delegation-caller-<agent>.ed25519 (the active key).
func CallerKeyPath(dataDir, agent string) string {
	return filepath.Join(keysDir(dataDir), "delegation-caller-"+agent+".ed25519")
}

// CallerNextKeyPath is keys/delegation-caller-<agent>.next.ed25519.
func CallerNextKeyPath(dataDir, agent string) string {
	return filepath.Join(keysDir(dataDir), "delegation-caller-"+agent+".next.ed25519")
}

// CallerNextPubPath is keys/delegation-caller-<agent>.next.pub.
func CallerNextPubPath(dataDir, agent string) string {
	return filepath.Join(keysDir(dataDir), "delegation-caller-"+agent+".next.pub")
}

// RetiredKeyPath is keys/retired/<fingerprint>.ed25519.
func RetiredKeyPath(dataDir, fingerprint string) string {
	return filepath.Join(retiredDir(dataDir), fingerprint+".ed25519")
}

// RetiredDir returns keys/retired.
func RetiredDir(dataDir string) string { return retiredDir(dataDir) }

// StagingDir returns staging/delegation.
func StagingDir(dataDir string) string {
	return filepath.Join(dataDir, "staging", "delegation")
}

// CallerRequestsDir returns protected/caller-requests.
func CallerRequestsDir(dataDir string) string {
	return filepath.Join(dataDir, "protected", "caller-requests")
}

// ActivationRecordPath returns protected/caller-activations/<fingerprint>.json.
func ActivationRecordPath(dataDir, fingerprint string) string {
	return filepath.Join(dataDir, "protected", "caller-activations", fingerprint+".json")
}

// ActivationDir returns protected/caller-activations.
func ActivationDir(dataDir string) string {
	return filepath.Join(dataDir, "protected", "caller-activations")
}

// LedgerPath returns protected/caller-approval-ledger.jsonl.
func LedgerPath(dataDir string) string {
	return filepath.Join(dataDir, "protected", "caller-approval-ledger.jsonl")
}

// LedgerLockPath returns the exclusive approval ledger lock path.
func LedgerLockPath(dataDir string) string {
	return filepath.Join(dataDir, "protected", "caller-approval-ledger.lock")
}

// ApprovalOutputPath returns <dataDir>/caller-approval.json.
func ApprovalOutputPath(dataDir string) string {
	return filepath.Join(dataDir, "caller-approval.json")
}

// ProtectedApprovalOutputPath returns protected/caller-approval.json.
func ProtectedApprovalOutputPath(dataDir string) string {
	return filepath.Join(dataDir, "protected", "caller-approval.json")
}

func nodePublicKey(priv ed25519.PrivateKey) ed25519.PublicKey {
	return priv.Public().(ed25519.PublicKey)
}
