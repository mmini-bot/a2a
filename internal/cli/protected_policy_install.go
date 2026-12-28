package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationcaller"
	"github.com/mmini-bot/a2a/internal/delegationfirstprofile"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationrecovery"
	"github.com/mmini-bot/a2a/internal/identity"
)

func runProtectedPolicyInstall(args []string, stdout, stderr io.Writer) error {
	fs := protectedFS("policy install", stderr)
	in := fs.String("in", "", "signed policy JSON")
	reason := fs.String("reason", "", "administrative reason code")
	defDir := os.Getenv("A2A_DATA_DIR")
	if defDir == "" {
		defDir = config.Current()
	}
	dd := fs.String("data-dir", defDir, "data directory")
	js := fs.Bool("json", false, "JSON output")
	if err := protectedParse(fs, args); err != nil {
		return err
	}
	if *in == "" || *reason == "" {
		return usageErr("--in and --reason are required")
	}
	if !delegationadminaudit.ValidReason(*reason) {
		return usageErr("--reason must match [a-z0-9_]{1,64}")
	}
	if *dd == "" {
		return usageErr("--data-dir is required")
	}
	release, err := protectedAcquireDaemonLock(*dd, "protected policy install")
	if err != nil {
		return withCode(ExitRejected, err)
	}
	defer release()
	raw, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	cfg, err := config.Load(*dd)
	if err != nil {
		return err
	}
	keys, err := identity.Load(*dd)
	if err != nil {
		return withCode(ExitRejected, fmt.Errorf("keys: %w", err))
	}
	policyPub, err := cfg.PolicyPublicKey()
	if err != nil {
		return withCode(ExitRejected, fmt.Errorf("%w: config delegation_policy_key: %v", delegationprovisioning.ErrPolicyKeyChanged, err))
	}
	p, err := delegationpolicy.Verify(raw, policyPub)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if err := delegationrecovery.PreflightAdminAudit(*dd, keys.Sign); err != nil {
		return withCode(ExitRejected, err)
	}
	m, err := delegationprovisioning.Open(*dd, cfg.NodeID, keys.Sign)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if m == nil {
		return withCode(ExitRejected, fmt.Errorf("%w: node is not provisioned", delegationprovisioning.ErrInvalid))
	}
	mode, err := delegationprovisioning.DeriveMode(m, *dd, delegationprovisioning.SwitchesFromConfig(cfg))
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if mode != delegationprovisioning.ModeNormal && mode != delegationprovisioning.ModeContained {
		return withCode(ExitRejected, &delegationprovisioning.ModeRefusal{Mode: mode})
	}
	r, rosterRaw, err := protectedLoadNodeRoster(*dd, cfg, cfg.NodeID, keys.Sign)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if err := delegationfirstprofile.CheckRosterPins(p, rosterRaw, r); err != nil {
		return withCode(ExitRejected, err)
	}
	if err := delegationfirstprofile.CheckPolicy(p, r); err != nil {
		return withCode(ExitRejected, err)
	}
	// Verify every existing activation record against the candidate policy
	// before installing, so a mismatched record cannot be accepted silently.
	if err := delegationcaller.VerifyInstalledActivations(*dd, cfg.NodeID, keys.Sign, policyPub, p); err != nil {
		return withCode(ExitRejected, fmt.Errorf("activation verification: %w", err))
	}
	ps, err := delegationpolicy.OpenStore(
		filepath.Join(*dd, "state", "delegation-policy"),
		filepath.Join(*dd, "protected", "delegation-policy.head"),
		keys.Sign, policyPub)
	if err != nil {
		return withCode(ExitRejected, fmt.Errorf("%w: policy store: %v", delegationprovisioning.ErrInconsistent, err))
	}
	ps.SetNodeID(cfg.NodeID)
	audit, err := delegationadminaudit.Open(
		filepath.Join(*dd, "state", "delegation-admin-audit"),
		filepath.Join(*dd, "protected", "delegation-admin-audit.head"), keys.Sign)
	if err != nil {
		_ = ps.Close()
		return withCode(ExitRejected, fmt.Errorf("%w: admin audit: %v", delegationprovisioning.ErrInconsistent, err))
	}
	installed, ierr := ps.InstallAudited(audit, raw, *reason)
	closeErr := audit.Close()
	_ = ps.Close()
	if ierr != nil {
		return withCode(ExitRejected, ierr)
	}
	if closeErr != nil {
		return withCode(ExitRejected, closeErr)
	}
	// P5 activation verification runs after every successful policy install.
	if err := delegationcaller.VerifyInstalledActivations(*dd, cfg.NodeID, keys.Sign, policyPub, installed); err != nil {
		return withCode(ExitRejected, fmt.Errorf("activation verification: %w", err))
	}
	digest, err := installed.Digest()
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if *js {
		return printJSON(stdout, struct {
			Seq    int64  `json:"seq"`
			Digest string `json:"digest"`
			KeyID  string `json:"key_id"`
			Reason string `json:"reason"`
		}{installed.Seq, digest, installed.KeyID, *reason})
	}
	fmt.Fprintf(stdout, "installed policy seq=%d digest=%s key_id=%s\n", installed.Seq, digest, installed.KeyID)
	return nil
}
