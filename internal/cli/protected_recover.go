package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationrecovery"
	"github.com/mmini-bot/a2a/internal/identity"
)

func runProtectedRecover(args []string, stdout, stderr io.Writer) error {
	fs := protectedFS("recover", stderr)
	admin := fs.Bool("admin", false, "run the offline administrative recovery phases P1-P5")
	defDir := os.Getenv("A2A_DATA_DIR")
	if defDir == "" {
		defDir = config.Current()
	}
	dd := fs.String("data-dir", defDir, "data directory")
	js := fs.Bool("json", false, "JSON output")
	if err := protectedParse(fs, args); err != nil {
		return err
	}
	if !*admin {
		return usageErr("--admin is required for protected recover")
	}
	if *dd == "" {
		return usageErr("--data-dir is required")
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
	// Read-only preflight of the admin audit stream before creating any lock or
	// directory: a corrupt or rolled-back audit must leave storage untouched.
	if err := delegationrecovery.PreflightAdminAudit(*dd, keys.Sign); err != nil {
		return withCode(ExitRejected, err)
	}
	runDir := filepath.Join(*dd, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return err
	}
	lock, err := config.AcquireLock(filepath.Join(runDir, "daemon.lock"))
	if err != nil {
		if errors.Is(err, config.ErrLocked) {
			return withCode(ExitRejected, fmt.Errorf("another a2a daemon holds the data-directory lock; stop it before protected recover"))
		}
		return err
	}
	defer lock.Release()
	res, err := delegationrecovery.RecoverAdmin(delegationrecovery.Options{
		DataDir: *dd, NodeID: cfg.NodeID, NodeKey: keys.Sign, PolicyPublicKey: policyPub,
		StatusRuleID: cfg.DelegationStatusRuleID, IssuerRuleID: cfg.DelegationIssuerRuleID,
		Switches: delegationprovisioning.SwitchesFromConfig(cfg),
		Warn:     func(w string) { fmt.Fprintf(stderr, "warning: %s\n", w) },
	})
	if err != nil {
		return withCode(ExitRejected, err)
	}
	if *js {
		return printJSON(stdout, res)
	}
	fmt.Fprintf(stdout, "mode: %s\n", res.Mode)
	if len(res.Recovered) > 0 {
		fmt.Fprintf(stdout, "recovered: %v\n", res.Recovered)
	}
	if len(res.PendingResolved) > 0 {
		fmt.Fprintf(stdout, "pending_resolved: %v\n", res.PendingResolved)
	}
	return nil
}
