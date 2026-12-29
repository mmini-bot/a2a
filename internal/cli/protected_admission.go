package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationattestation"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
)

func protectedAdmissionUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: a2a protected admission attest --in F --reason CODE [--data-dir DIR]")
	fmt.Fprintln(w, "  Verify S's node-signed admission attestation request F on R, resolve or")
	fmt.Fprintln(w, "  create the admission fence under the admission store lock, and print")
	fmt.Fprintln(w, "  the node-signed delegation-admission-attestation-v1 document.")
}

func runProtectedAdmission(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		protectedAdmissionUsage(stderr)
		return usageErr("protected admission requires attest")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "attest":
		return runProtectedAdmissionAttest(rest, stdout, stderr)
	case "-h", "--help", "help":
		protectedAdmissionUsage(stdout)
		return nil
	default:
		return usageErr("unknown protected admission subcommand %q (only: attest)", sub)
	}
}

func runProtectedAdmissionAttest(args []string, stdout, stderr io.Writer) error {
	fs := protectedFS("admission attest", stderr)
	fs.Usage = func() {
		protectedAdmissionUsage(fs.Output())
		fs.PrintDefaults()
	}
	in := fs.String("in", "", "S's node-signed admission attestation request JSON file")
	reason := fs.String("reason", "", "administrative reason code [a-z0-9_]{1,64}")
	defDir := os.Getenv("A2A_DATA_DIR")
	if defDir == "" {
		defDir = config.Current()
	}
	dd := fs.String("data-dir", defDir, "receiver data directory")
	if err := protectedParse(fs, args); err != nil {
		return err
	}
	if *in == "" || *reason == "" {
		return usageErr("--in and --reason are required: a2a protected admission attest --in F --reason CODE")
	}
	if !isReasonCode(*reason) {
		return usageErr("--reason must match [a-z0-9_]{1,64}")
	}
	if *dd == "" {
		return usageErr("--data-dir is required")
	}
	rawReq, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	release, err := protectedAcquireDaemonLock(*dd, "protected admission attest")
	if err != nil {
		return withCode(ExitRejected, err)
	}
	defer release()
	cfg, keys, policyPub, err := protectedLifecycleNode(*dd)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	r, _, err := protectedLoadNodeRoster(*dd, cfg, cfg.NodeID, keys.Sign)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	m, err := delegationprovisioning.Open(*dd, cfg.NodeID, keys.Sign)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	mode, err := delegationprovisioning.DeriveMode(m, *dd, delegationprovisioning.SwitchesFromConfig(cfg))
	if err != nil {
		return withCode(ExitRejected, err)
	}
	switch mode {
	case delegationprovisioning.ModeProvisioning, delegationprovisioning.ModeRetired:
		return withCode(ExitRejected, &delegationprovisioning.ModeRefusal{Mode: mode})
	}
	profile := "first"
	if m != nil && m.Begin().Profile != "" {
		profile = m.Begin().Profile
	}
	uncertainty := time.Duration(cfg.DelegationClockUncertaintyMS) * time.Millisecond
	if uncertainty <= 0 || uncertainty > delegationclock.MaxUncertainty {
		uncertainty = delegationclock.MaxUncertainty
	}
	clockFn := func() (delegationclock.TrustedTime, error) {
		return delegationclock.SampleOSClock(uncertainty)
	}
	historyIncomplete := func(err error) error {
		if errors.Is(err, delegationadmission.ErrHistoryIncomplete) {
			return withCode(ExitRejected, err)
		}
		return withCode(ExitRejected, fmt.Errorf("%w: %v", delegationadmission.ErrHistoryIncomplete, err))
	}
	policyStore, err := delegationpolicy.OpenStore(
		filepath.Join(*dd, "state", "delegation-policy"),
		filepath.Join(*dd, "protected", "delegation-policy.head"), keys.Sign, policyPub)
	if err != nil {
		return historyIncomplete(err)
	}
	head, err := policyStore.VerifiedHead()
	if err != nil || head == nil {
		if err == nil {
			err = errors.New("policy head is missing")
		}
		return historyIncomplete(err)
	}
	audit, err := delegationaudit.Open(filepath.Join(*dd, "state", "delegation-audit"),
		filepath.Join(*dd, "protected", "delegation-audit.head"), keys.Sign)
	if err != nil {
		return historyIncomplete(err)
	}
	defer audit.Close()
	admission, err := delegationadmission.OpenWithOptions(
		filepath.Join(*dd, "state", "delegation-admission"),
		filepath.Join(*dd, "protected", "delegation-admission.head"), keys.Sign, audit,
		delegationadmission.WithLocalNode(cfg.NodeID),
		delegationadmission.WithProfile(profile),
		delegationadmission.WithClock(clockFn))
	if err != nil {
		return historyIncomplete(err)
	}
	defer admission.Close()
	rc := delegationattestation.Receiver{
		LocalNode: cfg.NodeID, NodeKey: keys.Sign, Roster: r,
		CurrentPolicy: head, PolicyAt: policyStore.PolicyAt, Clock: clockFn, Reason: *reason,
	}
	raw, err := rc.Attest(admission, rawReq)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	_, err = stdout.Write(raw)
	return err
}
