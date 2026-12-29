package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationadmission"
	"github.com/mmini-bot/a2a/internal/delegationattestation"
	"github.com/mmini-bot/a2a/internal/delegationaudit"
	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationpolicy"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
	"github.com/mmini-bot/a2a/internal/delegationrecovery"
	"github.com/mmini-bot/a2a/internal/secretfile"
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
	rawReq, err := protectedReadAdmissionRequest(*in)
	if err != nil {
		return withCode(ExitRejected, err)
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
	historyIncomplete := func(err error) error {
		if errors.Is(err, delegationadmission.ErrHistoryIncomplete) {
			return withCode(ExitRejected, err)
		}
		return withCode(ExitRejected, fmt.Errorf("%w: %v", delegationadmission.ErrHistoryIncomplete, err))
	}
	// Run the ordered receiver recovery (P1-P5) under the daemon lock before
	// opening any protected store. A journal ahead of its checkpoint, a pending
	// record or a clock floor ahead of its checkpoint therefore gets its
	// preceding storage_recovery record and is settled by the same coordinator
	// the daemon uses.
	if _, err := delegationrecovery.RecoverAdmin(delegationrecovery.Options{
		DataDir: *dd, NodeID: cfg.NodeID, NodeKey: keys.Sign, PolicyPublicKey: policyPub,
		StatusRuleID: cfg.DelegationStatusRuleID, IssuerRuleID: cfg.DelegationIssuerRuleID,
		Switches: delegationprovisioning.SwitchesFromConfig(cfg),
		Warn:     func(w string) { fmt.Fprintf(stderr, "warning: %s\n", w) },
	}); err != nil {
		if errors.Is(err, delegationprovisioning.ErrProvisioningIncomplete) {
			return withCode(ExitRejected, &delegationprovisioning.ModeRefusal{Mode: delegationprovisioning.ModeProvisioning})
		}
		return historyIncomplete(err)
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
	r, _, err := protectedLoadNodeRoster(*dd, cfg, cfg.NodeID, keys.Sign)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	profile := "first"
	if m != nil && m.Begin().Profile != "" {
		profile = m.Begin().Profile
	}
	uncertainty := time.Duration(cfg.DelegationClockUncertaintyMS) * time.Millisecond
	if uncertainty <= 0 || uncertainty > delegationclock.MaxUncertainty {
		uncertainty = delegationclock.MaxUncertainty
	}
	// Attestation uses the receiver's durable clock floor and the same
	// Recheck/observe path as the daemon (including pending clock-jump state),
	// never the bare OS clock sample. This stays active in contained mode,
	// where the clock keeps serving attestation.
	if err := delegationclock.CheckOSClockReader(); err != nil {
		return historyIncomplete(err)
	}
	clockMonitor, err := delegationclock.Open(
		filepath.Join(*dd, "state", "delegation-clock"),
		filepath.Join(*dd, "protected", "delegation-clock.head"), keys.Sign)
	if err != nil {
		return historyIncomplete(err)
	}
	defer clockMonitor.Close()
	origin := time.Now()
	var lastMonotonic time.Duration
	sampleClock := func() (delegationclock.Sample, error) {
		if err := delegationclock.ReadOSClock(uncertainty); err != nil {
			return delegationclock.Sample{}, err
		}
		mono := time.Since(origin)
		if mono <= lastMonotonic {
			time.Sleep(time.Millisecond)
			mono = time.Since(origin)
		}
		lastMonotonic = mono
		return delegationclock.Sample{
			Wall: time.Now().UTC(), Monotonic: mono, Uncertainty: uncertainty, Synchronized: true,
		}, nil
	}
	// Mirror loadDelegationClock: the first accepted sample establishes a new
	// origin (and may raise/confirm the pending jump flag), which is reported
	// as ErrClockJump and consumed by the subsequent Recheck.
	if first, serr := sampleClock(); serr == nil {
		if _, oerr := clockMonitor.Observe(first); oerr != nil &&
			!errors.Is(oerr, delegationclock.ErrClockJump) &&
			!errors.Is(oerr, delegationclock.ErrUnsynchronized) {
			return historyIncomplete(fmt.Errorf("clock: %w", oerr))
		}
	}
	clockFn := func() (delegationclock.TrustedTime, error) {
		s, serr := sampleClock()
		if serr != nil {
			return delegationclock.TrustedTime{}, serr
		}
		return clockMonitor.Recheck(s)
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
		if errors.Is(err, delegationadmission.ErrHistoryIncomplete) {
			return historyIncomplete(err)
		}
		if errors.Is(err, delegationattestation.ErrInvalid) || errors.Is(err, delegationadmission.ErrInvalid) {
			return withCode(ExitRejected, fmt.Errorf("%w: invalid attestation request or credential", delegationattestation.ErrInvalid))
		}
		return withCode(ExitRejected, errors.New("delegation admission attestation refused"))
	}
	_, err = stdout.Write(raw)
	return err
}

// protectedReadAdmissionRequest reads the attestation request with a bounded
// 64 KiB allocation and requires the 0600/platform-protected regular file that
// holds the complete credential (design 11.4).
func protectedReadAdmissionRequest(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("attestation request file must be a regular file")
	}
	if _, err := secretfile.Check(path, secretfile.Key); err != nil {
		return nil, fmt.Errorf("attestation request file is not protected: %w", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("attestation request file must not be accessible by group or other (mode %04o)", info.Mode().Perm())
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, delegationattestation.MaxRequestBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > delegationattestation.MaxRequestBytes {
		return nil, fmt.Errorf("attestation request file exceeds %d bytes", delegationattestation.MaxRequestBytes)
	}
	return raw, nil
}
