package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/delegationcheck"
)

func protectedCheckDefaultDir() string {
	if d := os.Getenv("A2A_DATA_DIR"); d != "" {
		return d
	}
	return config.Current()
}

// protectedAcquireCheckLock holds run/daemon.lock for the offline check.
// Unix locking is inode-based, so the lock file is never removed: keeping one
// stable inode for the life of the data directory is what makes mutual
// exclusion between concurrent acquirers hold. A read-only check may create
// the lock file (and run/) the first time, but it never removes either.
func protectedAcquireCheckLock(dataDir string) (func(), error) {
	runDir := filepath.Join(dataDir, "run")
	lockPath := filepath.Join(runDir, "daemon.lock")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return nil, err
	}
	lock, err := config.AcquireLock(lockPath)
	if err != nil {
		if errors.Is(err, config.ErrLocked) {
			return nil, fmt.Errorf("another a2a daemon holds the data-directory lock; stop it before protected check --offline")
		}
		return nil, err
	}
	return func() {
		lock.Release()
	}, nil
}

func runProtectedCheck(args []string, stdout, stderr io.Writer) error {
	fs := protectedFS("check", stderr)
	offline := fs.Bool("offline", false, "read-only offline check; holds run/daemon.lock")
	live := fs.Bool("live", false, "read-only live readiness predicate check; does not take the write lock")
	since := fs.String("since", "", "offline audit/manifest digest to list entries after")
	dd := fs.String("data-dir", protectedCheckDefaultDir(), "data directory")
	js := fs.Bool("json", false, "JSON output")
	if err := protectedParse(fs, args); err != nil {
		return err
	}
	if *dd == "" {
		return usageErr("--data-dir is required")
	}
	if *offline == *live {
		return usageErr("exactly one of --offline or --live is required")
	}
	if *since != "" && !*offline {
		return usageErr("--since only applies to --offline")
	}
	if *live {
		report, err := delegationcheck.Live(*dd)
		if err != nil {
			return err
		}
		if *js {
			if err := printJSON(stdout, report); err != nil {
				return err
			}
		} else {
			writeLiveText(stdout, report)
		}
		return nil
	}
	release, err := protectedAcquireCheckLock(*dd)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	defer release()
	report, err := delegationcheck.Offline(*dd, *since)
	if err != nil {
		return err
	}
	if *js {
		if err := printJSON(stdout, report); err != nil {
			return err
		}
	} else {
		writeOfflineText(stdout, report)
	}
	if len(report.Inconsistent) > 0 {
		return withCode(ExitProtectedInconsistent, errPrinted)
	}
	if report.Pending {
		return withCode(ExitProtectedPending, errPrinted)
	}
	return nil
}

func writeOfflineText(w io.Writer, r *delegationcheck.OfflineReport) {
	fmt.Fprintf(w, "mode: %s\n", r.Mode)
	fmt.Fprintf(w, "roles: %s\n", strings.Join(r.Roles, ","))
	fmt.Fprintf(w, "clean: %t\n", r.Clean)
	if r.FirstPhase != "" {
		fmt.Fprintf(w, "first_phase: %s\n", r.FirstPhase)
	}
	if len(r.RecoveryPending) == 0 {
		fmt.Fprintln(w, "recovery_pending: none")
	} else {
		for _, p := range r.RecoveryPending {
			fmt.Fprintf(w, "recovery_pending: store=%s phase=%s detail=%s\n", p.Store, p.Phase, p.Detail)
		}
	}
	if len(r.AdminPending) == 0 {
		fmt.Fprintln(w, "admin_pending: none")
	} else {
		for _, p := range r.AdminPending {
			fmt.Fprintf(w, "admin_pending: event_id=%s type=%s phase=%s digest=%s\n", p.EventID, p.LocatorType, p.Phase, p.Digest)
		}
	}
	if len(r.ExpectedBeforeStart) == 0 {
		fmt.Fprintln(w, "expected_before_start: none")
	} else {
		for _, p := range r.ExpectedBeforeStart {
			fmt.Fprintf(w, "expected_before_start: kind=%s phase=%s detail=%s event_id=%s\n", p.Kind, p.Phase, p.Detail, p.EventID)
		}
	}
	if len(r.Inconsistent) == 0 {
		fmt.Fprintln(w, "inconsistent: none")
	} else {
		for _, p := range r.Inconsistent {
			fmt.Fprintf(w, "inconsistent: kind=%s store=%s detail=%s\n", p.Kind, p.Store, p.Detail)
		}
	}
	fmt.Fprintf(w, "audit_head: seq=%d digest=%s\n", r.Audit.HeadSeq, r.Audit.HeadDigest)
	for _, e := range r.Audit.Entries {
		fmt.Fprintf(w, "audit_entry: seq=%d digest=%s prev=%s event_id=%s kind=%s\n", e.Seq, e.Digest, e.Prev, e.EventID, e.Kind)
	}
	for _, e := range r.Manifest.Entries {
		fmt.Fprintf(w, "manifest_entry: seq=%d kind=%s digest=%s prev=%s\n", e.Seq, e.Kind, e.Digest, e.Prev)
	}
}

func writeLiveText(w io.Writer, r *delegationcheck.LiveReport) {
	fmt.Fprintf(w, "mode: %s\n", r.Mode)
	fmt.Fprintf(w, "roles: %s\n", strings.Join(r.Roles, ","))
	fmt.Fprintf(w, "ready: %t\n", r.Ready)
	fmt.Fprintf(w, "state: %s\n", r.State)
	if r.Source != "" {
		fmt.Fprintf(w, "source: %s\n", r.Source)
	}
	for _, p := range r.Predicates {
		if p.OK {
			fmt.Fprintf(w, "predicate: %s=pass\n", p.Name)
		} else {
			fmt.Fprintf(w, "predicate: %s=fail %s\n", p.Name, p.Detail)
		}
	}
}

func runProtectedSummary(args []string, stdout, stderr io.Writer) error {
	fs := protectedFS("summary", stderr)
	dd := fs.String("data-dir", protectedCheckDefaultDir(), "data directory")
	js := fs.Bool("json", false, "JSON output")
	if err := protectedParse(fs, args); err != nil {
		return err
	}
	if *dd == "" {
		return usageErr("--data-dir is required")
	}
	report, err := delegationcheck.Summary(*dd)
	if err != nil {
		return err
	}
	if *js {
		return printJSON(stdout, report)
	}
	writeSummaryText(stdout, report)
	return nil
}

func writeSummaryText(w io.Writer, r *delegationcheck.SummaryReport) {
	fmt.Fprintf(w, "node_id: %s\n", r.NodeID)
	fmt.Fprintf(w, "mode: %s\n", r.Mode)
	fmt.Fprintf(w, "roles: %s\n", strings.Join(r.Roles, ","))
	if r.Profile != "" {
		fmt.Fprintf(w, "profile: %s\n", r.Profile)
	}
	fmt.Fprintf(w, "switches: delegation_policy_enabled=%t delegation_status_enabled=%t delegation_issuer_enabled=%t delegation_receiver_enabled=%t delegation_clock_enabled=%t protection_enabled=%t\n",
		r.Switches.DelegationPolicy, r.Switches.DelegationStatus, r.Switches.DelegationIssuer,
		r.Switches.DelegationReceiver, r.Switches.DelegationClock, r.Switches.Protection)
	if r.Policy.Present {
		fmt.Fprintf(w, "policy: seq=%d digest=%s\n", r.Policy.Seq, r.Policy.Digest)
	} else {
		fmt.Fprintln(w, "policy: none")
	}
	if r.Protection.Present {
		fmt.Fprintf(w, "protection: revision=%d digest=%s state=%s all_disabled=%t audited=%t\n",
			r.Protection.Revision, r.Protection.Digest, r.Protection.State, r.Protection.AllDisabled, r.Protection.Audited)
	} else {
		fmt.Fprintf(w, "protection: state=%s\n", r.Protection.State)
	}
	storeOrder := []string{"admin_audit", "policy", "protection", "status", "issuance", "intents", "audit", "admission", "availability", "clock"}
	for _, name := range storeOrder {
		s, ok := r.Stores[name]
		if !ok {
			continue
		}
		fmt.Fprintf(w, "store: %s present=%t head_seq=%d head_digest=%s checkpoint_seq=%d checkpoint_digest=%s\n",
			name, s.Present, s.HeadSeq, s.HeadDigest, s.CheckpointSeq, s.CheckpointDigest)
	}
	fmt.Fprintf(w, "pending_records: %d\n", r.PendingRecords)
	fmt.Fprintf(w, "last_lifecycle_entry: seq=%d kind=%s digest=%s prev=%s\n",
		r.LastLifecycleEntry.Seq, r.LastLifecycleEntry.Kind, r.LastLifecycleEntry.Digest, r.LastLifecycleEntry.Prev)
	fmt.Fprintf(w, "ready: %t\n", r.Ready)
	fmt.Fprintf(w, "ready_state: %s\n", r.ReadyState)
	if r.Readiness != nil {
		if r.Readiness.Source != "" {
			fmt.Fprintf(w, "readiness_source: %s\n", r.Readiness.Source)
		}
		for _, p := range r.Readiness.Predicates {
			if p.OK {
				fmt.Fprintf(w, "predicate: %s=pass\n", p.Name)
			} else {
				fmt.Fprintf(w, "predicate: %s=fail %s\n", p.Name, p.Detail)
			}
		}
	}
}
