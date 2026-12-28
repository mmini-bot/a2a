// Package cli dispatches a2a subcommands. Each subcommand maps to the SPEC
// section it implements.
package cli

import (
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"sort"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/daemon"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/notimpl"
)

// Exit codes. 0-7 follow DESIGN-v2 2.3; 8 is the policy refusal ARCH-342 adds
// (SPEC 9: both L3 codes); 10 is "not built yet"; 78 is the service contract's
// "configuration error, do not restart" (SPEC 9).
const (
	ExitOK            = 0
	ExitError         = 1
	ExitUsage         = 2
	ExitUnroutable    = 3
	ExitUnknownPeer   = 4
	ExitDiskLow       = 5
	ExitNoDaemon      = 6
	ExitRejected      = 7
	ExitPolicyRefused = 8
	// ExitProtectedPending: `a2a protected check --offline` found pending work
	// (recovery_pending, admin_pending or expected_before_start).
	ExitProtectedPending = 9
	ExitNotImplemented   = 10
	// ExitProtectedInconsistent: `a2a protected check --offline` found a
	// storage integrity failure, rollback or cross-check failure.
	ExitProtectedInconsistent = 11
	ExitConfig                = 78
)

// Version is set at build time with -ldflags.
var Version = "0.1.0-slice1"

// Commit is set at build time with
//
//	-ldflags "-X github.com/mmini-bot/a2a/internal/cli.Commit=<sha>"
//
// When it is empty the build information is consulted instead: a binary built
// inside a Git checkout carries the VCS revision, and a binary built from a
// release tarball carries nothing, which is reported as "unknown" rather than
// guessed. Provenance is a deployment requirement (D3), so the version output
// states the commit and whether the tree was dirty, never just the version.
var Commit = ""

// buildCommit returns the commit the binary was built from and whether the
// source tree had uncommitted changes. Both empty and unknown are honest.
func buildCommit() (commit string, dirty bool, known bool) {
	if Commit != "" {
		return Commit, false, true
	}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "", false, false
	}
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			commit = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	return commit, dirty, commit != ""
}

// Command is one subcommand.
type Command struct {
	Name    string
	Spec    string // SPEC section the command serves
	Summary string
	Run     func(args []string, stdout, stderr io.Writer) error
}

// Commands is the slice-1 subcommand table.
var Commands = []Command{
	{"init", "1", "create node keys and data directory", runInit},
	{"daemon", "9", "run the resident service (foreground)", runDaemon},
	{"send", "4,5", "queue a message for a peer", runSend},
	{"inbox", "5", "list messages available to this host's agents", runInbox},
	{"ack", "5", "mark a message taken; sends a processed receipt", runAck},
	{"complete", "5", "record an outcome; sends an outcome receipt", runComplete},
	{"credential", "15", "issue | revoke | check | list | verify-inventory (offline)", runCredential},
	{"status", "5", "delivery state of sent messages", runStatus},
	{"whoami", "3", "the principal this bearer names", runWhoami},
	{"peers", "4", "roster view with pair mode and liveness", runPeers},
	{"reach", "4", "can I reach peer X now, and how old is the evidence", runReach},
	{"fleet", "3,4", "this node's row of the fleet matrix: modes, liveness, roster seqs", runFleet},
	{"blob", "6", "put/get a blob, or gc unreferenced blobs", runBlob},
	{"keys", "5", "retained: encryption keys still usable, and when they expire", runKeys},
	{"agent", "3", "keygen --agent <id> | list: the per-agent signing keys on this host | token --scope <principal>: mint a bearer", runAgent},
	{"delegation", "7", "show <message-id>: the chain a message's data moved under", runDelegation},
	{"access", "7", "request --to <node> --dataset <d> --purpose <p>: ask a holder for a dataset (slice 2)", runAccess},
	{"approve", "7", "approve <request_id> --decision grant|refuse: a human answers an escalation (slice 2)", runApprove},
	{"protected", "4.1", "offline protected delegation tooling: keygen, policy candidate|sign|verify, rule scope-digest, init", runProtected},
	{"roster", "2", "keygen | sign | install | rebaseline | show | verify", runRoster},
	{"audit", "5", "verify | trace | export", runAudit},
	{"health", "3", "exit non-zero if no peer has observed this host recently", runHealth},
	{"cleanup", "5", "run one queue cleanup pass now (operator)", runCleanup},
	{"relay", "12", "status | drain | resume | retire: optional hub mailbox control", runRelay},
	{"stop", "9", "ask the running daemon to perform its orderly stop", runStop},
	{"doctor", "9", "read-only health and configuration checks; non-zero exit on any failure", runDoctor},
	{"selftest", "2", "run the roster ceremony end to end on loopback, one verdict per step", runSelftest},
	{"mcp", "B2", "stdio MCP server for MCP clients", runMcp},
	{"service", "9", "install | uninstall | status of the per-OS service unit", runService},
	{"version", "-", "print version", runVersion},
	{"help", "-", "list subcommands", nil},
}

func runVersion(args []string, stdout, stderr io.Writer) error {
	commit, dirty, known := buildCommit()
	switch {
	case !known:
		fmt.Fprintln(stdout, "a2a", Version, "commit unknown")
	case dirty:
		fmt.Fprintln(stdout, "a2a", Version, "commit", commit, "dirty")
	default:
		fmt.Fprintln(stdout, "a2a", Version, "commit", commit)
	}
	return nil
}

// Lookup returns the command with the given name.
func Lookup(name string) (Command, bool) {
	for _, c := range Commands {
		if c.Name == name {
			return c, true
		}
	}
	return Command{}, false
}

// Names returns all subcommand names, sorted.
func Names() []string {
	n := make([]string, 0, len(Commands))
	for _, c := range Commands {
		n = append(n, c.Name)
	}
	sort.Strings(n)
	return n
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: a2a <command> [args]   (most commands take --data-dir, default $A2A_DATA_DIR or the OS path)")
	for _, c := range Commands {
		fmt.Fprintf(w, "  %-9s %s (SPEC %s)\n", c.Name, c.Summary, c.Spec)
	}
}

// exitError carries an explicit exit code.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

func withCode(code int, err error) error { return &exitError{code: code, err: err} }

// errPrinted is carried by a command that has already said what there was to
// say in its own words; Run must not prefix the same sentence with
// "a2a <command>: " and print it twice.
var errPrinted = errors.New("already reported")

func usageErr(format string, a ...any) error { return withCode(ExitUsage, fmt.Errorf(format, a...)) }

// codeFor maps an error to the process exit code.
func codeFor(err error) int {
	var ee *exitError
	var le *localapi.Error
	switch {
	case errors.As(err, &ee):
		return ee.code
	case errors.Is(err, notimpl.ErrNotImplemented):
		return ExitNotImplemented
	case daemon.IsConfigRefusal(err), errors.Is(err, config.ErrDataDirLost):
		return ExitConfig
	case errors.Is(err, localapi.ErrNoDaemon):
		return ExitNoDaemon
	case errors.As(err, &le):
		switch le.Code {
		case localapi.CodeUnroutable, localapi.CodeNoCurrentPath:
			return ExitUnroutable
		case localapi.CodeUnknownPeer:
			return ExitUnknownPeer
		case localapi.CodeDiskLow:
			return ExitDiskLow
		case localapi.CodeBadRequest:
			return ExitUsage
		case localapi.CodeAgentScope:
			return ExitUsage
		case localapi.CodeL3PayloadForbidden, localapi.CodeL3ReceiverUnverified:
			// Both L3 refusals are one policy answer (SPEC 9). There is no
			// "else exit 1" branch: an adapter that branches on the number
			// must not have to read stderr to tell policy from a fault.
			return ExitPolicyRefused
		}
	}
	return ExitError
}

// Run executes a2a with the given arguments and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return ExitUsage
	}
	if args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		usage(stdout)
		return ExitOK
	}
	c, ok := Lookup(args[0])
	if !ok {
		fmt.Fprintf(stderr, "a2a: unknown command %q\n", args[0])
		usage(stderr)
		return ExitUsage
	}
	if err := c.Run(args[1:], stdout, stderr); err != nil {
		if !errors.Is(err, errPrinted) {
			fmt.Fprintf(stderr, "a2a %s: %v\n", c.Name, err)
		}
		return codeFor(err)
	}
	return ExitOK
}
