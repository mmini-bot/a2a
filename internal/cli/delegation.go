package cli

// a2a delegation show <message-id>: print the chain a message's data moved
// under (SPEC 7). Without this command only someone who writes code can read
// the records, which in practice means nobody reads them.
//
// The message names the record in its signed envelope (envelope.delegation).
// Every hop is verified before anything is printed: a chain with a missing or
// bad link is named and refused, never printed in part. The daemon holds the
// records, so the daemon answers (opview.Chain over GET
// /local/v1/delegation/<id>); a refusal is an answer and is not overridden by a
// direct read.

import (
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/mmini-bot/a2a/internal/delegation"
	"github.com/mmini-bot/a2a/internal/opview"
)

func runDelegation(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a delegation show <message-id> | ledger [--json]")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "show":
		return runDelegationShow(rest, stdout, stderr)
	case "ledger":
		return runDelegationLedger(rest, stdout, stderr)
	default:
		return usageErr("unknown delegation subcommand %q (only: show, ledger)", sub)
	}
}

// runDelegationLedger reports the journal order and committed document hashes.
// Damage is a finding and exits non-zero.
func runDelegationLedger(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("delegation ledger", stderr)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	var rep delegation.JournalReport
	found, why, err := daemonFirst(*dd, &rep, "/local/v1/delegation/ledger", 0)
	if err != nil {
		return err
	}
	if !found {
		r, derr := delegation.InspectJournal(filepath.Join(*dd, "state", "delegation"))
		if derr != nil {
			return directReadFailure(*dd, why, derr)
		}
		rep = *r
		directReadNote(stderr, *dd, why)
	}
	if *js {
		if err := printJSON(stdout, rep); err != nil {
			return err
		}
	} else {
		fmt.Fprintln(stdout, rep.Sentence())
		if len(rep.Missing)+len(rep.Unreadable)+len(rep.Mismatched) > 0 {
			fmt.Fprintf(stdout, "Committed documents: %d missing, %d unreadable, %d with a hash mismatch\n",
				len(rep.Missing), len(rep.Unreadable), len(rep.Mismatched))
		}
		tw := tabwriter.NewWriter(stdout, 2, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ENTRY	KIND	DOCUMENT	ROSTER	AT")
		for _, e := range rep.Sequence {
			fmt.Fprintf(tw, "%d	%s	%s	%s	%s\n", e.Seq, e.Kind, e.ID, orDash(strconv.FormatUint(e.RosterSeq, 10)), e.At)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	if !rep.Intact {
		return withCode(ExitError, fmt.Errorf("%s", rep.Problem))
	}
	return nil
}

func runDelegationShow(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("delegation show", stderr)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("usage: a2a delegation show <message-id>")
	}
	var v opview.ChainView
	found, why, err := daemonFirst(*dd, &v, "/local/v1/delegation/"+url.PathEscape(pos[0]), 0)
	if err != nil {
		return err
	}
	if !found {
		if v, err = opview.Chain(*dd, pos[0]); err != nil {
			return directReadFailure(*dd, why, err)
		}
		directReadNote(stderr, *dd, why)
	}
	if *js {
		return printJSON(stdout, v)
	}
	return printChain(stdout, v)
}

// directReadFailure keeps a refusal a refusal: "no such message" and "the chain
// is not whole" are answers the command exists to give, and wrapping them in
// "this account cannot read ..." would hide them.
func directReadFailure(dataDir, why string, err error) error {
	if refusal(err) {
		return err
	}
	return unreadable(dataDir, why, err)
}

func printChain(stdout io.Writer, v opview.ChainView) error {
	fmt.Fprintf(stdout, "message %s (%s, peer %s) moved under delegation record %s\n", v.MsgID, v.Side, v.Peer, v.Record)
	fmt.Fprintf(stdout, "verified against roster seq %d (the roster the grant was issued under)\n", v.RosterSeq)
	fmt.Fprintf(stdout, "requester: %s\n", v.Requester)
	hops := []string{v.Requester}
	for _, s := range v.Steps {
		hops = append(hops, s.Worker)
	}
	fmt.Fprintf(stdout, "chain: %s\n", strings.Join(hops, " -> "))
	fmt.Fprintf(stdout, "grant %s: keeper=%s purpose=%q dataset=%q expires=%s redelegate=%v allow=%s\n",
		v.Grant.ID, v.Grant.Keeper, v.Grant.Purpose, v.Grant.Dataset, v.Grant.ExpiresAt, v.Grant.Redelegate, strings.Join(v.Grant.Allow, ","))
	tw := tabwriter.NewWriter(stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "HOP\tFROM\tTO\tRECORD\tSLICE\tPERSIST")
	for i, s := range v.Steps {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%v\n", i+1, s.Delegator, s.Worker, s.Record, opview.SliceText(s.Slice), s.Persist)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "worker: %s\n", v.Worker)
	allowed := "no (the slice may not be kept after the work)"
	if v.Persist {
		allowed = "YES (the last hop allows the worker to keep the slice)"
	}
	fmt.Fprintf(stdout, "slice may persist: %s\n", allowed)
	return nil
}
