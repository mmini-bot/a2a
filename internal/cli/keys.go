package cli

// a2a keys retained: the operator's view of the encryption keys this node can
// still decrypt with (SPEC 5). The 30-day retention rule is only a rule an
// operator can act on if the remaining time is visible without reading the
// store: this command prints every usable key, when each stops being usable,
// and names any queued ciphertext that is riding on a key with fewer than
// seven days of life left.
//
// The daemon holds the key history, so the daemon answers (opview.Keys over
// GET /local/v1/keys). The files are a fallback for a node whose daemon is
// genuinely not there, and only for that: a successful API answer ends the
// command, and the note says when the files were read instead and why
// (batch twenty-six, item 2).

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/mmini-bot/a2a/internal/opview"
)

// ShortKeyLife is the warning line for queued ciphertext: a key this close to
// its retention end is one rotation away from making the queue permanently
// unreadable, and the operator still has time to do something about it.
const ShortKeyLife = opview.ShortKeyLife

func runKeys(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a keys retained")
	}
	sub, args := args[0], args[1:]
	if sub != "retained" {
		return usageErr("unknown keys subcommand %q (only: retained)", sub)
	}
	fs, dd, js := newFlags("keys retained", stderr)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	var rep opview.KeysReport
	// One question, one source. The daemon answers first and a successful
	// answer ends the command; anything the daemon said - the data, a refusal,
	// or "I do not serve this endpoint" - is the answer, and the files are not
	// consulted behind its back (batch twenty-six, item 2).
	found, why, err := daemonFirst(*dd, &rep, "/local/v1/keys", 0)
	if err != nil {
		return err
	}
	if !found {
		// Only a genuinely absent daemon reaches this: no record, no socket,
		// connection refused. The note names the source and the reason.
		if rep, err = opview.Keys(*dd); err != nil {
			return unreadable(*dd, why, err)
		}
		directReadNote(stderr, *dd, why)
	}
	if *js {
		return printJSON(stdout, rep)
	}
	return printKeys(stdout, rep)
}

func printKeys(w io.Writer, rep opview.KeysReport) error {
	fmt.Fprintf(w, "CURRENT %s (the key in use; no expiry)\n", rep.Current)
	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "KEY_ID\tSTATE\tRETIRED_AT\tEXPIRES_AT\tDAYS_LEFT\tUSABLE")
	var retained int
	for _, k := range rep.Keys {
		if k.State != "current" {
			retained++
		}
		days := "-"
		if k.DaysLeft != nil {
			days = fmt.Sprintf("%.1f", *k.DaysLeft)
		}
		usable := "yes"
		if !k.Usable {
			usable = "NO (" + k.Problem + ")"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", k.KeyID, k.State, orDash(k.RetiredAt), orDash(k.ExpiresAt), days, usable)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(w, "%d retained key(s)\n", retained)

	if len(rep.Queued) > 0 {
		fmt.Fprintln(w, "QUEUED CIPHERTEXT STILL WAITING ON A RETAINED KEY")
		tw = tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "MSG_ID	SIDE	PEER	STATE	KEY_ID	EXPIRES_AT	DAYS_LEFT	PROBLEM")
		for _, q := range rep.Queued {
			days := "-"
			if q.ExpiresAt != "" {
				days = fmt.Sprintf("%.1f", q.DaysLeft)
			}
			keyID := q.KeyID
			if keyID == "" {
				keyID = "-"
			}
			fmt.Fprintf(tw, "%s	%s	%s	%s	%s	%s	%s	%s\n", q.MsgID, q.Side, q.Peer, q.State,
				keyID, orDash(q.ExpiresAt), days, orDash(q.Problem))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	for _, q := range rep.Queued {
		if q.Problem != "" {
			fmt.Fprintf(w, "FLAG %s (%s, peer %s) NEEDS ATTENTION: %s\n", q.MsgID, q.Side, q.Peer, q.Problem)
			continue
		}
		if !q.Short {
			continue
		}
		fmt.Fprintf(w, "FLAG %s (%s, peer %s) is sealed to %s, which has %.1f day(s) of life left (LESS THAN 7 DAYS)\n", q.MsgID, q.Side, q.Peer, q.KeyID, q.DaysLeft)
	}
	if rep.NeedsAttention > 0 {
		fmt.Fprintf(w, "%d queued ciphertext row(s) cannot be read here and need attention\n", rep.NeedsAttention)
	}
	if rep.ShortLived == 0 && rep.NeedsAttention == 0 {
		fmt.Fprintln(w, "no queued ciphertext is on a key with LESS THAN 7 DAYS of life left")
	}
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
