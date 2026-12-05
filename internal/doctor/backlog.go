package doctor

// `inbox_backlog`: three messages have sat unacknowledged since 03:38 and
// nothing says so. The store index compares the index with the rows, and
// `peers` is about transport; neither is about whether anyone read anything.
//
// The check is a warning, never a failure (batch twenty-four, item B). Doctor's
// exit code is the deployment gate, and a queue older than the threshold is a
// fact about the workload, not a broken deployment: a legal overnight queue
// must not turn a healthy node into a failed install.

import (
	"fmt"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/opview"
	"github.com/mmini-bot/a2a/internal/store"
)

func checkInboxBacklog(rep *Report, dataDir string, cfg *config.Config) {
	const name = "inbox_backlog"
	threshold, note := opview.Threshold(cfg)
	st, err := store.ReadOnly(dataDir)
	if err != nil {
		// store_index already fails on an unreadable store; a second failure
		// for the same cause adds nothing and closes the gate twice.
		rep.add(name, Unknown, "the inbox could not be read: %v", err)
		return
	}
	b := opview.Compute(st.ListIn(nil), threshold, time.Now())
	if b.Count == 0 {
		detail := fmt.Sprintf("no unacknowledged message is older than %s (%d unacknowledged, oldest %s)",
			opview.FormatAge(threshold), b.Unacknowledged, opview.FormatAge(time.Duration(b.OldestAgeS)*time.Second))
		if b.Unacknowledged == 0 {
			detail = fmt.Sprintf("no unacknowledged message (threshold %s)", opview.FormatAge(threshold))
		}
		if note != "" {
			detail += "; " + note
		}
		rep.add(name, Pass, "%s", detail)
		return
	}
	detail := fmt.Sprintf("%d unacknowledged message(s) older than %s; oldest %s from %s readable since %s (%s old)",
		b.Count, opview.FormatAge(threshold), b.OldestID, b.OldestFrom, b.OldestReadableAt,
		opview.FormatAge(time.Duration(b.OldestAgeS)*time.Second))
	if note != "" {
		detail += "; " + note
	}
	rep.add(name, Warn, "%s", detail)
}
