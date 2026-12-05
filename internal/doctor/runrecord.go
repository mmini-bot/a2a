package doctor

// The explanation, not a second alarm (batch twenty-five).
//
// A daemon that crashed is already visible elsewhere in this report: the binary
// version it recorded, the endpoints it stopped answering, the inbox it stopped
// taking. What an operator cannot see is why a command that was given no
// --data-dir suddenly describes the installed registration instead of the
// running daemon it was using a minute ago. That is what this row says: which
// run record was stale, whose pid it named, when that process started, and
// where it pointed.
//
// It never fails. Doctor's exit code is the deployment gate, and a record left
// by a crash is a fact about the past; the crash itself is somebody else's row.

import "github.com/mmini-bot/a2a/internal/service"

func checkRunRecord(rep *Report, dataDir string) {
	const name = "stale_run_record"
	st := service.InspectRun(dataDir)
	// A record the daemon could not write is not the same as no record: the
	// pass below would tell the operator "no daemon claims this data
	// directory" while a daemon is serving it. Say what is actually known
	// (batch twenty-eight). This is still not a gate failure: the record's
	// absence is a paperwork problem, and the node's other rows report the
	// node.
	if !st.Live {
		if e, ok := service.RunRecordUnavailable(dataDir); ok {
			rep.add(name, Unknown, "the run record is unavailable: pid %d could not write %s at %s (%s); a command without --data-dir cannot find this daemon from it",
				e.PID, e.Path, e.At, e.Error)
			return
		}
	}
	switch {
	case !st.Present:
		rep.add(name, Pass, "no run record in %s, so no daemon claims this data directory", dataDir)
	case st.Live:
		rec := st.Record
		rep.add(name, Pass, "the run record is live: pid %d started %s at %s, local API %s",
			rec.PID, rec.Started, rec.DataDir, rec.APIAddr)
	default:
		rep.add(name, Warn, "%s", st.Warning())
	}
}
