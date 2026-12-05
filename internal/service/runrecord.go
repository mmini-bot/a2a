package service

// Which process wrote this record, and is it still the one that did?
//
// Batch twenty-four made a command that was given no --data-dir believe the
// record a daemon leaves at startup, requiring only that something answer on
// the loopback address beside it. A record outlives its process whenever the
// exit was not clean - SIGKILL after the kernel's OOM killer, a power cut, a
// panic - and the command then said, with confidence, "using the running
// instance at /srv/a2a" about a directory with no daemon in it. That is the
// same fault the roster gate and the doctor gate were fixed for: a fact
// reported that was never established.
//
// So a run record is evidence only while the run is alive (batch twenty-five).
// Three facts are checked and all three are required:
//
//  1. the pid in the record exists;
//  2. that pid is still the process the record names - it started at the time
//     the record says, so a recycled pid does not pass;
//  3. the local API address in the record accepts a connection.
//
// Anything else is "not live", and the reason names which of the three failed,
// with the pid, its recorded start time and the directory it pointed at, so
// "this node crashed three hours ago" can be read off one line.
//
// The authoritative file is run/instance.json. run/data_dir stays as a plain
// mirror for scripts written against the earlier release; it carries no
// process identity and is not evidence of anything.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

// RunRecord is what a running daemon says about itself: the process, when it
// started, the directory it is serving and the local API address it answers
// on. Written atomically at start-up, removed on a clean exit, and rewritten
// by every start, so a restart cannot leave an older record behind.
type RunRecord struct {
	PID     int    `json:"pid"`
	Started string `json:"started"` // the process start time, RFC 3339 UTC
	DataDir string `json:"data_dir"`
	Binary  string `json:"binary,omitempty"`
	APIAddr string `json:"api_addr"`
	// Written is when the record itself was written, RFC 3339 UTC. It is not
	// used to decide whether the run is alive - the process start time is -
	// but it says how old the file is when the process it names is gone.
	Written string `json:"written_at,omitempty"`
}

// RunRecordPath is the record's file inside a data directory.
func RunRecordPath(dir string) string { return filepath.Join(dir, "run", "instance.json") }

// WriteRunRecord replaces the record atomically: a reader sees the old one or
// the new one, never a half-written file.
//
// A write whose bytes landed but whose rename could not be proven durable is
// not reported as a failure: Windows has no directory sync (batch thirty's
// item 6), the file is there and a reader finds it, and claiming "the record
// could not be written" about it would make every Windows node report
// run_record_unavailable forever.
func WriteRunRecord(dir string, rec RunRecord) error {
	if _, err := fsutil.WriteJSONAtomic(RunRecordPath(dir), rec, 0o644); err != nil {
		return err
	}
	return nil
}

// A run record that could not be written is not the same as no daemon having
// run: from the outside the two look identical, and "no run record in this
// data directory" about a daemon that is serving is a lie of omission. So the
// daemon leaves one note, and doctor reads it (batch twenty-eight).
//
// The note lives under state/, not run/: the usual reason the record did not
// land is that run/ is not writable, and a note written beside the failure
// would fail the same way. It is removed by the next record that is written,
// and by a clean stop.

// RunRecordError is the note a daemon leaves when its run record could not be
// written: which path failed, how, when, and which process was serving.
type RunRecordError struct {
	At    string `json:"at"`
	PID   int    `json:"pid"`
	Path  string `json:"path"`
	Error string `json:"error"`
}

// RunRecordErrorPath is where that note lives inside a data directory.
func RunRecordErrorPath(dir string) string {
	return filepath.Join(dir, "state", "run_record_error.json")
}

// WriteRunRecordError records a run record that could not be written.
func WriteRunRecordError(dir string, e RunRecordError) error {
	if _, err := fsutil.WriteJSONAtomic(RunRecordErrorPath(dir), e, 0o644); err != nil {
		return err
	}
	return nil
}

// ClearRunRecordError removes the note after a record is written. A note that
// is not there is not an error.
func ClearRunRecordError(dir string) error {
	err := os.Remove(RunRecordErrorPath(dir))
	if err != nil && os.IsNotExist(err) {
		return nil
	}
	return err
}

// RunRecordUnavailable reports the note a daemon left when it could not write
// its record. It says "the record is not evidence" - not "there is no daemon",
// which is what the absence alone would say.
func RunRecordUnavailable(dir string) (RunRecordError, bool) {
	var e RunRecordError
	if err := fsutil.ReadJSON(RunRecordErrorPath(dir), &e); err != nil {
		return RunRecordError{}, false
	}
	if e.Path == "" || e.Error == "" {
		return RunRecordError{}, false
	}
	return e, true
}

// ErrNoSuchProcess says the pid named by a record does not exist. It is kept
// distinct from "the process cannot be read" (another account's entry under
// hidepid, a platform that cannot answer): both mean "not live", but only the
// first is evidence that the process has gone.
var ErrNoSuchProcess = errors.New("no such process")

// readRunRecord reads the record. A file that is not there is reported as
// os.IsNotExist; a file that is there and is not a record is an error, because
// an unreadable record is also not evidence.
func readRunRecord(dir string) (RunRecord, error) {
	var rec RunRecord
	b, err := os.ReadFile(RunRecordPath(dir))
	if err != nil {
		return RunRecord{}, err
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		return RunRecord{}, fmt.Errorf("%s is not a run record: %v", RunRecordPath(dir), err)
	}
	return rec, nil
}

// RunState is what the run record in one data directory is evidence of.
type RunState struct {
	// Present says a record of some kind is there. It is not the same as
	// live, and treating it as such is the fault this batch exists for.
	Present bool
	// Dir is the data directory the record was looked for in.
	Dir    string
	Record RunRecord
	Live   bool
	// Why is one sentence naming what the record is not evidence of. Empty
	// when the record is live.
	Why string
}

// Warning is the one line a command prints when it is not using this record.
// Empty when there is nothing to say: no record, or a live one.
func (s RunState) Warning() string {
	if !s.Present || s.Live {
		return ""
	}
	if s.Record.PID > 0 || s.Record.Started != "" {
		return fmt.Sprintf("stale run record from pid %d started %s at %s; %s",
			s.Record.PID, orPath(s.Record.Started, "an unrecorded time"), orPath(s.Record.DataDir, s.Dir), s.Why)
	}
	return fmt.Sprintf("run record at %s is not evidence of a running daemon: %s", orPath(s.Record.DataDir, s.Dir), s.Why)
}

func orPath(v, whenEmpty string) string {
	if v == "" {
		return whenEmpty
	}
	return v
}

// problem names what the record itself is missing, before any process is
// asked: a record without a pid or a start time cannot be checked, and saying
// "live" about it would be a guess.
func (r RunRecord) problem() string {
	switch {
	case r.PID <= 0:
		return "the record names no pid"
	case r.Started == "":
		return "the record names no process start time"
	case r.DataDir == "" || !filepath.IsAbs(r.DataDir):
		return "the record names no absolute data directory"
	case r.APIAddr == "":
		return "the record names no local API address"
	}
	if _, err := time.Parse(time.RFC3339, r.Started); err != nil {
		return fmt.Sprintf("the record's start time %q is not RFC 3339", r.Started)
	}
	return ""
}

// InspectRun decides whether the record in dir is evidence of a live daemon,
// and says why not when it is not.
func InspectRun(dir string) RunState {
	rec, err := readRunRecord(dir)
	if err != nil {
		if os.IsNotExist(err) {
			// An older build wrote run/data_dir and nothing else. The path is
			// still there; the process that wrote it cannot be identified, so
			// the record is not evidence of a running daemon.
			if p, ok := RecordedDataDir(dir); ok {
				return RunState{Present: true, Dir: dir, Record: RunRecord{DataDir: p},
					Why: "the record was written by a build that kept no process identity, so its pid and start time cannot be checked"}
			}
			return RunState{Dir: dir}
		}
		return RunState{Present: true, Dir: dir, Why: err.Error()}
	}
	if why := rec.problem(); why != "" {
		return RunState{Present: true, Dir: dir, Record: rec, Why: why}
	}
	started, _ := time.Parse(time.RFC3339, rec.Started) // problem() parsed it
	actual, err := ProcessStart(rec.PID)
	switch {
	case errors.Is(err, ErrNoSuchProcess):
		return RunState{Present: true, Dir: dir, Record: rec, Why: "no such process"}
	case err != nil:
		return RunState{Present: true, Dir: dir, Record: rec, Why: err.Error()}
	case !sameInstant(actual, started):
		return RunState{Present: true, Dir: dir, Record: rec,
			Why: fmt.Sprintf("pid %d now belongs to a process started %s, not this one (the pid was reused)",
				rec.PID, actual.UTC().Format(time.RFC3339))}
	}
	conn, err := net.DialTimeout("tcp", rec.APIAddr, liveDialTimeout)
	if err != nil {
		return RunState{Present: true, Dir: dir, Record: rec, Why: "nothing answers on " + rec.APIAddr}
	}
	conn.Close()
	return RunState{Present: true, Dir: dir, Record: rec, Live: true}
}

// sameInstant compares at the resolution the record carries: RFC 3339 to the
// second. A start time that differs by a second is a different process.
func sameInstant(a, b time.Time) bool {
	return a.Truncate(time.Second).Equal(b.Truncate(time.Second))
}
