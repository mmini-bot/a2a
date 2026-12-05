package service

// Two files under run/ carry the daemon's answer to its supervisor, and both
// are the daemon's to write: the restart marker and the record of a refused
// start.
//
// The marker exists while the unit should be running. launchd's KeepAlive
// watches this path (PathState), so the supervisor restarts a crash and leaves
// a deliberate stop alone: a stop the daemon performed removes the marker,
// whether it was asked to (exit 0) or refused its own configuration (exit 78).
// systemd needs no marker for that - Restart=on-failure plus
// RestartPreventExitStatus=78 says the same thing - but the file is written
// there too, so the two hosts are inspected the same way and a moved data
// directory does not change which supervisor restart policy applies.
//
// The refusal record is what turns "the unit is loaded and no process is
// running" into a sentence an operator can act on. It is written before the
// daemon exits 78, cleared by the next start that gets both listeners up, and
// read by `service status`.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
)

const (
	// RunMarkerName is the file launchd's KeepAlive watches. Its presence
	// means "this unit should be running".
	RunMarkerName = "keepalive"
	// ConfigRefusalName is the record of the last start that refused its
	// configuration.
	ConfigRefusalName = "config_refusal.json"
)

// RunMarkerPath is the restart marker for a data directory.
func RunMarkerPath(dataDir string) string { return filepath.Join(dataDir, "run", RunMarkerName) }

// ConfigRefusalPath is where a refused start leaves its reason.
func ConfigRefusalPath(dataDir string) string {
	return filepath.Join(dataDir, "run", ConfigRefusalName)
}

// ConfigRefusal is the record a start that exits 78 leaves behind.
type ConfigRefusal struct {
	At     string `json:"at"`
	PID    int    `json:"pid"`
	Exit   int    `json:"exit"`
	Reason string `json:"reason"`
	// Service is the service the refusal was reported to, in the words of the
	// supervisor that owns it (Windows: the SCM service name). Empty on the
	// platforms whose supervisor decides from the process exit code.
	Service string `json:"service,omitempty"`
	// Code is the service-specific exit code the supervisor was given, when
	// the supervisor takes one. It is what `service status` quotes next to the
	// reason, so an operator can match the record with what the supervisor
	// shows.
	Code int `json:"code,omitempty"`
	// Loop says what was done to stop the restart loop. On Windows the only
	// mechanism that holds is disabling the service, and the record says so;
	// on the other platforms the supervisor's own rule (launchd's marker,
	// systemd's RestartPreventExitStatus) needs no second record.
	Loop string `json:"loop,omitempty"`
}

// TouchRunMarker creates run/ and the restart marker. `service install` writes
// it before the first bootstrap so even a daemon that dies before its own
// startup reaches the marker is restarted; the daemon writes it again at every
// start that gets both listeners up.
func TouchRunMarker(dataDir string) error {
	if err := os.MkdirAll(filepath.Join(dataDir, "run"), 0o700); err != nil {
		return err
	}
	return os.WriteFile(RunMarkerPath(dataDir), []byte(""), 0o644)
}

// RemoveRunMarker says the unit should stay stopped. It is called on a
// requested stop and on a configuration refusal, never on a crash: a crash
// leaves the marker, which is what makes the supervisor start the daemon
// again.
func RemoveRunMarker(dataDir string) error {
	if err := os.Remove(RunMarkerPath(dataDir)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// WriteConfigRefusal records why a start refused its configuration.
//
// A write whose bytes landed but whose rename could not be proven durable
// (Windows has no directory sync, fsutil.ErrDirSyncUnsupported) is not a
// failure here: this file's whole purpose is to be read back, by
// `service status` and by the operator, and it is. Reporting "could not be
// recorded" about a file that reads back correctly would be the worse lie.
func WriteConfigRefusal(dataDir string, r ConfigRefusal) error {
	if err := os.MkdirAll(filepath.Join(dataDir, "run"), 0o700); err != nil {
		return err
	}
	if _, err := fsutil.WriteJSONAtomic(ConfigRefusalPath(dataDir), r, 0o644); err != nil {
		return err
	}
	return nil
}

// SetRefusalService adds how the supervisor was told about a refusal and what
// was done to stop the restart loop, keeping the reason already recorded. It
// is used by service mode after daemon.Run has written the record: the daemon
// knows why it refused, the supervisor adapter knows the service's exit code
// and what it disabled.
func SetRefusalService(dataDir, service string, code int, loop string) error {
	rec, ok := ReadConfigRefusalRecord(dataDir)
	if !ok {
		// No reason was recorded: there is nothing to attribute a code to, and
		// writing a record without one would put words in the daemon's mouth.
		return nil
	}
	rec.Service, rec.Code, rec.Loop = service, code, loop
	return WriteConfigRefusal(dataDir, rec)
}

// ReadConfigRefusalRecord returns the whole recorded refusal, or false when no
// start refused. A file that cannot be read or parsed is not a refusal.
func ReadConfigRefusalRecord(dataDir string) (ConfigRefusal, bool) {
	if dataDir == "" {
		return ConfigRefusal{}, false
	}
	var r ConfigRefusal
	if err := fsutil.ReadJSON(ConfigRefusalPath(dataDir), &r); err != nil || r.Reason == "" {
		return ConfigRefusal{}, false
	}
	return r, true
}

// ReadConfigRefusal returns the recorded reason, or "" when no start refused.
// A file that cannot be read or parsed is not a refusal: claiming one would
// put words in the daemon's mouth.
func ReadConfigRefusal(dataDir string) string {
	if dataDir == "" {
		return ""
	}
	b, err := os.ReadFile(ConfigRefusalPath(dataDir))
	if err != nil {
		return ""
	}
	var r ConfigRefusal
	if json.Unmarshal(b, &r) != nil || r.Reason == "" {
		return ""
	}
	return r.Reason
}

// ClearConfigRefusal removes the record. It belongs to the last refused start,
// so a start that succeeds (and a stop that follows one) clears it; a record
// left behind would make a healthy node look refused.
func ClearConfigRefusal(dataDir string) {
	if dataDir == "" {
		return
	}
	_ = os.Remove(ConfigRefusalPath(dataDir))
}

// RefusalNote is the sentence `service status` prints when the unit is stopped
// because its configuration was refused. One function, so the text output, the
// JSON note and the exit code's message cannot disagree.
func RefusalNote(reason string) string {
	return "stopped after configuration refusal: " + reason
}

// refusalNote is RefusalNote plus what the supervisor was told, when the
// supervisor takes a service-specific code (Windows) and the record carries
// one: the reason, the code to match against the supervisor's own report, and
// what was done to the service. On Linux and macOS the record has neither, so
// the sentence is unchanged.
func refusalNote(r ConfigRefusal) string {
	note := RefusalNote(r.Reason)
	if r.Code == 0 && r.Loop == "" {
		return note
	}
	note += " ("
	var parts []string
	if r.Code != 0 {
		parts = append(parts, fmt.Sprintf("service exit code %d", r.Code))
	}
	if r.Loop != "" {
		parts = append(parts, r.Loop)
	}
	return note + strings.Join(parts, "; ") + ")"
}

// refusedAt returns the recorded time, for the operator's benefit when the
// reason is quoted; it is empty when nothing was recorded.
func refusedAt(dataDir string) string {
	if dataDir == "" {
		return ""
	}
	b, err := os.ReadFile(ConfigRefusalPath(dataDir))
	if err != nil {
		return ""
	}
	var r ConfigRefusal
	if json.Unmarshal(b, &r) != nil {
		return ""
	}
	if _, err := time.Parse(time.RFC3339, r.At); err != nil {
		return ""
	}
	return r.At
}
