package service

// Which node does a command mean?
//
// `a2a doctor` with no --data-dir used to answer from the OS default path. On a
// node installed anywhere else that is an empty directory, and the report
// described it in the voice of a broken node: "no successful start is
// recorded", "no roster is installed". An operator at three in the morning
// reads that as "the node is not running" when nothing is wrong at all.
//
// So a command that was given no --data-dir resolves the instance in this
// order (batch twenty-four, item A):
//
//  1. the live daemon's own record - run/data_dir, written at startup beside
//     run/api.addr, and only believed while something answers on that address;
//  2. the static registration `service install` writes beside the unit
//     (service.json);
//  3. the unit's own arguments;
//  4. the OS default path.
//
// A live process beats a static registration: a record is what a daemon says
// about itself, a registration is what somebody once intended.

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/fsutil"
)

// Sources, as Resolve reports them.
const (
	SourceLive      = "live"
	SourceInstalled = "installed"
	SourceDefault   = "default"
	SourceNone      = "none"
)

// NoInstance is the one line a command prints when nothing is installed and
// the default directory is not a node either.
const NoInstance = "no installed instance found"

// liveDialTimeout bounds the "is something answering there" probe. A loopback
// connect either succeeds at once or the daemon is not there.
const liveDialTimeout = 250 * time.Millisecond

// Instance is the node a command resolved, and how it knows.
type Instance struct {
	Dir    string
	Source string
	// Note is the one line the command prints when the answer came from a
	// record rather than from the default path. Empty for the default path,
	// which needs no explanation.
	Note string
	// Warnings are the records that looked like an answer and were not: a run
	// record whose process is gone, so the answer came from further down the
	// order. Each is one line naming what was stale (batch twenty-five).
	Warnings []string
}

// Record is the static registration `service install` writes beside the unit:
// where the unit is, which data directory it was installed for, and whether it
// is the user or the system unit.
type Record struct {
	Unit        string `json:"unit"`
	DataDir     string `json:"data_dir"`
	Binary      string `json:"binary,omitempty"`
	InstalledAt string `json:"installed_at"`
	Scope       string `json:"scope"`
}

// RecordPath is where the registration for a unit lives: beside the unit, so
// removing the unit and removing what says what it was for are the same
// directory.
func RecordPath(unitPath string) string { return unitPath + ".json" }

// WriteRecord writes the registration for one installed unit.
func WriteRecord(p Plan, unitPath, dataDir string, at time.Time) error {
	scope := "user"
	if p.System {
		scope = "system"
	}
	if _, err := fsutil.WriteJSONAtomic(RecordPath(unitPath), Record{
		Unit:        unitPath,
		DataDir:     dataDir,
		Binary:      p.Binary,
		InstalledAt: at.UTC().Format(time.RFC3339),
		Scope:       scope,
	}, 0o644); err != nil {
		return err
	}
	return nil
}

// RemoveRecord deletes the registration beside a unit. A missing record is not
// an error: units installed before this record existed do not have one.
func RemoveRecord(unitPath string) error {
	err := os.Remove(RecordPath(unitPath))
	if err != nil && os.IsNotExist(err) {
		return nil
	}
	return err
}

// ReadRecord reads the registration beside a unit. A record that names no
// absolute data directory is not evidence of anything and is reported absent.
func ReadRecord(unitPath string) (Record, bool) {
	var r Record
	if err := fsutil.ReadJSON(RecordPath(unitPath), &r); err != nil {
		return Record{}, false
	}
	if r.DataDir == "" || !filepath.IsAbs(r.DataDir) {
		return Record{}, false
	}
	return r, true
}

// RecordedDataDir reads the record a daemon leaves at startup: the data
// directory it is using. It is the daemon's own word about itself, and it is
// not on its own evidence that the daemon is still alive - see LiveDataDir.
func RecordedDataDir(dir string) (string, bool) {
	b, err := os.ReadFile(filepath.Join(dir, "run", "data_dir"))
	if err != nil {
		return "", false
	}
	rec := strings.TrimSpace(string(b))
	if rec == "" || !filepath.IsAbs(rec) {
		return "", false
	}
	return rec, true
}

// LiveDataDir reads the record a running daemon leaves at startup, believed
// only while all three facts hold: the pid exists, it is the process the
// record names, and something answers on the loopback address. A crashed
// daemon leaves the records behind, so a file - or a listening port somebody
// else opened - is not enough on its own (batch twenty-five; see InspectRun).
func LiveDataDir(dir string) (string, bool) {
	st := InspectRun(dir)
	if !st.Live {
		return "", false
	}
	return st.Record.DataDir, true
}

// Resolve answers which node this plan's commands mean when none was named.
func Resolve(p Plan) Instance {
	registered := p.registeredDirs()
	def := p.defaultDataDir()
	var warnings []string
	// A record that is not live falls through to the next source, and it says
	// so: a person reading the warning learns that a daemon crashed, not that
	// the node is healthy.
	probe := func(dir string) (string, bool) {
		st := InspectRun(dir)
		if w := st.Warning(); w != "" {
			warnings = append(warnings, w)
		}
		if !st.Live {
			return "", false
		}
		return st.Record.DataDir, true
	}

	// A live process beats every static registration, including the one the
	// default path would suggest.
	for _, dir := range registered {
		if rec, ok := probe(dir); ok {
			return Instance{Dir: rec, Source: SourceLive, Note: "using the running instance at " + rec, Warnings: warnings}
		}
	}
	if def != "" {
		if rec, ok := probe(def); ok {
			return Instance{Dir: rec, Source: SourceLive, Note: "using the running instance at " + rec, Warnings: warnings}
		}
	}
	if def == "" {
		// No OS default path for this build: nothing to fall back to, and an
		// empty path would be a relative one.
		if len(registered) > 0 {
			return Instance{Dir: registered[0], Source: SourceInstalled,
				Note: "using the installed instance at " + registered[0], Warnings: warnings}
		}
		return Instance{Source: SourceNone, Note: NoInstance, Warnings: warnings}
	}
	if len(registered) > 0 {
		return Instance{Dir: registered[0], Source: SourceInstalled,
			Note: "using the installed instance at " + registered[0], Warnings: warnings}
	}
	if _, err := os.Stat(filepath.Join(def, "config.json")); err == nil {
		return Instance{Dir: def, Source: SourceDefault, Warnings: warnings}
	}
	return Instance{Dir: def, Source: SourceNone, Note: NoInstance, Warnings: warnings}
}

// defaultDataDir is the OS default path for this plan, which a test stages
// like every other absolute path the package writes.
func (p Plan) defaultDataDir() string {
	if p.DefaultDataDir != "" {
		return p.DefaultDataDir
	}
	return config.DefaultDataDir(p.os())
}

// registeredDirs is every data directory the static records name, in the order
// resolution prefers them: the registration `service install` wrote first, the
// unit's own arguments after it.
func (p Plan) registeredDirs() []string {
	var out []string
	seen := map[string]bool{}
	add := func(dir string) {
		if dir == "" || !filepath.IsAbs(dir) {
			return
		}
		clean := filepath.Clean(dir)
		if seen[clean] {
			return
		}
		seen[clean] = true
		out = append(out, clean)
	}
	for _, c := range p.unitCandidates() {
		if rec, ok := ReadRecord(c.Path); ok {
			add(rec.DataDir)
		}
	}
	for _, c := range p.unitCandidates() {
		if b, err := os.ReadFile(c.Path); err == nil {
			if spec, err := parseUnitText(p.os(), string(b)); err == nil {
				add(spec.DataDir)
			}
		}
	}
	return out
}
