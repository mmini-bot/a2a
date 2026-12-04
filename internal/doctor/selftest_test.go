package doctor

// The ceremony self-test verdict is a gate on the build, and the severity
// follows from what a record says about that build (batch twenty-two, item 2;
// batch twenty-six, item 3). This file asserts the table, not a sentence per
// case: SelfTestVerdict is the only place the rule is written down, and every
// row of the table is one entry here.
//
// Since batch thirty-four the table asks one question - did this build prove
// itself - and does not compare rosters. Batch twenty-seven bound the record
// to a roster hash, but the ceremony is hermetic: it builds its own chain, so
// its record's roster is never the deployment's and the comparison could never
// pass on a node that has a roster. The node's own question ("is it running
// the roster it thinks it is") is the separate deployment_roster check; the
// deployment the ceremony ran beside is recorded and shown as an observation,
// never a condition.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func selftestCheck(t *testing.T, rep *Report) Check {
	t.Helper()
	for _, c := range rep.Checks {
		if c.Name == "ceremony_selftest" {
			return c
		}
	}
	t.Fatalf("doctor has no ceremony_selftest check: %+v", rep.Checks)
	return Check{}
}

func writeSelftestRecord(t *testing.T, dir string, rec selftestRecord) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state", "selftest.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The two rosters the table uses: the node's own, and the ceremony's own (a
// roster that is not the deployment's).
const (
	hereRoster  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	otherRoster = "sha256:4444444444444444444444444444444444444444444444444444444444444444"
)

// TestSelfTestVerdictIsOneTable walks the whole rule: every combination of
// (what the record says) x (what this build is) has one severity, and the
// detail names what the record cannot vouch for.
func TestSelfTestVerdictIsOneTable(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	const at = "2026-11-30T04:00:00Z"
	const fresh = "2026-12-02T04:00:00Z"
	const stale = "2026-11-30T12:00:00Z"

	passed := func(version, roster, exp string) selftestRecord {
		return selftestRecord{OK: true, At: at, DurationS: 14.3, Version: version, RosterHash: roster,
			DeploymentRosterAtRun: hereRoster, ExpiresAt: exp}
	}
	failed := func(version, roster, exp string) selftestRecord {
		return selftestRecord{OK: false, At: at, FailedStep: "daemons-and-traffic", Error: "a file did not arrive",
			Version: version, RosterHash: roster, DeploymentRosterAtRun: hereRoster, ExpiresAt: exp}
	}

	cases := []struct {
		name    string
		rec     selftestRecord
		version string
		status  string
		says    []string
	}{
		{"a pass for this build beside another roster, still fresh",
			passed("test", otherRoster, fresh), "test", Pass,
			[]string{"passed at " + at, "binary test", "ceremony's own", otherRoster, hereRoster, "evidence until " + fresh}},

		{"a pass that expired",
			passed("test", otherRoster, stale), "test", Warn,
			[]string{"no valid self-test", "expired on " + stale}},

		{"a failure for this build",
			failed("test", otherRoster, fresh), "test", Fail,
			[]string{"FAILED at step daemons-and-traffic", "a file did not arrive"}},

		// The row the gate and the code disagreed about: a recorded failure of
		// this build is evidence of breakage. Expiry takes the value out of a
		// pass; it does not make a failure unknown.
		{"a failure for this build whose window has closed",
			failed("test", otherRoster, stale), "test", Fail,
			[]string{"FAILED at step daemons-and-traffic"}},

		{"a pass under another build",
			passed("0.0.0-old", otherRoster, fresh), "test", Warn,
			[]string{"a record for build 0.0.0-old, this node runs test"}},

		{"a record that names no build",
			passed("", otherRoster, fresh), "test", Warn,
			[]string{"names no binary build"}},

		{"a pass whose record names no ceremony roster",
			passed("test", "", fresh), "test", Pass,
			[]string{"the ceremony's own roster (the record names none)"}},

		{"a pass with no expiry",
			passed("test", otherRoster, ""), "test", Warn,
			[]string{"carries no expiry"}},

		{"a pass whose expiry does not parse",
			passed("test", otherRoster, "yesterday"), "test", Warn,
			[]string{"does not parse"}},

		{"a failure under another build",
			failed("0.0.0-old", otherRoster, fresh), "test", Warn,
			[]string{"a record for build 0.0.0-old, this node runs test"}},

		{"a failure with no build at all",
			failed("", otherRoster, fresh), "test", Warn,
			[]string{"names no binary build"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, detail := SelfTestVerdict(tc.rec, tc.version, hereRoster, now)
			if status != tc.status {
				t.Fatalf("severity = %q, want %q: %s", status, tc.status, detail)
			}
			for _, want := range tc.says {
				if !strings.Contains(detail, want) {
					t.Errorf("the detail does not say %q, so an operator cannot tell what the record cannot vouch for: %s", want, detail)
				}
			}
		})
	}
}

// The record layer: an absent record is a gap (WARN), an unreadable one is a
// gap with a reason, and a good record reaches the doctor check with the
// severity the table gives it.
func TestSelfTestCheckReadsTheRecordIntoTheTable(t *testing.T) {
	t.Run("no record at all", func(t *testing.T) {
		rep := &Report{Checks: []Check{}}
		checkSelftest(rep, t.TempDir(), "test", hereRoster)
		c := selftestCheck(t, rep)
		if c.Status != Warn {
			t.Fatalf("no record = %q, want %q (%s)", c.Status, Warn, c.Detail)
		}
		if !strings.Contains(c.Detail, "no ceremony self-test is recorded") || !strings.Contains(c.Detail, "run `a2a selftest --ceremony`") {
			t.Fatalf("the missing-record detail does not say what to do: %s", c.Detail)
		}
	})

	t.Run("an unparseable record", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "state"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "state", "selftest.json"), []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		rep := &Report{Checks: []Check{}}
		checkSelftest(rep, dir, "test", hereRoster)
		c := selftestCheck(t, rep)
		if c.Status != Warn || !strings.Contains(c.Detail, "unreadable") {
			t.Fatalf("an unparseable record = %q %q, want a WARN that says it is unreadable", c.Status, c.Detail)
		}
	})

	t.Run("a good record reaches the check", func(t *testing.T) {
		dir := t.TempDir()
		exp := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
		writeSelftestRecord(t, dir, selftestRecord{OK: true, At: "2026-12-01T04:00:00Z", DurationS: 9.5,
			Version: "test", RosterHash: otherRoster, DeploymentRosterAtRun: hereRoster, ExpiresAt: exp})
		rep := &Report{Checks: []Check{}}
		checkSelftest(rep, dir, "test", hereRoster)
		c := selftestCheck(t, rep)
		if c.Status != Pass {
			t.Fatalf("a fresh pass for this build beside another roster = %q, want %q (%s)", c.Status, Pass, c.Detail)
		}
	})
}

// A pass for this build must say what it is evidence for: the build, the
// ceremony's own roster, the deployment it ran beside and the date it stops
// being evidence.
func TestACeremonySelftestPassNamesWhatItCovers(t *testing.T) {
	dir := t.TempDir()
	exp := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	writeSelftestRecord(t, dir, selftestRecord{OK: true, At: "2026-12-01T04:00:00Z", DurationS: 9.5,
		Version: "1.2.3", RosterHash: otherRoster, DeploymentRosterAtRun: hereRoster, ExpiresAt: exp})
	rep := &Report{Checks: []Check{}}
	checkSelftest(rep, dir, "1.2.3", hereRoster)
	c := selftestCheck(t, rep)
	if c.Status != Pass {
		t.Fatalf("status = %q (%s), want pass", c.Status, c.Detail)
	}
	for _, want := range []string{"1.2.3", "ceremony's own", otherRoster, hereRoster, exp} {
		if !strings.Contains(c.Detail, want) {
			t.Errorf("a pass that does not name %q is weaker than the record: %s", want, c.Detail)
		}
	}
	if !strings.Contains(c.Detail, "no roster comparison") {
		t.Errorf("the pass does not say the roster was not compared, so a reader may take it for a roster verdict: %s", c.Detail)
	}
}
