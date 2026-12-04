package doctor

// Batch thirty-four: the ceremony self-test line asked two questions at once
// and answered neither. "Did this build prove itself" and "is this node
// running the roster it thinks it is" are different questions; the first is
// about the binary and must not depend on the deployment's roster, and the
// second is about the daemon and must not look at the ceremony at all. A
// single line that compares the ceremony's own roster with the deployment's
// can never pass on a node that has a roster, so every node printed a warning
// forever and operators learned to scroll past it.
//
// This file asserts the split: the build question passes whenever a fresh pass
// exists for this build, whatever roster the record names, and the deployment
// question has its own line with its own evidence.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func deploymentRosterCheck(t *testing.T, rep *Report) Check {
	t.Helper()
	for _, c := range rep.Checks {
		if c.Name == "deployment_roster" {
			return c
		}
	}
	t.Fatalf("doctor ran no deployment_roster check: %+v", rep.Checks)
	return Check{}
}

// Item 1: a record for this build, bound to a roster that is not the node's,
// is still evidence that the build works. The line names both hashes and says
// which one belongs to the ceremony, so nobody reads it as the deployment's.
func TestCeremonySelftestPassesForABuildThatPassedBesideAnotherRoster(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	const at = "2026-12-04T04:00:00Z"
	const exp = "2026-12-11T04:00:00Z"
	rec := selftestRecord{OK: true, At: at, DurationS: 12.5, Version: "0.1.0-slice1",
		RosterHash: otherRoster, ExpiresAt: exp}

	status, detail := SelfTestVerdict(rec, "0.1.0-slice1", hereRoster, now)
	if status != Pass {
		t.Fatalf("a fresh pass for this build beside another roster is %q, want pass: %s", status, detail)
	}
	for _, want := range []string{
		"0.1.0-slice1",
		at,
		"12.5",
		"ceremony's own",
		otherRoster, // the record's roster
		hereRoster,  // the roster this node holds
		exp,
	} {
		if !strings.Contains(detail, want) {
			t.Errorf("the pass does not name %q, so the operator cannot tell which hash is which: %s", want, detail)
		}
	}
	if strings.Contains(detail, "no valid self-test") {
		t.Errorf("a pass for this build still reads as an invalid self-test: %s", detail)
	}
}

// Item 1: the record for another build stays a warning, and the line names
// both builds so the operator knows what to re-run.
func TestCeremonySelftestNamesBothBuildsWhenTheRecordIsForAnotherOne(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	rec := selftestRecord{OK: true, At: "2026-12-04T04:00:00Z", Version: "0.1.0-slice0",
		ExpiresAt: "2026-12-11T04:00:00Z"}
	status, detail := SelfTestVerdict(rec, "0.1.0-slice1", hereRoster, now)
	if status != Warn {
		t.Fatalf("a record for another build is %q, want warn: %s", status, detail)
	}
	for _, want := range []string{"0.1.0-slice0", "0.1.0-slice1"} {
		if !strings.Contains(detail, want) {
			t.Errorf("the warning does not name build %q: %s", want, detail)
		}
	}
}

// Item 1: a recorded failure of this build is a failure whether or not its
// window closed and whatever roster it ran beside (batch twenty-six's table
// stands: expiry takes the value out of a pass, it does not hide breakage).
func TestCeremonySelftestFailsForThisBuildWhoeverElseItRanBeside(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	rec := selftestRecord{OK: false, At: "2026-12-04T04:00:00Z", FailedStep: "daemons-and-traffic",
		Error: "a file did not arrive", Version: "0.1.0-slice1", RosterHash: otherRoster,
		ExpiresAt: "2026-12-01T04:00:00Z"}
	status, detail := SelfTestVerdict(rec, "0.1.0-slice1", hereRoster, now)
	if status != Fail {
		t.Fatalf("a recorded failure of this build is %q, want fail: %s", status, detail)
	}
	for _, want := range []string{"daemons-and-traffic", "a file did not arrive", "0.1.0-slice1"} {
		if !strings.Contains(detail, want) {
			t.Errorf("the failure does not name %q: %s", want, detail)
		}
	}
}

// Item 3: the deployment a record ran beside is an observation, not a
// binding. A record whose observation names a roster that is not the one on
// this node still passes for the build, and the line shows the observation so
// an operator can read "this build passed on 2026-12-04 while the deployment
// was at sha256:...". Written as raw JSON, which is how an older record with
// no such field is read too.
func TestACeremonyRecordObservesTheDeploymentWithoutBindingToIt(t *testing.T) {
	dir := t.TempDir()
	const deployment = "sha256:7e03cf4700000000000000000000000000000000000000000000000000000000"
	if err := os.MkdirAll(filepath.Join(dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	rec := `{"ok":true,"at":"2026-12-04T04:00:00Z","duration_s":11.2,"version":"test",` +
		`"roster_hash":"` + otherRoster + `","deployment_roster_at_run":"` + deployment + `",` +
		`"expires_at":"` + exp + `"}`
	if err := os.WriteFile(filepath.Join(dir, "state", "selftest.json"), []byte(rec), 0o600); err != nil {
		t.Fatal(err)
	}

	rep := &Report{Checks: []Check{}}
	checkSelftest(rep, dir, "test", hereRoster)
	c := selftestCheck(t, rep)
	if c.Status != Pass {
		t.Fatalf("a record that passed beside another deployment is %q, want pass: %s", c.Status, c.Detail)
	}
	for _, want := range []string{"ceremony's own", otherRoster, deployment} {
		if !strings.Contains(c.Detail, want) {
			t.Errorf("the pass does not show the observation %q: %s", want, c.Detail)
		}
	}
}

// Item 2: a node with no roster has nothing to compare, and that is a pass:
// the sentence says why, so an operator can tell "not joined a chain" from
// "could not check".
func TestABareNodeHasNoDeploymentRosterToCompare(t *testing.T) {
	rep := Run(t.TempDir(), "test")
	c := deploymentRosterCheck(t, rep)
	if c.Status != Pass {
		t.Fatalf("a data directory with no roster is %q, want pass: %s", c.Status, c.Detail)
	}
	if !strings.Contains(c.Detail, "no roster installed (the node has not joined a chain)") {
		t.Fatalf("the pass does not say why there is nothing to compare: %s", c.Detail)
	}
}
