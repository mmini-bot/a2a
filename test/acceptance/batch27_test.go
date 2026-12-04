package acceptance

// Batch twenty-seven: the ceremony is hermetic.
//
// It is an experiment, and an experiment that changes its result because of
// what happened on this machine before is not evidence. So the ceremony
// generates its own keys and its own roster starting at seq 1 in its own work
// directory, never signs on top of and never installs into the deployment's
// roster, and writes nothing outside that work directory except the record.
// The deployment participates twice: as the place the record is written, and
// as the subject the record is about - the binary's version - and as what it
// saw around it: the hash of the deployed roster at the time of the run, kept
// as an observation (batch thirty-four made that distinction: the ceremony's
// own roster is the record's roster, and the deployment is never compared).
//
// Typing these tests against the built binary is deliberate: the defect they
// describe is in the argument resolution a real invocation performs, so a test
// that calls the library would not have caught it.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// treeDigest is every file under dir with its sha256, keyed by the path
// relative to dir.
func treeDigest(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		out[rel] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		t.Fatalf("digest %s: %v", dir, err)
	}
	return out
}

// stepEvidence returns the evidence column of one step from the human output.
func stepEvidence(t *testing.T, out, step string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "PASS" && f[1] == step {
			return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "PASS "+step))
		}
	}
	t.Fatalf("no PASS line for %s:\n%s", step, out)
	return ""
}

// ceremonyRecord is the part of state/selftest.json these tests read.
type ceremonyRecord struct {
	OK                    bool   `json:"ok"`
	Version               string `json:"version"`
	RosterHash            string `json:"roster_hash"`
	DeploymentRosterAtRun string `json:"deployment_roster_at_run"`
	ExpiresAt             string `json:"expires_at"`
	Steps                 []struct {
		Name     string `json:"name"`
		OK       bool   `json:"ok"`
		Evidence string `json:"evidence"`
	} `json:"steps"`
}

func readCeremonyRecord(t *testing.T, data string) ceremonyRecord {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(data, "state", "selftest.json"))
	if err != nil {
		t.Fatalf("the verdict was not recorded: %v", err)
	}
	var rec ceremonyRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatalf("the record does not parse: %v\n%s", err, b)
	}
	return rec
}

// TestCeremonyIsHermeticAgainstADeploymentAtAnySeq runs the ceremony against a
// node whose roster is at seq 3 with the host's data-directory resolution
// staged to point at that node. Before batch twenty-seven the ceremony's own
// `roster sign --prepare` inherited it, prepared seq 4, and its first step
// failed: the self-test's result depended on what this machine had installed.
func TestCeremonyIsHermeticAgainstADeploymentAtAnySeq(t *testing.T) {
	if binPath == "" {
		t.Fatal("a2a binary was not built (see TestMain output)")
	}
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	nodeWithRosterAtSeq(t, dir, data, 3)
	hash := deploymentRosterHash(t, data)
	before := treeDigest(t, data)

	cmd := exec.Command(binPath, "selftest", "--ceremony", "--data-dir", data, "--work", filepath.Join(dir, "work"))
	// Staged host: with no --data-dir of its own, a subcommand resolves this
	// deployment and signs on top of it.
	cmd.Env = append(os.Environ(), "A2A_DATA_DIR="+data)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	if err := cmd.Run(); err != nil {
		t.Fatalf("a2a selftest --ceremony against a seq 3 node: %v\nstdout:\n%s\nstderr:\n%s", err, so.String(), se.String())
	}
	if !strings.Contains(so.String(), "it ran beside deployment roster "+hash) {
		t.Errorf("the run does not say what deployment it ran beside:\n%s", so.String())
	}

	// The step reports the ceremony's own chain, not the deployment's: seq 1
	// with no parent. That is the same first step a node at seq 1 produces.
	ev := stepEvidence(t, so.String(), "two-machine-signing")
	if !strings.Contains(ev, "combined and verified: seq 1, no parent, epoch 0, signers captain+mate") {
		t.Errorf("the ceremony's own roster is not reported at seq 1 with no parent: %s", ev)
	}
	if !strings.Contains(ev, "the deployment's roster (") || !strings.Contains(ev, "was not extended") {
		t.Errorf("the step does not say the deployment's roster was left alone: %s", ev)
	}

	// Nothing outside the run's work directory except the record.
	after := treeDigest(t, data)
	record := filepath.Join("state", "selftest.json")
	for p, h := range before {
		if now, ok := after[p]; !ok {
			t.Errorf("%s disappeared during the ceremony", p)
		} else if now != h {
			t.Errorf("%s changed during the ceremony (roster file %s)", p, h)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok && p != record {
			t.Errorf("the ceremony wrote %s outside its work directory (only %s may be written)", p, record)
		}
	}

	// The deployment is still at seq 3: the ceremony's own roster is the
	// record's, and the deployment it ran beside is an observation.
	rec := readCeremonyRecord(t, data)
	if !rec.OK || len(rec.Steps) != 7 {
		t.Fatalf("the record is not a pass of seven steps: ok=%v steps=%d", rec.OK, len(rec.Steps))
	}
	if rec.RosterHash == "" || rec.RosterHash == hash {
		t.Errorf("the record's roster is %q; it must be the ceremony's own and not the deployment's (%q)", rec.RosterHash, hash)
	}
	if rec.DeploymentRosterAtRun != hash || hash != deploymentRosterHash(t, data) {
		t.Errorf("the record says it ran beside %q, want the deployment's roster %q (still at that roster)", rec.DeploymentRosterAtRun, hash)
	}
}

// TestCeremonyWithoutARosterSaysItSawNone runs the ceremony in a data
// directory that holds no roster at all. It must pass - the deployment is only
// where the record lands - and the record must say it saw no deployment on the
// node (`deployment_roster_at_run: none`) rather than failing for lack of one.
func TestCeremonyWithoutARosterSaysItSawNone(t *testing.T) {
	if binPath == "" {
		t.Fatal("a2a binary was not built (see TestMain output)")
	}
	dir := t.TempDir()
	data := filepath.Join(dir, "empty")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(binPath, "selftest", "--ceremony", "--data-dir", data, "--work", filepath.Join(dir, "work"))
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	if err := cmd.Run(); err != nil {
		t.Fatalf("a2a selftest --ceremony in a data directory with no roster: %v\nstdout:\n%s\nstderr:\n%s", err, so.String(), se.String())
	}
	if !strings.Contains(so.String(), "no deployment roster was installed when it ran") {
		t.Errorf("the run does not say it saw no deployment:\n%s", so.String())
	}
	ev := stepEvidence(t, so.String(), "two-machine-signing")
	if !strings.Contains(ev, "combined and verified: seq 1, no parent, epoch 0, signers captain+mate") {
		t.Errorf("the ceremony's own roster is not reported at seq 1 with no parent: %s", ev)
	}

	rec := readCeremonyRecord(t, data)
	if !rec.OK || len(rec.Steps) != 7 {
		t.Fatalf("the record is not a pass of seven steps: ok=%v steps=%d", rec.OK, len(rec.Steps))
	}
	if rec.RosterHash == "" {
		t.Errorf("the record names no ceremony roster; the run built one and must say so")
	}
	if rec.DeploymentRosterAtRun != "none" {
		t.Errorf("deployment_roster_at_run = %q, want %q for a node with no roster", rec.DeploymentRosterAtRun, "none")
	}

	// Doctor reads the same record: the gap is a WARN that says what it is,
	// not a pass and not a failure of the deployment.
	dr := exec.Command(binPath, "doctor", "--data-dir", data, "--json")
	out, _ := dr.Output() // stdout only; the exit code is the whole node's
	var doc struct {
		Checks []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
			Detail string `json:"detail"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("doctor --json did not parse: %v\n%s", err, out)
	}
	found := false
	for _, c := range doc.Checks {
		if c.Name != "ceremony_selftest" {
			continue
		}
		found = true
		// The record is a fresh pass for this build, so the build question is
		// answered; the node's own roster question is a separate check.
		if c.Status != "pass" {
			t.Errorf("doctor reports a fresh pass as %q (%s), want pass: the build proved itself", c.Status, c.Detail)
		}
		for _, want := range []string{"ceremony's own roster " + rec.RosterHash, "no deployment roster was installed when it ran"} {
			if !strings.Contains(c.Detail, want) {
				t.Errorf("the pass does not say %q: %s", want, c.Detail)
			}
		}
	}
	if !found {
		t.Fatalf("doctor has no ceremony_selftest check:\n%s", out)
	}
}
