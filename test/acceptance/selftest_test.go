package acceptance

// Batch seventeen, item 1, and batch twenty-two, items 2 and 10: one command
// performs the whole roster ceremony and checks itself - including restarting
// the fleet it rotated and proving it still serves - and the verdict it records
// is bound to the build and the roster sequence it ran against, so `a2a doctor`
// can only call it a pass for that deployment.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func runBinary(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command(binPath, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("a2a %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// nodeWithARoster initialises a node in data and installs a signed seq 1
// roster on it, so a self-test record has a deployment to be bound to.
func nodeWithARoster(t *testing.T, dir, data string) {
	t.Helper()
	nodeWithRosterAtSeq(t, dir, data, 1)
}

// nodeWithRosterAtSeq claims the chain for n rosters: seq 1 is signed and
// installed, then n-1 successors, so the deployment sits at seq n. Nothing in
// the ceremony may depend on which sequence that is (batch twenty-seven).
func nodeWithRosterAtSeq(t *testing.T, dir, data string, n int) {
	t.Helper()
	capKey := filepath.Join(dir, "captain.key")
	mateKey := filepath.Join(dir, "mate.key")
	capPub := strings.TrimSpace(runBinary(t, "roster", "keygen", "--out", capKey))
	matePub := strings.TrimSpace(runBinary(t, "roster", "keygen", "--out", mateKey))
	nodeJSON := strings.TrimSpace(runBinary(t, "init", "--data-dir", data, "--node", "alpha",
		"--coordinator-key", capPub, "--mate-key", matePub))
	unsigned := filepath.Join(dir, "unsigned.json")
	if err := os.WriteFile(unsigned, []byte(`{"nodes":[`+nodeJSON+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= n; i++ {
		signed := filepath.Join(dir, fmt.Sprintf("roster-%d.json", i))
		runBinary(t, "roster", "sign", "--key", capKey, "--mate-key", mateKey,
			"--in", unsigned, "--out", signed, "--data-dir", data)
		runBinary(t, "roster", "install", signed, "--data-dir", data)
	}
}

// deploymentRosterHash is the identity of the roster a node holds, as the
// operator sees it: what a ceremony record is bound to.
func deploymentRosterHash(t *testing.T, data string) string {
	t.Helper()
	cmd := exec.Command(binPath, "roster", "show", "--json", "--data-dir", data)
	out, err := cmd.Output() // stdout only: a resolution note belongs on stderr
	if err != nil {
		t.Fatalf("a2a roster show --json: %v", err)
	}
	var doc struct {
		Hash     string `json:"hash"`
		Verified bool   `json:"verified"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("roster show --json did not parse: %v\n%s", err, out)
	}
	if !doc.Verified || doc.Hash == "" {
		t.Fatalf("roster show does not verify the deployment's roster: %s", out)
	}
	return doc.Hash
}

func TestCeremonySelftest(t *testing.T) {
	if binPath == "" {
		t.Fatal("a2a binary was not built (see TestMain output)")
	}
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	nodeWithARoster(t, dir, data)
	hash := deploymentRosterHash(t, data)

	cmd := exec.Command(binPath, "selftest", "--ceremony", "--data-dir", data, "--work", filepath.Join(dir, "work"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("a2a selftest --ceremony: %v\n%s", err, out)
	}
	s := string(out)
	for _, step := range []string{
		"keys-and-nodes", "two-machine-signing", "install-and-agree",
		"partial-refused", "daemons-and-traffic", "rotate-captain",
		// The fleet the rotation produced has to start again and serve.
		"serve-after-rotation",
	} {
		if !strings.Contains(s, "PASS "+step) {
			t.Errorf("no PASS line for %s:\n%s", step, s)
		}
	}
	// A node at seq 1 produces the same first step as a node at seq 3: the
	// ceremony's own chain starts at seq 1 with no parent (batch twenty-seven).
	if ev := stepEvidence(t, s, "two-machine-signing"); !strings.Contains(ev, "combined and verified: seq 1, no parent, epoch 0, signers captain+mate") {
		t.Errorf("the ceremony's own roster is not reported at seq 1 with no parent: %s", ev)
	}

	var rep struct {
		OK                    bool   `json:"ok"`
		Version               string `json:"version"`
		RosterHash            string `json:"roster_hash"`
		DeploymentRosterAtRun string `json:"deployment_roster_at_run"`
		ExpiresAt             string `json:"expires_at"`
		Steps                 []struct {
			Name string `json:"name"`
			OK   bool   `json:"ok"`
		} `json:"steps"`
	}
	b, err := os.ReadFile(filepath.Join(data, "state", "selftest.json"))
	if err != nil {
		t.Fatalf("the verdict was not recorded: %v", err)
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatal(err)
	}
	if !rep.OK || len(rep.Steps) != 7 {
		t.Fatalf("record = ok:%v steps:%d, want ok and 7 steps", rep.OK, len(rep.Steps))
	}
	// The record is evidence about the build, and it records what it saw
	// around it: the ceremony's own roster in roster_hash, and the deployment
	// it ran beside as an observation (batch thirty-four). Neither may be
	// mistaken for a binding to the deployment.
	if rep.Version == "" || rep.ExpiresAt == "" {
		t.Fatalf("the record does not name the build or its expiry: version=%q expires_at=%q", rep.Version, rep.ExpiresAt)
	}
	if rep.RosterHash == "" || rep.RosterHash == hash {
		t.Fatalf("the record's roster is %q; it must be the ceremony's own and not the deployment's (%q)", rep.RosterHash, hash)
	}
	if rep.DeploymentRosterAtRun != hash {
		t.Fatalf("the record observed deployment_roster_at_run %q, want the deployment's %q", rep.DeploymentRosterAtRun, hash)
	}

	// doctor reads the record back, and a bound, fresh pass is a pass.
	dr := exec.Command(binPath, "doctor", "--data-dir", data, "--json")
	drOut, _ := dr.Output() // stdout only; the exit code is about the whole node, not this check
	var doc struct {
		Checks []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
			Detail string `json:"detail"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(drOut, &doc); err != nil {
		t.Fatalf("doctor --json did not parse: %v\n%s", err, drOut)
	}
	found := false
	for _, c := range doc.Checks {
		if c.Name == "ceremony_selftest" {
			found = true
			if c.Status != "pass" {
				t.Fatalf("doctor reports ceremony_selftest as %q (%s), want pass", c.Status, c.Detail)
			}
			// The line is about the build, and it names the record's roster as
			// the ceremony's own - the node's roster is the other hash in the
			// sentence, never a condition of the pass.
			for _, want := range []string{"ceremony's own", rep.RosterHash, hash} {
				if !strings.Contains(c.Detail, want) {
					t.Errorf("the pass does not name %q: %s", want, c.Detail)
				}
			}
		}
	}
	if !found {
		t.Fatalf("doctor has no ceremony_selftest check:\n%s", drOut)
	}
}

// selftest --json puts one JSON document on stdout. The ceremony prints
// nothing else there: a consumer that parses its output must not have to strip
// lines a person wanted (batch twenty-six, item 1). stderr stays free for
// notes, and this test does not require it to be empty.
func TestSelftestJSONIsOneDocument(t *testing.T) {
	if binPath == "" {
		t.Fatal("a2a binary was not built (see TestMain output)")
	}
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	nodeWithARoster(t, dir, data)
	hash := deploymentRosterHash(t, data)

	cmd := exec.Command(binPath, "selftest", "--ceremony", "--json",
		"--data-dir", data, "--work", filepath.Join(dir, "work"))
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	if err := cmd.Run(); err != nil {
		t.Fatalf("a2a selftest --ceremony --json: %v\nstdout:\n%s\nstderr:\n%s", err, so.String(), se.String())
	}
	var rep struct {
		OK                    bool   `json:"ok"`
		Version               string `json:"version"`
		RosterHash            string `json:"roster_hash"`
		DeploymentRosterAtRun string `json:"deployment_roster_at_run"`
		Steps                 []struct {
			Name string `json:"name"`
			OK   bool   `json:"ok"`
		} `json:"steps"`
	}
	if err := json.Unmarshal(so.Bytes(), &rep); err != nil {
		t.Fatalf("selftest --json stdout is not one JSON document: %v\nstdout:\n%s\nstderr:\n%s", err, so.String(), se.String())
	}
	if !rep.OK || len(rep.Steps) != 7 || rep.Version == "" || rep.RosterHash == "" ||
		rep.RosterHash == hash || rep.DeploymentRosterAtRun != hash {
		t.Fatalf("the document does not describe the ceremony: ok=%v steps=%d version=%q roster_hash=%q own-want-not-deployment deployment_roster_at_run=%q want %q",
			rep.OK, len(rep.Steps), rep.Version, rep.RosterHash, rep.DeploymentRosterAtRun, hash)
	}
}
