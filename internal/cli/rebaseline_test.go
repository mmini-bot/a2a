// The upgrade path a real host takes: a cluster whose roster history was
// written by an older build, whose signed form (and so every identity) has
// changed. The old chain cannot be walked, doctor says so and prints the two
// hashes it compared, one `roster rebaseline` records the jump, and doctor then
// passes while still reporting the baseline and the reason.

package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/roster"
)

func mustSign(t *testing.T, r *roster.Roster, signers []roster.Signer, prev []byte) []byte {
	t.Helper()
	raw, err := roster.Sign(r, signers, prev, nil)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return raw
}

// routineChainWithBreak builds versions 1..n under the routine pair where the
// join between breakAt and breakAt+1 does not link: the later version was
// signed against a version at breakAt that is not the one kept on disk. Both
// documents verify on their own signatures; only the identity the join
// compares differs, which is what an in-place upgrade looks like.
func routineChainWithBreak(t *testing.T, f *chainFixture, n, breakAt int) [][]byte {
	t.Helper()
	pair := f.routinePair()
	raws := make([][]byte, n)
	var prev []byte
	for seq := 1; seq <= n; seq++ {
		p := prev
		if seq == breakAt+1 {
			var altPrev []byte
			if breakAt >= 2 {
				altPrev = raws[breakAt-2]
			}
			altNodes := append([]roster.Node(nil), f.nodes...)
			altNodes[1].ID = "zz"
			alt := mustSign(t, &roster.Roster{Nodes: altNodes}, pair, altPrev)
			p = alt
		}
		raws[seq-1] = mustSign(t, &roster.Roster{Nodes: append([]roster.Node(nil), f.nodes...)}, pair, p)
		prev = raws[seq-1]
	}
	return raws
}

// writePrivKey writes an Ed25519 private key as the PKCS8 PEM LoadEd25519 reads,
// so a test can hand the same key to the command line that it signed with.
func writePrivKey(t *testing.T, path string, sk ed25519.PrivateKey) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(sk)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRebaselineMakesDoctorPassAndStillReportTheBaseAndWhy(t *testing.T) {
	f := buildChainFixture(t)
	writeChain(t, f.dd, routineChainWithBreak(t, f, 8, 7)...)

	// Before: the chain does not walk, and doctor must name the two hashes it
	// compared, not just a sequence number.
	status, detail, code := doctorChainDetail(t, f.dd)
	if code == ExitOK || status != "fail" {
		t.Fatalf("doctor on the broken chain: exit %d, roster_chain %s (%s); want non-zero and fail", code, status, detail)
	}
	if !strings.Contains(detail, "the parent it names is sha256:") || !strings.Contains(detail, "identity of the stored version is sha256:") {
		t.Errorf("doctor does not print the two hashes it compared: %s", detail)
	}

	// Re-baseline with the pair, and a mandatory reason.
	keyDir := t.TempDir()
	capPath := filepath.Join(keyDir, "captain.key")
	matePath := filepath.Join(keyDir, "mate.key")
	writePrivKey(t, capPath, f.cap)
	writePrivKey(t, matePath, f.mate)
	why := "the signed form changed with this build, so the older roster history no longer links"
	var out, errb bytes.Buffer
	if code := Run([]string{"roster", "rebaseline", "--data-dir", f.dd,
		"--key", capPath, "--mate-key", matePath, "--why", why}, &out, &errb); code != ExitOK {
		t.Fatalf("rebaseline: exit %d\nstdout: %s\nstderr: %s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "re-baselined: seq 9") {
		t.Errorf("rebaseline output does not name the baseline roster: %s", out.String())
	}

	// After: doctor exits zero and passes, and still reports the baseline and
	// the reason rather than hiding it.
	status, detail, code = doctorChainDetail(t, f.dd)
	if code != ExitOK {
		t.Fatalf("doctor after rebaseline: exit %d, roster_chain %s (%s)", code, status, detail)
	}
	if status != "pass" {
		t.Fatalf("roster_chain = %s (%s), want pass", status, detail)
	}
	if !strings.Contains(detail, "re-baselined at seq 9") {
		t.Errorf("doctor does not report the baseline: %s", detail)
	}
	if !strings.Contains(detail, why) {
		t.Errorf("doctor does not report the reason: %s", detail)
	}
}
