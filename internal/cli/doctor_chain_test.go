// The roster chain a2a doctor walks and the chain the daemon accepted must be
// the same chain under the same rule. These tests build the exact shape a real
// host held: seq 6 routine at epoch 0, seq 7 a recovery roster (mate plus the
// offline key, epoch 1), seq 8 routine at epoch 1.

package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/roster"
)

type chainFixture struct {
	dd    string
	cap   ed25519.PrivateKey
	mate  ed25519.PrivateKey
	off   ed25519.PrivateKey
	nodes []roster.Node
	stop  func()
}

func buildChainFixture(t *testing.T) *chainFixture {
	t.Helper()
	f := buildSigningFixture(t)
	keys, err := identity.Load(f.dd)
	if err != nil {
		t.Fatal(err)
	}
	url, stop := tlsEndpoint(t, keys.TLS)
	t.Cleanup(stop)
	f.nodes[0].Listen = []string{url}
	f.stop = stop
	return f
}

func buildSigningFixture(t *testing.T) *chainFixture {
	t.Helper()
	captainPub, captainSK := signKey(t)
	matePub, mateSK := signKey(t)
	offPub, offSK := signKey(t)
	dd := t.TempDir()
	var out, errb bytes.Buffer
	if code := Run([]string{"init", "--data-dir", dd, "--node", "a",
		"--coordinator-key", "ed25519:" + hexOf(captainPub),
		"--mate-key", "ed25519:" + hexOf(matePub),
		"--recovery-key", "ed25519:" + hexOf(offPub)}, &out, &errb); code != ExitOK {
		t.Fatalf("init: exit %d, stderr %q", code, errb.String())
	}
	var self roster.Node
	if err := json.Unmarshal(out.Bytes(), &self); err != nil {
		t.Fatal(err)
	}
	other := roster.Node{ID: "b", SignKey: "ed25519:" + hexOf(pubOf(t)), EncKey: encKeyString(t), Listen: []string{}}
	return &chainFixture{dd: dd, cap: captainSK, mate: mateSK, off: offSK,
		nodes: []roster.Node{self, other}}
}

func (f *chainFixture) keyring() roster.Keyring {
	return roster.Keyring{
		Captain:  f.cap.Public().(ed25519.PublicKey),
		Mate:     f.mate.Public().(ed25519.PublicKey),
		Recovery: f.off.Public().(ed25519.PublicKey),
	}
}

// chainRaws signs versions 1..8 with one node set and returns only 6, 7 and 8:
// seq 6 is the oldest version the fixture keeps on disk, exactly as on the
// host. Versions 1-6 are the routine pair at epoch 0; version 7 is signed by
// seq7 (epoch 1, with seq7Recovery); version 8 is the routine pair at epoch 1.
func chainRaws(t *testing.T, f *chainFixture, seq7 []roster.Signer, seq7Recovery bool) (raw6, raw7, raw8 []byte) {
	t.Helper()
	pair := []roster.Signer{{KeyID: roster.KeyCaptain, Key: f.cap}, {KeyID: roster.KeyMate, Key: f.mate}}
	var prev []byte
	var keep [][]byte
	for seq := 1; seq <= 8; seq++ {
		r := &roster.Roster{Nodes: append([]roster.Node(nil), f.nodes...)}
		signers := pair
		switch seq {
		case 7:
			r.Epoch, r.Recovery, signers = 1, seq7Recovery, seq7
		case 8:
			r.Epoch = 1
		}
		raw, err := roster.Sign(r, signers, prev, nil)
		if err != nil {
			t.Fatalf("sign seq %d: %v", seq, err)
		}
		keep = append(keep, raw)
		prev = raw
	}
	return keep[5], keep[6], keep[7]
}

func (f *chainFixture) recoveryPair() []roster.Signer {
	return []roster.Signer{{KeyID: roster.KeyMate, Key: f.mate}, {KeyID: roster.KeyRecovery, Key: f.off}}
}

func (f *chainFixture) routinePair() []roster.Signer {
	return []roster.Signer{{KeyID: roster.KeyCaptain, Key: f.cap}, {KeyID: roster.KeyMate, Key: f.mate}}
}

// writeChain lays the documents on disk as a node that accepted them holds
// them: one history file per version, and the newest as current.json.
func writeChain(t *testing.T, dd string, raws ...[]byte) {
	t.Helper()
	dir := filepath.Join(dd, "roster")
	if err := os.MkdirAll(filepath.Join(dir, "history"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, raw := range raws {
		r, err := roster.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "history", fmt.Sprintf("%06d.json", r.Seq)), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "current.json"), raws[len(raws)-1], 0o600); err != nil {
		t.Fatal(err)
	}
}

func doctorChainDetail(t *testing.T, dd string) (status, detail string, code int) {
	t.Helper()
	rep, code, stderr := runDoctorJSON(t, dd)
	for _, c := range rep.Checks {
		t.Logf("%s %s: %s", c.Status, c.Name, c.Detail)
	}
	if stderr != "" {
		t.Logf("stderr: %s", stderr)
	}
	status, detail, _ = statusOf(rep, "roster_chain")
	return status, detail, code
}

// The reproduction: a chain the daemon accepted must make doctor exit zero.
func TestDoctorAcceptsTheRecoveryChainTheDaemonAccepted(t *testing.T) {
	f := buildChainFixture(t)
	raw6, raw7, raw8 := chainRaws(t, f, f.recoveryPair(), true)
	writeChain(t, f.dd, raw6, raw7, raw8)

	status, detail, code := doctorChainDetail(t, f.dd)
	if code != ExitOK {
		t.Fatalf("doctor failed a chain the daemon accepted (exit %d): %s", code, detail)
	}
	if status != "pass" {
		t.Fatalf("roster_chain = %s (%s), want pass", status, detail)
	}
}

// A routine-pair roster that raises the epoch is refused by the daemon and
// reported by doctor. Both, not one: the store is the daemon's acceptance
// path, and the same chain on disk is what doctor walks.
func TestDoctorAndDaemonRefuseARoutinePairRaisingTheEpoch(t *testing.T) {
	f := buildChainFixture(t)
	raw6, bad7, raw8 := chainRaws(t, f, f.routinePair(), false)

	// The daemon's answer. The fixture chain begins at seq 6: a node joining an
	// existing chain names the sequence it joins (batch twenty-one, item 3).
	s, err := roster.OpenStore(t.TempDir(), f.keyring())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetBootstrapSeq(6); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Install(raw6, nil); !ok || err != nil {
		t.Fatalf("installing seq 6: ok=%v err=%v", ok, err)
	}
	if _, err := s.Install(bad7, nil); err == nil {
		t.Fatal("the daemon accepted a routine-pair roster that raised the epoch")
	} else if !strings.Contains(err.Error(), "only the offline recovery key may raise") {
		t.Errorf("daemon refusal = %v; want it to name the recovery key", err)
	}

	// The doctor's answer over the same chain on disk.
	writeChain(t, f.dd, raw6, bad7, raw8)
	status, detail, code := doctorChainDetail(t, f.dd)
	if code == ExitOK {
		t.Fatalf("doctor passed a chain with a routine pair raising the epoch")
	}
	if status != "fail" {
		t.Fatalf("roster_chain = %s (%s), want fail", status, detail)
	}
	if !strings.Contains(detail, "only the offline recovery key may raise") {
		t.Errorf("roster_chain detail = %q; want it to name the recovery key", detail)
	}
}

// The two chains differ only in the keys that signed the middle version: the
// same seq numbers, the same epochs, the same recovery flag. The one the
// offline key signed passes doctor; the one the routine pair signed fails.
func TestDoctorFollowsTheSignerSetNotTheSequenceNumbers(t *testing.T) {
	good := buildChainFixture(t)
	g6, g7, g8 := chainRaws(t, good, good.recoveryPair(), true)
	writeChain(t, good.dd, g6, g7, g8)
	if status, detail, code := doctorChainDetail(t, good.dd); code != ExitOK || status != "pass" {
		t.Fatalf("the recovery-signed chain: exit %d, roster_chain %s (%s); want exit 0 and pass", code, status, detail)
	}

	bad := buildChainFixture(t)
	b6, b7, b8 := chainRaws(t, bad, bad.routinePair(), true)
	writeChain(t, bad.dd, b6, b7, b8)
	if status, detail, code := doctorChainDetail(t, bad.dd); code == ExitOK || status != "fail" {
		t.Fatalf("the routine-signed chain: exit %d, roster_chain %s (%s); want non-zero and fail", code, status, detail)
	}
}
