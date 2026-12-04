package acceptance

// The v2 roster end to end: a bench whose nodes pin all three keys, whose
// roster is signed by the routine pair, and whose records say which guarantee
// they have. The unit tests in internal/roster pin the rules; this test proves
// the wiring - init, config, sign, install, daemon - carries them.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type signedRosterFile struct {
	RosterV  int    `json:"roster_v"`
	Seq      uint64 `json:"seq"`
	Epoch    uint64 `json:"epoch"`
	Recovery bool   `json:"recovery"`
	Sig      string `json:"sig"`
	Sigs     []struct {
		KeyID string `json:"key_id"`
		Sig   string `json:"sig"`
	} `json:"sigs"`
}

func readRosterFile(t *testing.T, path string) signedRosterFile {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var r signedRosterFile
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRosterV2EndToEnd(t *testing.T) {
	t.Parallel()
	b := NewLocalBench(t, PairOptions{ListenA: true, ListenB: true})
	b.WaitReady()

	cur := readRosterFile(t, filepath.Join(b.B.Dir, "roster", "current.json"))
	if cur.RosterV != 2 {
		t.Fatalf("installed roster has roster_v %d, want 2", cur.RosterV)
	}
	if cur.Sig != "" {
		t.Errorf("a v2 roster also carries a v1 sig field: %q", cur.Sig)
	}
	var ids []string
	for _, s := range cur.Sigs {
		ids = append(ids, s.KeyID)
	}
	if strings.Join(ids, ",") != "captain,mate" {
		t.Fatalf("v2 roster signers = %v, want [captain mate]", ids)
	}
	if cur.Epoch != 0 || cur.Recovery {
		t.Errorf("routine roster epoch=%d recovery=%v, want 0 and false", cur.Epoch, cur.Recovery)
	}

	// The daemons carry traffic on it.
	id := send(t, b.A, "--text", "v2 roster, two keys")
	b.A.WaitState(id, 20*time.Second, "ACCEPTED")

	// The durability guarantee is where an operator sees it: the peers JSON
	// and the receiver's audit record for the acceptance.
	var peers []PathInfo
	b.A.MustJSON(&peers, "peers")
	if len(peers) != 1 || peers[0].Durability == "" {
		t.Fatalf("peers JSON does not report durability: %+v", peers)
	}
	if peers[0].Durability != "full" {
		t.Errorf("durability on this platform = %q, want full", peers[0].Durability)
	}
	log, err := os.ReadFile(filepath.Join(b.B.Dir, "log", "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, line := range strings.Split(string(log), "\n") {
		if strings.Contains(line, `"event":"accepted"`) && strings.Contains(line, `"msg_id":"`+id+`"`) {
			found = true
			if !strings.Contains(line, `"durability":"full"`) {
				t.Errorf("acceptance audit line does not report durability: %s", line)
			}
		}
	}
	if !found {
		t.Fatal("no acceptance audit line for the message")
	}

	// The v1 exception is over for a node that holds v2: a v1 successor is
	// refused on install.
	b.B.KillDaemon()
	unsigned := filepath.Join(b.Dir, "roster.unsigned.json")
	v1 := filepath.Join(b.Dir, "roster.v1.json")
	so, se, code := b.B.Run("roster", "sign", "--key", filepath.Join(b.Dir, "coordinator.key"),
		"--in", unsigned, "--out", v1, "--prev", filepath.Join(b.B.Dir, "roster", "current.json"),
		"--data-dir", filepath.Join(b.Dir, "nowhere"))
	if code != 0 {
		t.Fatalf("signing a v1 successor: exit %d: %s%s", code, so, se)
	}
	// The command says it is deprecated while it does it.
	if !strings.Contains(se, "DEPRECATED") {
		t.Errorf("signing a v1 roster did not warn: %s", se)
	}
	_, se, code = b.B.Run("roster", "install", v1)
	if code == 0 {
		t.Fatalf("a v1 roster was installed over a v2 one: %s", se)
	}
	if !strings.Contains(se, "v1 exception is over") {
		t.Errorf("refusal = %q; want it to name the end of the v1 exception", se)
	}
	if got := readRosterFile(t, filepath.Join(b.B.Dir, "roster", "current.json")); got.Seq != cur.Seq {
		t.Errorf("the refused v1 roster changed the current roster to seq %d", got.Seq)
	}
	t.Logf("v2 PASS: roster_v=%d signers=%v epoch=%d; message %s accepted; durability=full in peers and audit; v1 successor refused",
		cur.RosterV, ids, cur.Epoch, id)
}
