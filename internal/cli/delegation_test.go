package cli

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/delegation"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/roster"
	"github.com/mmini-bot/a2a/internal/store"
)

// delegationFixture is a node with a pinned captain key, one roster holding
// four node ids, and a two-hop delegation chain stored in its ledger.
type delegationFixture struct {
	dd      string
	grantID string
	first   string // steward -> w1
	second  string // w1 -> w2
}

func signKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, sk
}

func encKeyString(t *testing.T) string {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return "x25519:" + hexOf(k.PublicKey().Bytes())
}

func hexOf(b []byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, hexdigits[c>>4], hexdigits[c&0xf])
	}
	return string(out)
}

// cliRosterFacts is the fixture's view of the one roster it installs: who was a
// member at seq 1, and that no other sequence exists.
type cliRosterFacts struct {
	seq     uint64
	members map[string]bool
	keeper  string
	pubs    map[string]ed25519.PublicKey
}

func (f cliRosterFacts) MemberAt(seq uint64, node string) (bool, bool) {
	if seq != f.seq {
		return false, false
	}
	return f.members[node], true
}

func (f cliRosterFacts) CurrentSeq() uint64 { return f.seq }

// KeeperAt is who the installed roster designates: the fixture makes one node
// the Keeper (batch twenty, item 4).
func (f cliRosterFacts) KeeperAt(seq uint64) (string, bool) {
	if seq != f.seq {
		return "", false
	}
	return f.keeper, true
}

// KeyAt is the key the installed roster pins for a node.
func (f cliRosterFacts) KeyAt(seq uint64, node string) (ed25519.PublicKey, bool) {
	if seq != f.seq || !f.members[node] {
		return nil, false
	}
	p, ok := f.pubs[node]
	return p, ok
}

func buildDelegationFixture(t *testing.T) *delegationFixture {
	t.Helper()
	captainPub, captainSK := signKey(t)
	matePub, mateSK := signKey(t)
	dd := t.TempDir()
	var out, errb bytes.Buffer
	if code := Run([]string{"init", "--data-dir", dd, "--node", "a",
		"--coordinator-key", "ed25519:" + hexOf(captainPub),
		"--mate-key", "ed25519:" + hexOf(matePub)}, &out, &errb); code != ExitOK {
		t.Fatalf("init: exit %d, stderr %q", code, errb.String())
	}
	var self roster.Node
	if err := json.Unmarshal(out.Bytes(), &self); err != nil {
		t.Fatalf("init output is not the node entry: %v\n%s", err, out.String())
	}

	pubs := map[string]ed25519.PublicKey{"a": selfSignKey(t, dd)}
	sks := map[string]ed25519.PrivateKey{}
	for _, id := range []string{"keeper", "steward", "w1", "w2"} {
		p, s := signKey(t)
		pubs[id], sks[id] = p, s
	}
	var nodes []roster.Node
	nodes = append(nodes, self)
	for _, id := range []string{"keeper", "steward", "w1", "w2"} {
		nodes = append(nodes, roster.Node{ID: id, SignKey: "ed25519:" + hexOf(pubs[id]), EncKey: encKeyString(t), Listen: []string{}})
	}
	// A v2 roster signed by the routine pair: a fresh node refuses a v1
	// roster (batch eleven, item 1).
	raw, err := roster.Sign(&roster.Roster{Nodes: nodes},
		[]roster.Signer{{KeyID: roster.KeyCaptain, Key: captainSK}, {KeyID: roster.KeyMate, Key: mateSK}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	rf := filepath.Join(dd, "roster.json")
	if err := os.WriteFile(rf, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if code := Run([]string{"roster", "install", rf, "--data-dir", dd}, &out, &errb); code != ExitOK {
		t.Fatalf("roster install: exit %d, stdout %q stderr %q", code, out.String(), errb.String())
	}

	lookup := func(id string) (ed25519.PublicKey, bool) { p, ok := pubs[id]; return p, ok }
	led, err := delegation.Open(dd, lookup, func(map[string]any) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	// The ledger checks every authorisation against the roster it names; this
	// fixture installs one roster, seq 1, with these nodes.
	facts := cliRosterFacts{seq: 1, members: map[string]bool{}, keeper: "keeper", pubs: pubs}
	for id := range pubs {
		facts.members[id] = true
	}
	led.SetRosterFacts(facts)
	// The ordered ladder this fixture uses; the package does not decide policy.
	led.SetClearance(func(data, worker string) error {
		if data == "" || worker == "" || data != worker {
			return fmt.Errorf("clearance %q does not cover %q", worker, data)
		}
		return nil
	})
	exp := ids.Format(time.Now().Add(time.Hour))
	g := &delegation.Grant{Keeper: "keeper", Requester: "steward", Purpose: "quarterly audit",
		Dataset: "audit", Slice: delegation.Slice{Blobs: []string{"sha256:aa"}}, RosterSeq: 1,
		ExpiresAt: exp, Redelegate: true, Allow: []string{"w1", "w2"}}
	gb, err := delegation.SignGrant(g, sks["keeper"])
	if err != nil {
		t.Fatal(err)
	}
	gid, err := led.AddGrant(gb)
	if err != nil {
		t.Fatal(err)
	}
	r1 := &delegation.Record{Grant: gid, Delegator: "steward", Worker: "w1", Purpose: "quarterly audit",
		Slice: delegation.Slice{Blobs: []string{"sha256:aa"}}, DataLabel: "internal", WorkerClearance: "internal"}
	r1b, err := delegation.SignRecord(r1, sks["steward"])
	if err != nil {
		t.Fatal(err)
	}
	id1, err := led.Delegate(r1b, "", "")
	if err != nil {
		t.Fatal(err)
	}
	r2 := &delegation.Record{Grant: gid, Parent: id1, Delegator: "w1", Worker: "w2", Purpose: "quarterly audit",
		Slice: delegation.Slice{Blobs: []string{"sha256:aa"}}, DataLabel: "internal", WorkerClearance: "internal", Persist: true}
	r2b, err := delegation.SignRecord(r2, sks["w1"])
	if err != nil {
		t.Fatal(err)
	}
	id2, err := led.Delegate(r2b, "", "")
	if err != nil {
		t.Fatal(err)
	}

	// The message the operator asks about carries the record id in its signed
	// envelope: that is the link between a message and its chain.
	st, err := store.Open(dd)
	if err != nil {
		t.Fatal(err)
	}
	env, err := json.Marshal(map[string]any{
		"v": 1, "msg_id": "0190c", "from": "w1", "to": "w2", "kind": "msg.task",
		"delegation": id2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutOut(&store.OutRecord{MsgID: "0190c", Peer: "w2", Kind: envelope.KindTask,
		State: envelope.Queued, PayloadHash: "sha256:bbbb", Envelope: env}); err != nil {
		t.Fatal(err)
	}
	return &delegationFixture{dd: dd, grantID: gid, first: id1, second: id2}
}

// selfSignKey reads this node's roster signing key back out of its key file.
func selfSignKey(t *testing.T, dd string) ed25519.PublicKey {
	t.Helper()
	keys, err := identity.Load(dd)
	if err != nil {
		t.Fatal(err)
	}
	return keys.Sign.Public().(ed25519.PublicKey)
}

func TestDelegationShowPrintsTheWholeChain(t *testing.T) {
	f := buildDelegationFixture(t)
	var out, errb bytes.Buffer
	if code := Run([]string{"delegation", "show", "0190c", "--data-dir", f.dd}, &out, &errb); code != ExitOK {
		t.Fatalf("delegation show: exit %d, stderr %q", code, errb.String())
	}
	text := out.String()
	t.Logf("a2a delegation show:\n%s", text)
	for _, want := range []string{"requester: steward", "keeper=keeper", f.first, f.second,
		"steward -> w1", "w1 -> w2", "worker: w2", "persist"} {
		if !bytes.Contains(out.Bytes(), []byte(want)) {
			t.Errorf("the chain does not show %q:\n%s", want, text)
		}
	}

	out.Reset()
	errb.Reset()
	if code := Run([]string{"delegation", "show", "0190c", "--data-dir", f.dd, "--json"}, &out, &errb); code != ExitOK {
		t.Fatalf("--json: exit %d, stderr %q", code, errb.String())
	}
	var rep struct {
		MsgID     string `json:"msg_id"`
		Record    string `json:"record"`
		Requester string `json:"requester"`
		Grant     struct {
			ID      string   `json:"id"`
			Keeper  string   `json:"keeper"`
			Purpose string   `json:"purpose"`
			Expires string   `json:"expires_at"`
			Redeleg bool     `json:"redelegate"`
			Allow   []string `json:"allow"`
		} `json:"grant"`
		Steps []struct {
			Record    string           `json:"record"`
			Delegator string           `json:"delegator"`
			Worker    string           `json:"worker"`
			Persist   bool             `json:"persist"`
			Slice     delegation.Slice `json:"slice"`
		} `json:"steps"`
		Worker  string `json:"worker"`
		Persist bool   `json:"persist"`
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("--json is not JSON: %v\n%s", err, out.String())
	}
	if rep.MsgID != "0190c" || rep.Record != f.second || rep.Requester != "steward" || rep.Worker != "w2" {
		t.Errorf("chain ends are wrong: %+v", rep)
	}
	if rep.Grant.ID != f.grantID || rep.Grant.Keeper != "keeper" || !rep.Grant.Redeleg {
		t.Errorf("grant is wrong: %+v", rep.Grant)
	}
	if len(rep.Steps) != 2 || rep.Steps[0].Delegator != "steward" || rep.Steps[1].Worker != "w2" {
		t.Fatalf("steps are wrong: %+v", rep.Steps)
	}
	if len(rep.Steps[1].Slice.Blobs) != 1 || rep.Steps[1].Slice.Blobs[0] != "sha256:aa" || !rep.Steps[1].Persist {
		t.Errorf("the handed-over slice or its persistence is wrong: %+v", rep.Steps[1])
	}
	if !rep.Persist {
		t.Error("the overall persistence answer is false although the last hop persists")
	}
}

// A missing link is named, and no partial chain is printed: half a chain read
// as a whole is worse than no chain.
func TestDelegationShowNamesTheMissingLink(t *testing.T) {
	f := buildDelegationFixture(t)
	// Remove the middle record: the last hop still exists, its parent does not.
	path := filepath.Join(f.dd, "state", "delegation", "records", trimSHA(f.first)+".json")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	code := Run([]string{"delegation", "show", "0190c", "--data-dir", f.dd}, &out, &errb)
	if code == ExitOK {
		t.Fatalf("a chain with a missing link was printed as whole:\n%s", out.String())
	}
	if out.Len() != 0 {
		t.Errorf("a partial chain was printed on stdout: %q", out.String())
	}
	msg := errb.String()
	t.Logf("stderr: %s", msg)
	if !bytes.Contains([]byte(msg), []byte(f.first)) || !bytes.Contains([]byte(msg), []byte("no record")) {
		t.Errorf("the error does not name the missing record %s: %s", f.first, msg)
	}
}

func trimSHA(id string) string {
	const p = "sha256:"
	if len(id) > len(p) && id[:len(p)] == p {
		return id[len(p):]
	}
	return id
}

// A tampered hop is refused by name, not shown as if it verified.
func TestDelegationShowRefusesATamperedHop(t *testing.T) {
	f := buildDelegationFixture(t)
	path := filepath.Join(f.dd, "state", "delegation", "records", trimSHA(f.second)+".json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	sig, _ := base64.StdEncoding.DecodeString(m["sig"].(string))
	sig[0] ^= 0xff
	m["sig"] = base64.StdEncoding.EncodeToString(sig)
	b, _ = json.Marshal(m)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := Run([]string{"delegation", "show", "0190c", "--data-dir", f.dd}, &out, &errb); code == ExitOK {
		t.Fatalf("a tampered hop was shown as verified:\n%s", out.String())
	}
	if !bytes.Contains(errb.Bytes(), []byte(f.second)) || !bytes.Contains(errb.Bytes(), []byte("signature")) {
		t.Errorf("the error does not name the hop and the reason: %s", errb.String())
	}
	if out.Len() != 0 {
		t.Errorf("a partial chain was printed on stdout: %q", out.String())
	}
}

// A message whose envelope names no record is told so, in those words.
func TestDelegationShowSaysWhenTheMessageNamesNoRecord(t *testing.T) {
	f := buildDelegationFixture(t)
	st, err := store.Open(f.dd)
	if err != nil {
		t.Fatal(err)
	}
	env, _ := json.Marshal(map[string]any{"v": 1, "msg_id": "0190d", "from": "w1", "to": "w2", "kind": "msg.task"})
	if err := st.PutOut(&store.OutRecord{MsgID: "0190d", Peer: "w2", Kind: envelope.KindTask,
		State: envelope.Queued, PayloadHash: "sha256:cccc", Envelope: env}); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := Run([]string{"delegation", "show", "0190d", "--data-dir", f.dd}, &out, &errb); code == ExitOK {
		t.Fatalf("a message with no delegation record was answered as if it had one:\n%s", out.String())
	}
	if !bytes.Contains(errb.Bytes(), []byte("no delegation record")) {
		t.Errorf("the error does not say the message names no record: %s", errb.String())
	}
}

func TestDelegationLedgerJSONPreservesLaggingCheckpoint(t *testing.T) {
	f := buildDelegationFixture(t)
	dir := filepath.Join(f.dd, "state", "delegation")
	initial, err := delegation.InspectJournal(dir)
	if err != nil || len(initial.Sequence) != 3 {
		t.Fatalf("expected three committed entries, got %+v, %v", initial, err)
	}
	head := filepath.Join(dir, "ledger.head.json")
	checkpoint := fmt.Sprintf(`{"entries":1,"tip":%q}`, initial.Sequence[0].Hash)
	if err := os.WriteFile(head, []byte(checkpoint), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, stderr := runCLI(t, "delegation", "ledger", "--data-dir", f.dd, "--json")
	var rep delegation.JournalReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil || code != ExitOK {
		t.Fatalf("ledger --json: exit %d, error %v, stdout %q, stderr %q", code, err, out, stderr)
	}
	if !rep.Intact || rep.Head != 1 || rep.HeadTip != initial.Sequence[0].Hash ||
		rep.Entries != 3 || rep.Tip != initial.Sequence[2].Hash {
		t.Fatalf("expected the observed checkpoint and the verified tip: %s", out)
	}
	if got, err := os.ReadFile(head); err != nil || string(got) != checkpoint {
		t.Fatalf("inspection changed the checkpoint: %s, %v", got, err)
	}
}

func TestDelegationLedgerReportsDocumentDamage(t *testing.T) {
	f := buildDelegationFixture(t)
	args := []string{"delegation", "ledger", "--data-dir", f.dd}
	code, out, stderr := runCLI(t, args...)
	if code != ExitOK || !strings.HasPrefix(out, "ledger intact: 3 entries, tip ") {
		t.Fatalf("intact ledger: exit %d, stdout %q, stderr %q", code, out, stderr)
	}

	dir := filepath.Join(f.dd, "state", "delegation")
	first := filepath.Join(dir, "records", trimSHA(f.first)+".json")
	second := filepath.Join(dir, "records", trimSHA(f.second)+".json")
	raw, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(first); err != nil {
		t.Fatal(err)
	}
	// A directory at the document path is unreadable even with elevated privileges.
	if err := os.Mkdir(first, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "grants", trimSHA(f.grantID)+".json")); err != nil {
		t.Fatal(err)
	}

	code, out, stderr = runCLI(t, args...)
	if code != ExitError || !strings.HasPrefix(out, "ledger DOES NOT VERIFY") {
		t.Fatalf("damaged ledger: exit %d, stdout %q, stderr %q", code, out, stderr)
	}
	for _, want := range []string{
		"missing document: entry 1 (" + f.grantID + ")",
		"unreadable document: entry 2 (" + f.first + ")",
		"document hash mismatch: entry 3 (" + f.second + ")",
		"1 missing, 1 unreadable, 1 with a hash mismatch",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("ledger output lacks %q:\n%s", want, out)
		}
	}

	code, out, stderr = runCLI(t, append(args, "--json")...)
	var rep delegation.JournalReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil || code != ExitError {
		t.Fatalf("ledger --json: exit %d, error %v, stdout %q, stderr %q", code, err, out, stderr)
	}
	if rep.Intact || !rep.Broken || len(rep.Missing) != 1 || !strings.Contains(rep.Missing[0], f.grantID) ||
		len(rep.Unreadable) != 1 || !strings.Contains(rep.Unreadable[0], f.first) ||
		len(rep.Mismatched) != 1 || !strings.Contains(rep.Mismatched[0], f.second) {
		t.Fatalf("incorrect document findings in JSON: %s", out)
	}
}
