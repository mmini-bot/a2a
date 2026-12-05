// Slice 1 of the principals design through the command line: a person and an
// agent are enrolled into the unsigned draft, and the installed roster's
// principals are printed as the flat list a guard reads. Nothing here signs or
// installs implicitly.

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/roster"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Run(args, &out, &errb)
	return code, out.String(), errb.String()
}

// writeDraft lays an unsigned draft on disk: two nodes, no people yet, and one
// member this command does not understand, which must survive every edit.
func writeDraft(t *testing.T, path string) []roster.Node {
	t.Helper()
	nodeKey, _ := signKey(t)
	otherKey, _ := signKey(t)
	nodes := []roster.Node{
		{ID: "a", SignKey: "ed25519:" + hexOf(nodeKey), EncKey: encKeyString(t), TLSSPKI: "sha256:" + strings.Repeat("11", 32), Listen: []string{}},
		{ID: "b", SignKey: "ed25519:" + hexOf(otherKey), EncKey: encKeyString(t), TLSSPKI: "sha256:" + strings.Repeat("22", 32), Listen: []string{}},
	}
	doc := map[string]any{"nodes": nodes, "limits": map[string]int{"sender_rps": 42}}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return nodes
}

func TestRosterHumanKeygen(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "mark.pem")
	code, out, errs := runCLI(t, "roster", "human", "keygen", "--id", "mark", "--display", "MaXiangHui",
		"--home", "mmini", "--out", keyFile, "--data-dir", dir)
	if code != ExitOK {
		t.Fatalf("keygen: exit %d, stderr %q", code, errs)
	}
	var h roster.Human
	if err := json.Unmarshal([]byte(out), &h); err != nil {
		t.Fatalf("keygen stdout is not a roster entry: %v\n%s", err, out)
	}
	if h.ID != "mark" || h.Display != "MaXiangHui" || h.Home != "mmini" {
		t.Fatalf("entry = %+v", h)
	}
	if _, err := roster.ParseHumanSignKey(h.SignKey); err != nil {
		t.Fatalf("printed sign_key does not parse: %v", err)
	}
	st, err := os.Stat(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode = %o, want 600", st.Mode().Perm())
	}
	if st.Size() == 0 {
		t.Fatal("private key file is empty")
	}
	// A key is never overwritten: silent re-keying loses signatures.
	if code, _, _ := runCLI(t, "roster", "human", "keygen", "--id", "mark", "--out", keyFile, "--data-dir", dir); code == ExitOK {
		t.Fatal("keygen overwrote an existing private key")
	}
	// The default location follows the data directory's keys/, so the entry
	// printed by a bare invocation points at a file that exists.
	code, out, errs = runCLI(t, "roster", "human", "keygen", "--id", "solo", "--data-dir", dir)
	if code != ExitOK {
		t.Fatalf("keygen default --out: exit %d, stderr %q", code, errs)
	}
	if _, err := os.Stat(filepath.Join(dir, "keys", "human-solo.pem")); err != nil {
		t.Fatalf("default key file not written: %v", err)
	}
	if code, _, _ := runCLI(t, "roster", "human", "keygen", "--id", "Bad", "--data-dir", dir); code != ExitUsage {
		t.Fatalf("invalid id exit = %d, want usage", code)
	}
}

func TestRosterHumanAndAgentAdd(t *testing.T) {
	dir := t.TempDir()
	draft := filepath.Join(dir, "draft.json")
	writeDraft(t, draft)
	humanKey, _ := signKey(t)
	humanKeyStr := "ed25519:" + hexOf(humanKey)
	agentKey, _ := signKey(t)
	agentKeyStr := "ed25519:" + hexOf(agentKey)

	code, out, errs := runCLI(t, "roster", "human", "add", "--id", "mark", "--display", "MaXiangHui",
		"--home", "a", "--sign-key", humanKeyStr, "--in", draft, "--data-dir", dir)
	if code != ExitOK {
		t.Fatalf("human add: exit %d, stderr %q", code, errs)
	}
	if !strings.Contains(out, `human "mark"`) || !strings.Contains(out, "unsigned") {
		t.Fatalf("human add did not say what changed: %q", out)
	}
	// A duplicate is a refusal, not a second entry.
	if code, _, _ := runCLI(t, "roster", "human", "add", "--id", "mark", "--in", draft, "--data-dir", dir); code != ExitRejected {
		t.Fatalf("duplicate human exit = %d, want rejected", code)
	}
	// An invalid id is refused before the file is opened.
	if code, _, _ := runCLI(t, "roster", "human", "add", "--id", "Mark", "--in", draft, "--data-dir", dir); code != ExitUsage {
		t.Fatalf("invalid human id exit = %d, want usage", code)
	}
	// A home the document does not name as a node is refused.
	if code, _, _ := runCLI(t, "roster", "human", "add", "--id", "other", "--home", "nope", "--in", draft, "--data-dir", dir); code != ExitRejected {
		t.Fatalf("unknown home exit = %d, want rejected", code)
	}

	code, out, errs = runCLI(t, "roster", "agent", "add", "--node", "a", "--agent", "responder",
		"--sign-key", agentKeyStr, "--in", draft, "--data-dir", dir)
	if code != ExitOK {
		t.Fatalf("agent add: exit %d, stderr %q", code, errs)
	}
	if !strings.Contains(out, `agent "responder"`) {
		t.Fatalf("agent add did not say what changed: %q", out)
	}
	// Enrolling twice is the same as once.
	code, out, _ = runCLI(t, "roster", "agent", "add", "--node", "a", "--agent", "responder",
		"--sign-key", agentKeyStr, "--in", draft, "--data-dir", dir)
	if code != ExitOK || !strings.Contains(out, "nothing changed") {
		t.Fatalf("second agent add: exit %d, %q", code, out)
	}
	// An agent belongs to a node the roster names.
	if code, _, _ := runCLI(t, "roster", "agent", "add", "--node", "nope", "--agent", "x", "--in", draft, "--data-dir", dir); code != ExitRejected {
		t.Fatalf("unknown node exit = %d, want rejected", code)
	}

	raw, err := os.ReadFile(draft)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Humans []roster.Human             `json:"humans"`
		Nodes  []roster.Node              `json:"nodes"`
		Limits map[string]json.RawMessage `json:"limits"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Humans) != 1 || doc.Humans[0].ID != "mark" || doc.Humans[0].SignKey != humanKeyStr {
		t.Fatalf("humans in the draft = %+v", doc.Humans)
	}
	var found bool
	for _, n := range doc.Nodes {
		if n.ID != "a" {
			continue
		}
		found = true
		if len(n.Agents) != 1 || n.Agents[0] != "responder" {
			t.Fatalf("node a agents = %v, want [responder]", n.Agents)
		}
		if n.AgentKeys["responder"] != agentKeyStr {
			t.Fatalf("node a agent key = %q, want %q", n.AgentKeys["responder"], agentKeyStr)
		}
	}
	if !found {
		t.Fatal("node a disappeared from the draft")
	}
	// Members the command does not edit are carried through untouched.
	if string(doc.Limits["sender_rps"]) != "42" {
		t.Fatalf("limits were lost by an enrolment edit: %s", doc.Limits["sender_rps"])
	}
}

func TestRosterHumanAddRefusesASignedRoster(t *testing.T) {
	dir := t.TempDir()
	_, k1 := signKey(t)
	_, k2 := signKey(t)
	raw, err := roster.Sign(&roster.Roster{Nodes: []roster.Node{{ID: "a", Listen: []string{}}}},
		[]roster.Signer{{KeyID: roster.KeyCaptain, Key: k1}, {KeyID: roster.KeyMate, Key: k2}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "signed.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errs := runCLI(t, "roster", "human", "add", "--id", "mark", "--in", path, "--data-dir", dir)
	if code != ExitRejected || !strings.Contains(errs, "signatures") {
		t.Fatalf("editing a signed roster: exit %d, stderr %q", code, errs)
	}
}

func TestRosterAgentsJSON(t *testing.T) {
	f := buildChainFixture(t)
	nodes := append([]roster.Node(nil), f.nodes...)
	agentKey, _ := signKey(t)
	agentKeyStr := "ed25519:" + hexOf(agentKey)
	humanKey, _ := signKey(t)
	for i := range nodes {
		switch nodes[i].ID {
		case "a":
			nodes[i].Agents = []string{"responder"}
			nodes[i].AgentKeys = map[string]string{"responder": agentKeyStr}
		case "b":
			nodes[i].Agents = []string{"watchdog"}
		}
	}
	r := &roster.Roster{
		Nodes:  nodes,
		Humans: []roster.Human{{ID: "mark", Display: "MaXiangHui", Home: "a", SignKey: "ed25519:" + hexOf(humanKey)}},
	}
	raw, err := roster.Sign(r, f.routinePair(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	signed := filepath.Join(t.TempDir(), "roster.json")
	if err := os.WriteFile(signed, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runCLI(t, "roster", "install", signed, "--data-dir", f.dd); code != ExitOK {
		t.Fatalf("install: exit %d, stderr %q", code, errs)
	}

	code, out, errs := runCLI(t, "roster", "agents", "--json", "--data-dir", f.dd)
	if code != ExitOK {
		t.Fatalf("roster agents: exit %d, stderr %q", code, errs)
	}
	var list []principal
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		t.Fatalf("roster agents --json is not a flat list: %v\n%s", err, out)
	}
	got := map[string]principal{}
	for _, p := range list {
		got[p.ID] = p
	}
	if len(list) != 3 {
		t.Fatalf("principals = %+v, want 3", list)
	}
	if p := got["mark"]; p.Kind != "human" || p.Node != "a" || p.Key == "" {
		t.Fatalf("human principal = %+v", p)
	}
	if p := got["a/responder"]; p.Kind != "agent" || p.Node != "a" || p.Key != agentKeyStr {
		t.Fatalf("agent principal = %+v", p)
	}
	if p := got["b/watchdog"]; p.Kind != "agent" || p.Node != "b" || p.Key != "" {
		t.Fatalf("keyless agent principal = %+v", p)
	}
	// Humans first, then agents: the order is stable for a guard that diffs.
	if list[0].Kind != "human" {
		t.Fatalf("humans are not first: %+v", list)
	}
}
