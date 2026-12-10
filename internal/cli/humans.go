package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/opview"
	"github.com/mmini-bot/a2a/internal/roster"
)

// A roster names two kinds of principal (SPEC 2, principals): a human, at the
// top level because a person is not a property of a machine, and an agent,
// named by the one node that hosts it. Enrolment edits the unsigned draft that
// `roster sign` reads; nothing here signs or installs a roster.

// principal is one line of `a2a roster agents --json`, the flat list a guard
// reads to decide whether a sender is a person. ID is the principal id -
// "alice", or "node-b/responder" - and Node is the agent's host or the human's
// advisory home, so a caller never has to split the id to know who is where.
// Key is the pinned signing key; a principal without one is still on a host
// key, which is the migration state and exactly today's behaviour.
type principal struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Node string `json:"node,omitempty"`
	Key  string `json:"key,omitempty"`
}

// principals flattens the roster's two sections into one list. Humans come
// first in id order, then agents in principal-id order, so the output is
// deterministic and a guard can diff it.
func principals(r *roster.Roster) []principal {
	out := make([]principal, 0, len(r.Humans))
	humans := append([]roster.Human(nil), r.Humans...)
	sort.Slice(humans, func(i, j int) bool { return humans[i].ID < humans[j].ID })
	for _, h := range humans {
		out = append(out, principal{Kind: "human", ID: h.ID, Node: h.Home, Key: h.SignKey})
	}
	var agents []principal
	for _, n := range r.Nodes {
		for _, a := range n.Agents {
			k, _ := n.AgentKey(a)
			agents = append(agents, principal{Kind: "agent", ID: n.ID + "/" + a, Node: n.ID, Key: k})
		}
	}
	sort.Slice(agents, func(i, j int) bool { return agents[i].ID < agents[j].ID })
	return append(out, agents...)
}

// defaultDraft is the unsigned roster `roster sign --in` is meant to read.
// Keeping one conventional name means enrolment and signing cannot drift onto
// two different files by accident.
func defaultDraft(dataDir string) string { return filepath.Join(dataDir, "roster", "draft.json") }

// draftFile is an unsigned roster document on disk. Only "nodes" and "humans"
// are edited; every other member (limits, a prepared seq/prev) is carried
// through as raw JSON, so an edit cannot silently drop a field nobody meant to
// touch.
type draftFile struct {
	path string
	doc  map[string]json.RawMessage
}

func readDraft(path string) (*draftFile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("no draft roster at %s: write one ({\"nodes\":[...]}) or name one with --in", path)
		}
		return nil, err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%s: not a roster draft: %v", path, err)
	}
	for _, member := range []string{"sig", "sigs"} {
		raw, ok := doc[member]
		if !ok {
			continue
		}
		var one string
		if json.Unmarshal(raw, &one) == nil && one != "" {
			return nil, signedDraftRefusal(path)
		}
		var many []json.RawMessage
		if json.Unmarshal(raw, &many) == nil && len(many) > 0 {
			return nil, signedDraftRefusal(path)
		}
	}
	return &draftFile{path: path, doc: doc}, nil
}

func signedDraftRefusal(path string) error {
	return withCode(ExitRejected, fmt.Errorf("%s carries signatures: enrol into the unsigned draft, never a signed roster (editing it would leave a signature over different bytes)", path))
}

func (d *draftFile) decode(member string, v any) error {
	raw, ok := d.doc[member]
	if !ok {
		return nil
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("%s: %s: %v", d.path, member, err)
	}
	return nil
}

func (d *draftFile) nodes() ([]roster.Node, error) {
	var nodes []roster.Node
	if err := d.decode("nodes", &nodes); err != nil {
		return nil, err
	}
	return nodes, nil
}

func (d *draftFile) humans() ([]roster.Human, error) {
	var humans []roster.Human
	if err := d.decode("humans", &humans); err != nil {
		return nil, err
	}
	return humans, nil
}

func (d *draftFile) set(member string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if d.doc == nil {
		d.doc = map[string]json.RawMessage{}
	}
	d.doc[member] = raw
	return nil
}

func (d *draftFile) write() error {
	b, err := json.MarshalIndent(d.doc, "", "  ")
	if err != nil {
		return err
	}
	if _, err := fsutil.WriteFileAtomic(d.path, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return nil
}

func rosterHuman(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a roster human keygen|add ...")
	}
	switch args[0] {
	case "keygen":
		return humanKeygen(args[1:], stdout, stderr)
	case "add":
		return humanAdd(args[1:], stdout, stderr)
	}
	return usageErr("unknown roster human subcommand %q", args[0])
}

// humanKeygen writes a person's Ed25519 private key (PKCS8 PEM, mode 0600) and
// prints the roster entry that enrols the public half. The private key never
// travels in the roster, and it is written before the entry is printed so a
// caller cannot record a public key whose private half was lost.
func humanKeygen(args []string, stdout, stderr io.Writer) error {
	fs, dd, _ := newFlags("roster human keygen", stderr)
	id := fs.String("id", "", "human id: [a-z0-9][a-z0-9_-]{1,31}")
	display := fs.String("display", "", "display name recorded in the roster (advisory)")
	home := fs.String("home", "", "node this person usually acts from (advisory, never authority)")
	out := fs.String("out", "", "private key file to create, mode 0600 (default <data-dir>/keys/human-<id>.pem)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *id == "" {
		return usageErr("--id is required")
	}
	if !roster.ValidHumanID(*id) {
		return usageErr("--id %q is not a human id: [a-z0-9][a-z0-9_-]{1,31}", *id)
	}
	path := *out
	if path == "" {
		path = filepath.Join(*dd, "keys", "human-"+*id+".pem")
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
	}
	pub, err := identity.GenerateCoordinatorKey(path)
	if err != nil {
		return withCode(ExitRejected, err)
	}
	entry, err := json.MarshalIndent(roster.Human{ID: *id, Display: *display, Home: *home, SignKey: pub}, "", "  ")
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, string(entry))
	fmt.Fprintf(stderr, "wrote the private key to %s (mode 0600); the roster entry above carries only the public key\n", path)
	return nil
}

func humanAdd(args []string, stdout, stderr io.Writer) error {
	fs, dd, _ := newFlags("roster human add", stderr)
	id := fs.String("id", "", "human id: [a-z0-9][a-z0-9_-]{1,31}")
	display := fs.String("display", "", "display name recorded in the roster (advisory)")
	home := fs.String("home", "", "node this person usually acts from (advisory, never authority)")
	signKey := fs.String("sign-key", "", "the person's Ed25519 public key, ed25519:<hex> or base64 of 32 bytes")
	in := fs.String("in", "", "unsigned draft roster to edit (default <data-dir>/roster/draft.json)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *id == "" {
		return usageErr("--id is required")
	}
	if !roster.ValidHumanID(*id) {
		return usageErr("--id %q is not a human id: [a-z0-9][a-z0-9_-]{1,31}", *id)
	}
	path := *in
	if path == "" {
		path = defaultDraft(*dd)
	}
	d, err := readDraft(path)
	if err != nil {
		return err
	}
	humans, err := d.humans()
	if err != nil {
		return err
	}
	for _, h := range humans {
		if h.ID == *id {
			return withCode(ExitRejected, fmt.Errorf("human %q is already in %s: the roster refuses duplicate principal ids", *id, path))
		}
	}
	nodes, err := d.nodes()
	if err != nil {
		return err
	}
	entry := roster.Human{ID: *id, Display: *display, Home: *home}
	if *signKey != "" {
		pub, err := roster.ParseHumanSignKey(*signKey)
		if err != nil {
			return usageErr("--sign-key: %v", err)
		}
		entry.SignKey = identity.SignKeyString(pub)
	}
	humans = append(humans, entry)
	if err := roster.CheckHumans(&roster.Roster{Nodes: nodes, Humans: humans}); err != nil {
		return withCode(ExitRejected, err)
	}
	if err := d.set("humans", humans); err != nil {
		return err
	}
	if err := d.write(); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "added human %q to %s (humans now %d); unsigned: sign with `a2a roster sign --in %s`\n", *id, path, len(humans), path)
	return nil
}

func rosterAgent(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a roster agent add ...")
	}
	switch args[0] {
	case "add":
		return agentAdd(args[1:], stdout, stderr)
	}
	return usageErr("unknown roster agent subcommand %q", args[0])
}

// agentAdd appends an agent identity to the one node that hosts it, and pins
// its own key when one is given. Enrolling twice is the same as once: the
// roster lists an agent on a node once or not at all.
func agentAdd(args []string, stdout, stderr io.Writer) error {
	fs, dd, _ := newFlags("roster agent add", stderr)
	node := fs.String("node", "", "node that hosts the agent")
	agent := fs.String("agent", "", "agent name: lowercase letters, digits, dot, dash, underscore")
	signKey := fs.String("sign-key", "", "the agent's own Ed25519 public key, ed25519:<hex> (default: the node host key)")
	in := fs.String("in", "", "unsigned draft roster to edit (default <data-dir>/roster/draft.json)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *node == "" || *agent == "" {
		return usageErr("--node and --agent are required")
	}
	if !identity.ValidAgentName(*agent) {
		return usageErr("--agent %q is not an agent name: lowercase letters, digits, dot, dash, underscore; 1-64 characters", *agent)
	}
	path := *in
	if path == "" {
		path = defaultDraft(*dd)
	}
	d, err := readDraft(path)
	if err != nil {
		return err
	}
	nodes, err := d.nodes()
	if err != nil {
		return err
	}
	idx := -1
	for i := range nodes {
		if nodes[i].ID == *node {
			idx = i
			break
		}
	}
	if idx < 0 {
		return withCode(ExitRejected, fmt.Errorf("%s names no node %q: an agent belongs to exactly one host, and a host the roster does not name cannot have one", path, *node))
	}
	changed := false
	if !nodes[idx].HasAgent(*agent) {
		nodes[idx].Agents = append(nodes[idx].Agents, *agent)
		changed = true
	}
	if *signKey != "" {
		pub, err := identity.ParseSignKey(*signKey)
		if err != nil {
			return usageErr("--sign-key: %v", err)
		}
		want := identity.SignKeyString(pub)
		if nodes[idx].AgentKeys == nil {
			nodes[idx].AgentKeys = map[string]string{}
		}
		if nodes[idx].AgentKeys[*agent] != want {
			nodes[idx].AgentKeys[*agent] = want
			changed = true
		}
	}
	if err := roster.CheckAgents(&roster.Roster{Nodes: nodes}); err != nil {
		return withCode(ExitRejected, err)
	}
	if !changed {
		fmt.Fprintf(stdout, "agent %q is already on node %q in %s; nothing changed\n", *agent, *node, path)
		return nil
	}
	if err := d.set("nodes", nodes); err != nil {
		return err
	}
	if err := d.write(); err != nil {
		return err
	}
	keyNote := ""
	if _, ok := nodes[idx].AgentKey(*agent); ok {
		keyNote = " with its own key pinned"
	}
	fmt.Fprintf(stdout, "added agent %q to node %q%s in %s; unsigned: sign with `a2a roster sign --in %s`\n", *agent, *node, keyNote, path, path)
	return nil
}

// rosterAgents prints the principals of the installed, verified roster: the
// flat list is what an authorship check reads, so it must come from signed
// bytes and nothing else.
func rosterAgents(dataDir string, js bool, stdout io.Writer) error {
	doc, err := opview.Roster(dataDir)
	if err != nil {
		return err
	}
	if !doc.Verified {
		return withCode(ExitRejected, fmt.Errorf("the installed roster at %s does not verify against this node's pinned keys: %s", doc.Path, doc.VerifyError))
	}
	r, err := roster.Parse(doc.Document)
	if err != nil {
		return err
	}
	list := principals(r)
	if js {
		return printJSON(stdout, list)
	}
	for _, p := range list {
		node := p.Node
		if node == "" {
			node = "-"
		}
		key := p.Key
		if key == "" {
			key = "-"
		}
		fmt.Fprintf(stdout, "%s\t%s\tnode=%s\tkey=%s\n", p.Kind, p.ID, node, key)
	}
	return nil
}
