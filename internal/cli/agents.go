package cli

// a2a agent keygen | list (batch nineteen, part B).
//
// One key per agent per host: `agent keygen` enrols an agent's own signing key,
// `agent list` says which agents have one, since when, and whether the signed
// roster pins it. Both go through the daemon, because the keys live in the data
// directory the daemon owns: on a root daemon the operator cannot write them,
// and a key the daemon does not know about is not one it can sign with.

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/opview"
	"github.com/mmini-bot/a2a/internal/roster"
)

func runAgent(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a agent keygen --agent <id> | list [--json] | token --scope <principal>")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "keygen":
		return runAgentKeygen(rest, stdout, stderr)
	case "list":
		return runAgentList(rest, stdout, stderr)
	case "token":
		return runAgentToken(rest, stdout, stderr)
	default:
		return usageErr("unknown agent subcommand %q (only: keygen, list, token)", sub)
	}
}

// runAgentToken mints the local bearer that names exactly one principal. It is
// an extension of the existing `a2a agent` seam rather than a parallel command:
// keygen makes an agent's signing key, token makes the bearer that speaks for
// a principal.
//
// The installed, verified roster decides what may be minted. A principal the
// roster does not name is refused, and the refusal names the principals
// `a2a roster agents --json` does name, because a bearer for an unlisted
// identity is a refused start waiting to happen. The secret is written to its
// file and never returned: stdout and stderr carry only the principal and the
// path.
func runAgentToken(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("agent token", stderr)
	scopeArg := fs.String("scope", "", "the one principal this bearer names: human:<id>, agent:<node>/<name>; operator is not minted here")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if strings.TrimSpace(*scopeArg) == "" {
		return usageErr("usage: a2a agent token --scope human:<id> | agent:<node>/<name>")
	}
	sc, err := agenttok.ParseScope(*scopeArg)
	if err != nil {
		return usageErr("--scope: %v", err)
	}
	if sc.Kind == agenttok.KindLegacy {
		return withCode(ExitRejected, fmt.Errorf("--scope operator: the legacy operator bearer is run/api.token, which the daemon creates and owns; "+
			"minting it here would change the credential every adapter already reads. Mint a human or an agent scope instead"))
	}
	cfg, err := config.Load(*dd)
	if err != nil {
		return err
	}
	doc, err := opview.Roster(*dd)
	if err != nil {
		return err
	}
	if !doc.Verified {
		return withCode(ExitRejected, fmt.Errorf("the installed roster at %s does not verify against this node's pinned keys: %s",
			doc.Path, doc.VerifyError))
	}
	r, err := roster.Parse(doc.Document)
	if err != nil {
		return err
	}
	if err := tokenScopeProblem(r, cfg.NodeID, sc); err != nil {
		return withCode(ExitRejected, err)
	}
	path, err := agenttok.Mint(*dd, sc)
	if err != nil {
		return err
	}
	if *js {
		return printJSON(stdout, struct {
			Principal string `json:"principal"`
			Path      string `json:"path"`
			Mode      string `json:"mode"`
		}{sc.Principal(), path, "0600"})
	}
	fmt.Fprintf(stdout, "principal: %s\n", sc.Principal())
	fmt.Fprintf(stdout, "token file: %s (mode 0600)\n", path)
	fmt.Fprintf(stderr, "the bearer names exactly one principal; a running daemon loads it at start-up (restart the service if it is already up)\n")
	return nil
}

// tokenScopeProblem is the roster check a mint must pass. It names the
// principals the installed roster does name, in the same flat form
// `a2a roster agents --json` prints, so the operator can fix the roster or the
// scope without guessing.
func tokenScopeProblem(r *roster.Roster, nodeID string, sc agenttok.Scope) error {
	names := make([]string, 0)
	for _, p := range principals(r) {
		if p.Kind == "human" {
			names = append(names, "human:"+p.ID)
		} else {
			names = append(names, "agent:"+p.ID)
		}
	}
	known := strings.Join(names, ", ")
	if known == "" {
		known = "none"
	}
	switch sc.Kind {
	case agenttok.KindHuman:
		for _, h := range r.Humans {
			if h.ID == sc.ID {
				return nil
			}
		}
		return fmt.Errorf("roster seq %d does not name human %q in roster.humans; a2a roster agents --json names: %s", r.Seq, sc.ID, known)
	case agenttok.KindAgent:
		if sc.Node() != nodeID {
			return fmt.Errorf("--scope names agent %q on node %q, but this data directory is node %q: an agent bearer belongs on its own node",
				sc.Name(), sc.Node(), nodeID)
		}
		if node, ok := r.Lookup(nodeID); ok {
			for _, a := range node.Agents {
				if a == sc.Name() {
					return nil
				}
			}
		}
		return fmt.Errorf("roster seq %d does not give node %q agent %q; a2a roster agents --json names: %s", r.Seq, nodeID, sc.Name(), known)
	}
	return fmt.Errorf("%s is not a mintable principal", sc.Describe())
}

func runAgentKeygen(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("agent keygen", stderr)
	agent := fs.String("agent", "", "the agent to enrol (must be in this node's roster agent scope)")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *agent == "" {
		return usageErr("usage: a2a agent keygen --agent <id>")
	}
	var resp localapi.AgentKeygenResponse
	if err := daemonPost(*dd, "/local/v1/agents/keygen", &localapi.AgentKeygenRequest{Agent: *agent}, &resp); err != nil {
		return err
	}
	if *js {
		return printJSON(stdout, resp)
	}
	fmt.Fprintf(stdout, "agent %s: key %s created %s\n", resp.Agent, resp.KeyID, resp.Since)
	fmt.Fprintf(stdout, "public key: %s\n", resp.SignKey)
	if resp.Note != "" {
		fmt.Fprintf(stdout, "note: %s\n", resp.Note)
	}
	fmt.Fprintf(stdout, "pin it in a signed roster as: \"agent_keys\": {\"%s\": \"%s\"}\n", resp.Agent, resp.SignKey)
	return nil
}

func runAgentList(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("agent list", stderr)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	var v opview.AgentsView
	found, why, err := daemonFirst(*dd, &v, "/local/v1/agents", 0)
	if err != nil {
		return err
	}
	if !found {
		read, rerr := opview.Agents(*dd)
		if rerr != nil {
			return directReadFailure(*dd, why, rerr)
		}
		v = read
		directReadNote(stderr, *dd, why)
	}
	if *js {
		return printJSON(stdout, v)
	}
	tw := tabwriter.NewWriter(stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "AGENT\tKEY\tSINCE\tPINNED\tHOST KEY\tTOKEN")
	for _, a := range v.Agents {
		key := a.KeyID
		if key == "" {
			key = "-"
		}
		pinned := "no"
		if a.Pinned {
			pinned = "yes"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%v\t%v\n", a.Agent, key, orDash(a.Since), pinned, a.OnHostKey, a.HasToken)
		if a.Note != "" {
			fmt.Fprintf(tw, "\t! %s\n", a.Note)
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if v.OnHostKey > 0 {
		fmt.Fprintf(stdout, "%d agent(s) still on the host key", v.OnHostKey)
		if v.RequireAgentKeys {
			fmt.Fprintf(stdout, " (require_agent_keys is set: sending as them is refused)\n")
		} else {
			fmt.Fprintf(stdout, " (enrol each with a2a agent keygen --agent <id>)\n")
		}
	}
	return nil
}
