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
	"text/tabwriter"

	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/opview"
)

func runAgent(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a agent keygen --agent <id> | list [--json]")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "keygen":
		return runAgentKeygen(rest, stdout, stderr)
	case "list":
		return runAgentList(rest, stdout, stderr)
	default:
		return usageErr("unknown agent subcommand %q (only: keygen, list)", sub)
	}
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
