package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/secretfile"
)

// runApprove is the human's command (SPEC 8). It is the one place in this protocol
// where a person, not a policy, decides, and the command is built so that an agent
// cannot do it for them:
//
//   - it refuses unless stdin is a terminal, so nothing driven by a pipe or a model
//     can answer the confirmation;
//   - it asks for the approver key's passphrase, which is the human's alone;
//   - it prints the request it is about to approve, so the person reads what they are
//     deciding rather than a request id.
//
// No agent adapter exposes this command; a shell that can run it still cannot get
// past the two lines above without the person at the keyboard.
func runApprove(args []string, stdout, stderr io.Writer) error {
	return approveOn(args, os.Stdin, stdout, stderr)
}

// approveOn is runApprove with stdin injected, so the terminal check and the
// confirmation can be exercised without a terminal.
func approveOn(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("approve", stderr)
	decision := fs.String("decision", "", "grant or refuse")
	keyFile := fs.String("approver-key-file", "", "the approver key file (passphrase-encrypted)")
	passFile := fs.String("passphrase-file", "", "file holding the approver key's passphrase")
	tokenFile := fs.String("token-file", "", "bearer file")
	if len(args) == 0 {
		return usageErr("usage: a2a approve <request_id> --decision grant|refuse --approver-key-file <f> --passphrase-file <f>")
	}
	requestID := args[0]
	if _, err := parse(fs, args[1:]); err != nil {
		return err
	}
	if *decision != "grant" && *decision != "refuse" {
		return usageErr("--decision must be grant or refuse")
	}
	if *keyFile == "" || *passFile == "" {
		return usageErr("--approver-key-file and --passphrase-file are required")
	}

	// The terminal check comes before anything is read or signed. A command that can
	// be run from a pipe is a command an agent can run, and the point of this one is
	// that it is answered by a person.
	isTTY := false
	if f, ok := stdin.(*os.File); ok {
		if fi, err := f.Stat(); err == nil {
			isTTY = fi.Mode()&os.ModeCharDevice != 0
		}
	}
	if !isTTY {
		return withCode(ExitRejected,
			errors.New("a2a approve needs an interactive terminal: it is the human's decision, not an agent's"))
	}

	// Find the escalation this request id names. The approver's own inbox is the only
	// place a question can be answered from: answering one that was never asked would
	// be approving something nobody sent.
	c, err := clientWithToken(*dd, *tokenFile)
	if err != nil {
		return err
	}
	var rows []localapi.Message
	if err := c.Do("GET", "/local/v1/inbox?all=1", nil, &rows); err != nil {
		return err
	}
	var esc *access.Escalation
	var escFrom string
	for _, m := range rows {
		if m.Kind != access.KindEscalation {
			continue
		}
		var e access.Escalation
		if json.Unmarshal([]byte(m.Text), &e) != nil || e.RequestID != requestID {
			continue
		}
		esc, escFrom = &e, m.From
		break
	}
	if esc == nil {
		return withCode(ExitRejected,
			fmt.Errorf("no escalation for request %s is in this node's inbox: a question that was never asked cannot be answered", requestID))
	}

	// Show the person what they are deciding.
	req := esc.Request
	fmt.Fprintf(stdout, "request %s\n", req.RequestID)
	fmt.Fprintf(stdout, "  from      %s\n", escFrom)
	fmt.Fprintf(stdout, "  dataset   %s\n", req.Dataset)
	fmt.Fprintf(stdout, "  purpose   %s\n", req.Purpose)
	fmt.Fprintf(stdout, "  scope     %s\n", req.ScopeHash)
	fmt.Fprintf(stdout, "  note      %s\n", req.Note)
	fmt.Fprintf(stdout, "  asked by  %s (recommends %s)\n", esc.EscalatedBy, esc.Recommendation)
	fmt.Fprintf(stdout, "decision: %s\n", *decision)

	if !confirmOnTerminal(stdin, stdout, "approve this request? [y/N] ") {
		return withCode(ExitRejected, errors.New("not confirmed on the terminal; nothing was signed"))
	}

	pass, err := readPassphraseFile(*passFile)
	if err != nil {
		return err
	}
	sk, err := identity.LoadEd25519WithPassphrase(*keyFile, pass)
	if err != nil {
		return fmt.Errorf("approver key did not open: %w", err)
	}

	now := time.Now().UTC()
	a := access.ApprovalSigned{
		ApprovalID:    ids.UUIDv7(),
		RequestID:     req.RequestID,
		Requester:     access.Principal{Node: escFrom},
		Dataset:       req.Dataset,
		ScopeHash:     req.ScopeHash,
		Holder:        esc.EscalatedBy,
		DecidedByHost: esc.EscalatedBy,
		Decision:      *decision,
	}
	if *decision == "grant" {
		// The approval's window is the grant it authorises. An hour is short on
		// purpose: a person can always approve again, and an approval nobody has to
		// revisit is one that outlives the reason it was given for.
		a.NotBefore = ids.Format(now)
		a.NotAfter = ids.Format(now.Add(time.Hour))
	}
	if err := a.Sign(sk); err != nil {
		return err
	}
	if err := writeApproval(*dd, a); err != nil {
		return err
	}
	body, err := json.Marshal(a)
	if err != nil {
		return err
	}
	var resp localapi.SendResponse
	if err := c.Do("POST", "/local/v1/send", &localapi.SendRequest{
		To: esc.EscalatedBy, Kind: access.KindApproval, Text: string(body),
		ContentType: "application/json", DeadlineS: int64((24 * time.Hour).Seconds()),
	}, &resp); err != nil {
		return err
	}
	if *js {
		return printJSON(stdout, map[string]any{
			"approval_id": a.ApprovalID, "request_id": a.RequestID,
			"decision": a.Decision, "msg_id": resp.MsgID,
		})
	}
	fmt.Fprintf(stdout, "approval %s  decision %s  msg %s\n", a.ApprovalID, a.Decision, resp.MsgID)
	return nil
}

// writeApproval stores the approval on the approver's own machine (SPEC 8). The file
// is the record that this person decided this, and it is written before the approval
// is sent: a decision that reaches the host but was never kept here is one nobody can
// show was made.
func writeApproval(dd string, a access.ApprovalSigned) error {
	dir := filepath.Join(dd, "approvals")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	body, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(dir, a.ApprovalID+".json")
	// secretfile rather than a plain write: it is what asks the platform the
	// permissions question and refuses to leave a secret behind when the answer is
	// wrong. TestEverySecretFileGoesThroughThisPackage exists precisely to catch a
	// private file written behind its back.
	if _, err := secretfile.Write(path, body, 0o600, secretfile.Key); err != nil {
		return err
	}
	return nil
}

// confirmOnTerminal asks a yes/no question on the terminal and returns whether the
// answer was yes. An empty answer, a closed stdin or anything else is no.
func confirmOnTerminal(stdin io.Reader, stdout io.Writer, prompt string) bool {
	fmt.Fprint(stdout, prompt)
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && !strings.HasPrefix(strings.TrimSpace(line), "y") {
		return false
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "y")
}
