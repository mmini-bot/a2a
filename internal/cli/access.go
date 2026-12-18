package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/access"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/store"
)

// runAccess is the slice-2 entry point. Only `request` exists so far: it builds an
// access.request, hashes the scope the way the receiver will re-hash it, and queues
// it. Granting is the holder's business and has no command here yet, on purpose -
// a command that granted would be a policy bypass wearing a CLI's clothes.
func runAccess(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a access request --to <node> --dataset <name> --purpose <p> [--fields a,b] [--rows N-M] [--note text]")
	}
	sub, args := args[0], args[1:]
	if sub == "revoke" {
		return runAccessRevoke(args, stdout, stderr)
	}
	if sub != "request" {
		return usageErr("unknown access subcommand %q; use request or revoke", sub)
	}

	fs, dd, js := newFlags("access request", stderr)
	to := fs.String("to", "", "peer node id")
	dataset := fs.String("dataset", "", "dataset being asked for")
	purpose := fs.String("purpose", "", "read|export|share|backup|audit|debug|custom:<slug>")
	fields := fs.String("fields", "", "comma-separated field names")
	rows := fs.String("rows", "", "row range, e.g. 0-100 (half open)")
	note := fs.String("note", "", "free text for the human reviewer")
	tokenFile := fs.String("token-file", "", "bearer file")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *to == "" || *dataset == "" || *purpose == "" {
		return usageErr("--to, --dataset and --purpose are required")
	}
	// Refuse locally what the peer would refuse remotely: a request that fails here
	// would come back as a refusal with the same words, one round trip later.
	if !access.ValidPurpose(*purpose) {
		return usageErr("purpose %q is not in the vocabulary (%s) and is not custom:<slug>",
			*purpose, strings.Join(access.Purposes, ", "))
	}

	scope := access.Scope{}
	if *fields != "" {
		for _, f := range strings.Split(*fields, ",") {
			f = strings.TrimSpace(f)
			if f == "" {
				return usageErr("--fields contains an empty name")
			}
			scope.Fields = append(scope.Fields, f)
		}
	}
	if *rows != "" {
		from, to2, ok := strings.Cut(*rows, "-")
		if !ok {
			return usageErr("--rows wants FROM-TO, e.g. 0-100")
		}
		a, err1 := strconv.ParseInt(strings.TrimSpace(from), 10, 64)
		b, err2 := strconv.ParseInt(strings.TrimSpace(to2), 10, 64)
		if err1 != nil || err2 != nil {
			return usageErr("--rows wants two integers, e.g. 0-100")
		}
		if b <= a {
			return usageErr("--rows wants a half-open range: FROM must be less than TO")
		}
		scope.Rows = []access.RowRange{{From: a, To: b}}
	}

	hash, err := access.ScopeHash(scope)
	if err != nil {
		return err
	}
	req := access.Request{
		RequestID: ids.UUIDv7(),
		Dataset:   *dataset,
		Purpose:   *purpose,
		Scope:     scope,
		ScopeHash: hash,
		WantedBy:  ids.Format(time.Now().Add(24 * time.Hour)),
		Note:      *note,
	}
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}

	send := localapi.SendRequest{
		To:          *to,
		Kind:        access.KindRequest,
		Text:        string(body),
		ContentType: "application/json",
		DeadlineS:   int64((24 * time.Hour).Seconds()),
	}
	c, err := clientWithToken(*dd, *tokenFile)
	if err != nil {
		return err
	}
	var resp localapi.SendResponse
	if err := c.Do("POST", "/local/v1/send", &send, &resp); err != nil {
		return err
	}
	if *js {
		return printJSON(stdout, map[string]any{
			"msg_id": resp.MsgID, "request_id": req.RequestID,
			"scope_hash": req.ScopeHash, "state": resp.State,
		})
	}
	// The request id is printed first because it is what every later message in the
	// exchange will name; the message id is the transport's handle on this one
	// delivery and is the second thing anyone needs.
	fmt.Fprintln(stdout, req.RequestID)
	fmt.Fprintf(stderr, "msg %s  state %s  scope %s\n", resp.MsgID, resp.State, req.ScopeHash)
	return nil
}

// runAccessRevoke marks a grant revoked in the holder's local store. The vault
// checks the same marker before serving a pickup.
func runAccessRevoke(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("access revoke", stderr)
	grant := fs.String("grant", "", "grant id to revoke")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if *grant == "" {
		return usageErr("--grant is required")
	}
	st, err := store.Open(*dd)
	if err != nil {
		return err
	}
	if err := st.RevokeGrant(*grant); err != nil {
		return err
	}
	if *js {
		return printJSON(stdout, map[string]any{"grant_id": *grant, "revoked": true})
	}
	fmt.Fprintf(stdout, "revoked %s\n", *grant)
	return nil
}
