package cli

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/credential"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
)

func runCredential(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageErr("usage: a2a credential issue|revoke|check|list|verify-inventory")
	}
	sub, args := args[0], args[1:]
	switch sub {
	case "issue":
		return runCredentialIssue(args, stdout, stderr)
	case "revoke":
		return runCredentialRevoke(args, stdout, stderr)
	case "check":
		return runCredentialCheck(args, stdout, stderr)
	case "list":
		return runCredentialList(args, stdout, stderr)
	case "verify-inventory":
		return runCredentialVerifyInventory(args, stdout, stderr)
	default:
		return usageErr("unknown credential subcommand %q", sub)
	}
}

func runCredentialIssue(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("credential issue", stderr)
	var req localapi.CredentialIssueRequest
	fs.StringVar(&req.SubjectNode, "subject-node", "", "roster node the credential is for")
	fs.StringVar(&req.SubjectAgent, "subject-agent", "", "agent name on that node")
	scope := fs.String("scope", "", "comma-separated scopes, for example message:read")
	ttl := fs.Duration("ttl", time.Hour, "how long the credential stays valid")
	tokenFile := fs.String("token-file", "", "operator bearer file")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if req.SubjectNode == "" || req.SubjectAgent == "" || *scope == "" {
		return usageErr("--subject-node, --subject-agent, and --scope are required")
	}
	for _, s := range strings.Split(*scope, ",") {
		s = strings.TrimSpace(s)
		if s != "" {
			req.Scope = append(req.Scope, s)
		}
	}
	if *ttl < time.Second {
		return usageErr("--ttl must be at least 1s")
	}
	secs := int64(*ttl / time.Second)
	if *ttl%time.Second != 0 {
		return usageErr("--ttl must be a whole number of seconds")
	}
	if _, err := credential.TTL(secs); err != nil {
		return usageErr("--ttl must be a whole number of seconds from 1s to 168h")
	}
	req.TTLSeconds = secs
	c, err := clientWithToken(*dd, *tokenFile)
	if err != nil {
		return err
	}
	var resp localapi.CredentialIssueResponse
	if err := c.Do("POST", "/local/v1/credentials/issue", &req, &resp); err != nil {
		return err
	}
	if *js {
		return printJSON(stdout, resp)
	}
	fmt.Fprintln(stdout, resp.ID)
	fmt.Fprintf(stderr, "valid %s to %s; this is not a vault grant\n", resp.NotBefore, resp.NotAfter)
	return nil
}

func runCredentialRevoke(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("credential revoke", stderr)
	var req localapi.CredentialRevokeRequest
	fs.StringVar(&req.ID, "id", "", "credential id")
	tokenFile := fs.String("token-file", "", "operator bearer file")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if req.ID == "" {
		return usageErr("--id is required")
	}
	c, err := clientWithToken(*dd, *tokenFile)
	if err != nil {
		return err
	}
	var resp map[string]any
	if err := c.Do("POST", "/local/v1/credentials/revoke", &req, &resp); err != nil {
		return err
	}
	if *js {
		return printJSON(stdout, resp)
	}
	fmt.Fprintf(stdout, "revoked %s\n", req.ID)
	return nil
}

func runCredentialCheck(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("credential check", stderr)
	var req localapi.CredentialCheckRequest
	fs.StringVar(&req.ID, "id", "", "credential id")
	fs.StringVar(&req.SubjectNode, "subject-node", "", "node the caller says is presenting it")
	fs.StringVar(&req.SubjectAgent, "subject-agent", "", "agent the caller says is presenting it")
	scope := fs.String("scope", "", "comma-separated scopes to allow")
	tokenFile := fs.String("token-file", "", "operator bearer file")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if req.ID == "" || req.SubjectNode == "" || req.SubjectAgent == "" || *scope == "" {
		return usageErr("--id, --subject-node, --subject-agent, and --scope are required")
	}
	for _, s := range strings.Split(*scope, ",") {
		s = strings.TrimSpace(s)
		if s != "" {
			req.Scope = append(req.Scope, s)
		}
	}
	c, err := clientWithToken(*dd, *tokenFile)
	if err != nil {
		return err
	}
	var resp map[string]any
	if err := c.Do("POST", "/local/v1/credentials/check", &req, &resp); err != nil {
		return err
	}
	if *js {
		if err := printJSON(stdout, resp); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(stdout, "%v %v\n", resp["code"], resp["allow"])
		if d, ok := resp["detail"].(string); ok && d != "" {
			fmt.Fprintln(stderr, d)
		}
	}
	if allowed, _ := resp["allow"].(bool); !allowed {
		return withCode(ExitError, errors.New("credential check denied"))
	}
	return nil
}

func runCredentialList(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("credential list", stderr)
	tokenFile := fs.String("token-file", "", "operator bearer file")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	c, err := clientWithToken(*dd, *tokenFile)
	if err != nil {
		return err
	}
	var resp []localapi.CredentialInfo
	if err := c.Do("GET", "/local/v1/credentials", nil, &resp); err != nil {
		return err
	}
	if *js {
		return printJSON(stdout, resp)
	}
	if len(resp) == 0 {
		fmt.Fprintln(stdout, "none")
		return nil
	}
	for _, row := range resp {
		state := "live"
		if row.Revoked {
			state = "revoked"
		} else if na, err := ids.Parse(row.NotAfter); err == nil && !time.Now().Before(na) {
			state = "expired"
		}
		fmt.Fprintf(stdout, "%s %s %s/%s %s\n", state, row.ID, row.SubjectNode, row.SubjectAgent, strings.Join(row.Scope, ","))
	}
	return nil
}

func runCredentialVerifyInventory(args []string, stdout, stderr io.Writer) error {
	fs, dd, js := newFlags("credential verify-inventory", stderr)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("usage: a2a credential verify-inventory [--data-dir DIR] [--json]")
	}

	var pub ed25519.PublicKey
	keyPath := filepath.Join(*dd, "keys", "node.ed25519")
	// LoadEd25519 uses a blocking read. Reject FIFOs and symlinks before opening.
	if info, err := os.Lstat(keyPath); err == nil && info.Mode().IsRegular() {
		if key, err := identity.LoadEd25519(keyPath); err == nil {
			pub = key.Public().(ed25519.PublicKey)
		}
	}
	dir := filepath.Join(*dd, "state", "credentials")
	report := credential.VerifyInventoryDir(dir, pub, time.Now())
	if pub == nil {
		for i := range report.Problems {
			p := &report.Problems[i]
			if p.Kind != credential.ProblemKeyUnavailable {
				continue
			}
			p.File = keyPath
			p.Detail = "expected an unencrypted Ed25519 signing key in PKCS8 PEM format"
		}
	}
	if *js {
		if err := printJSON(stdout, report); err != nil {
			return err
		}
	} else {
		c := report.Counts
		if _, err := fmt.Fprintf(stdout, "v1=%d v2=%d revoked=%d expired=%d not_yet_valid=%d problems=%d\n",
			c.V1, c.V2, c.Revoked, c.Expired, c.NotYetValid, c.Problems); err != nil {
			return err
		}
		for _, p := range report.Problems {
			if _, err := fmt.Fprintf(stdout, "%s %q %q\n", p.Kind, p.File, p.Detail); err != nil {
				return err
			}
		}
	}
	if len(report.Problems) != 0 {
		return withCode(ExitError, errPrinted)
	}
	return nil
}
