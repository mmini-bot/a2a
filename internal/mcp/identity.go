package mcp

// Identity is the start-up contract of the stdio server: the bearer file names
// one agent, the operator states which agent that must be, and this process
// refuses to read a frame unless the two agree.
//
// The bearer is what the daemon believes; --principal is the independent
// expected value. A token alone could silently select a different identity - a
// file swapped, a config copied from another account - and the process would
// happily speak as whoever that bearer names. The comparison is what makes the
// identity a decision rather than a discovery.
//
// This file also holds the two refusals that keep the boundary from being
// formal: the bearer file must be private to this account, and this account
// must not be able to read the operator's bearer (run/api.token). A model
// driving this server gets the agent's scope; if the same account could read
// the operator token, the scope would be a suggestion.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/secretfile"
)

// VerifyIdentity performs every start-up check and returns the scope the
// bearer names. An error means the process must not serve: the caller prints
// one line and exits non-zero, and nothing has been written to stdout.
func VerifyIdentity(dataDir, tokenFile, principal string) (agenttok.Scope, error) {
	sc, err := agenttok.ParseScope(principal)
	if err != nil {
		return agenttok.Scope{}, fmt.Errorf("--principal: %v", err)
	}
	if sc.Kind != agenttok.KindAgent {
		return agenttok.Scope{}, fmt.Errorf("--principal must name an agent (agent:<node>/<name>): %q names %s", principal, sc.Describe())
	}
	if err := tokenFileProblem(tokenFile); err != nil {
		return agenttok.Scope{}, err
	}
	if err := operatorTokenProblem(dataDir); err != nil {
		return agenttok.Scope{}, err
	}
	who, err := bearerWhoami(dataDir, tokenFile)
	if err != nil {
		return agenttok.Scope{}, err
	}
	if who.Kind != string(agenttok.KindAgent) {
		return agenttok.Scope{}, fmt.Errorf("the bearer is a %s token, not an agent token: --principal requires a bearer scoped to one agent", who.Kind)
	}
	if who.Scope != sc.Principal() {
		return agenttok.Scope{}, fmt.Errorf("the bearer is scoped to %q, not to the --principal %q: the token and the expected identity must agree", who.Scope, sc.Principal())
	}
	return sc, nil
}

// bearerWhoami asks the daemon what the bearer names. It is the same call the
// tools make (NewClientWithToken), so the identity a start-up verified is the
// identity every later tool call uses.
func bearerWhoami(dataDir, tokenFile string) (localapi.Whoami, error) {
	c, err := localapi.NewClientWithToken(dataDir, tokenFile)
	if err != nil {
		return localapi.Whoami{}, fmt.Errorf("cannot reach the daemon to verify the bearer: %v", err)
	}
	var who localapi.Whoami
	if err := c.Do("GET", "/local/v1/whoami", nil, &who); err != nil {
		return localapi.Whoami{}, fmt.Errorf("the daemon did not accept the bearer: %v", err)
	}
	if strings.TrimSpace(who.Scope) == "" {
		return localapi.Whoami{}, errors.New("the daemon answered whoami without a scope")
	}
	return who, nil
}

// tokenFileProblem is the bearer file's own contract: a regular file this
// account owns, mode 0400 or 0600, holding one non-empty token. A group- or
// world-readable bearer is a different local principal's credential, whatever
// the file was meant to be.
func tokenFileProblem(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("--token-file is required: it names the bearer this server speaks with")
	}
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("token file %s does not exist", path)
		}
		return fmt.Errorf("token file %s: %v", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("token file %s is not a regular file", path)
	}
	if err := ownedByCurrentUser(path, info); err != nil {
		return err
	}
	mode := info.Mode().Perm()
	if runtime.GOOS == "windows" {
		// Windows has no POSIX mode to compare; the ACL is the protection,
		// and the same rule the node applies to its own tokens applies here.
		if _, err := secretfile.Check(path, "the MCP bearer token"); err != nil {
			return fmt.Errorf("token file %s is not protected: %v", path, err)
		}
	} else if mode != 0o400 && mode != 0o600 {
		return fmt.Errorf("token file %s has mode %04o: a bearer must be mode 0400 or 0600, so group and other cannot read it", path, mode)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("token file %s cannot be read: %v", path, err)
	}
	if strings.TrimSpace(string(b)) == "" {
		return fmt.Errorf("token file %s is empty: the bearer file must contain one bearer token", path)
	}
	return nil
}

// operatorTokenProblem refuses when this account can open the operator bearer.
// Opening is the question, not the mode: the daemon loads run/api.token at
// start-up, so the file may be mode 000 afterwards and this account then owns
// nothing. A file that does not exist, or that this account may not open, is
// exactly the state the server requires.
func operatorTokenProblem(dataDir string) error {
	path := filepath.Join(dataDir, "run", "api.token")
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	f.Close()
	return fmt.Errorf("this account can read the operator bearer %s: run the MCP server under an account that cannot open it (the bench daemon loads its token, then the file is mode 000), so a model driving this server cannot act as the operator", path)
}
