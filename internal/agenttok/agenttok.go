// Package agenttok holds the local API's bearer tokens, each scoped to exactly
// one agent (SPEC 3, review finding 19, step one).
//
// Before this, one bearer token covered the whole host: any holder of it could
// speak as any agent, read every agent's queue and acknowledge any message.
// That is a host credential, not an agent one, and it makes "who did this"
// unanswerable on a host that runs several agents. A token now names one agent,
// and the local API refuses a request that would act as a different one.
//
// Step two of the host-signature work is NOT this. Step two gives every agent
// its own signing key, so the agent signs its own envelopes and the host stops
// signing on its behalf; then a peer can tell one agent on a host from another
// from the wire alone. Until then the host still signs every envelope it
// sends, and the token scope governs only the local API. Do not mistake the
// shape below for per-agent identity on the wire: it is not.
package agenttok

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/secretfile"
)

// OperatorAgent is the agent name the host's own operator credential is scoped
// to: the bearer in run/api.token. It is the identity a node has before any
// other agent is named.
const OperatorAgent = "operator"

// MinuteLen is the shortest token accepted. A token shorter than this is a
// guessable one.
const MinuteLen = 32

// Store is the set of agent tokens of one node.
type Store struct {
	tokens map[string]string // agent -> token
	byTok  map[string]string // token -> agent
	dir    string
}

// Open loads the tokens under <dataDir>/run/agents (one file per agent) and
// <dataDir>/run/api.token, which is the operator's. Missing files are created:
// the operator's token is generated if it does not exist, so an existing
// deployment keeps working and gains a scoped identity rather than losing its
// credential.
//
// It returns an error for anything that would make a token ambiguous - the same
// token in two files, a short token, an unusable file name, a token file
// another user could write - because a start-up that guessed would hand out an
// identity nobody meant to create.
func Open(dataDir string) (*Store, error) {
	dir := filepath.Join(dataDir, "run", "agents")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{tokens: map[string]string{}, byTok: map[string]string{}, dir: dir}

	// The operator's token: the file tools already read. It gets the same
	// permission check as an agent token - a bearer another local user can
	// rewrite is not a scope, and the operator token is the widest one.
	opPath := filepath.Join(dataDir, "run", "api.token")
	if err := checkProtected(opPath, "the operator bearer token another user can rewrite is not a scope"); err != nil {
		return nil, err
	}
	tok, err := os.ReadFile(opPath)
	if err != nil || len(strings.TrimSpace(string(tok))) < MinuteLen {
		tok = []byte(ids.Random(32))
		if _, werr := secretfile.Write(opPath, append(tok, '\n'), 0o640, secretfile.Token); werr != nil {
			return nil, werr
		}
	}
	if err := s.add(OperatorAgent, strings.TrimSpace(string(tok)), opPath); err != nil {
		return nil, err
	}

	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".token") {
			continue
		}
		agent := strings.TrimSuffix(e.Name(), ".token")
		if !ValidAgent(agent) {
			return nil, fmt.Errorf("%s: %q is not a usable agent name", filepath.Join(dir, e.Name()), agent)
		}
		if agent == OperatorAgent {
			return nil, fmt.Errorf("%s: the operator token lives in run/api.token; agents/%s.token would be a second credential for one agent",
				filepath.Join(dir, e.Name()), agent)
		}
		p := filepath.Join(dir, e.Name())
		if err := checkProtected(p, "a bearer token another user can rewrite is not a scope"); err != nil {
			return nil, err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		if err := s.add(agent, strings.TrimSpace(string(b)), p); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// checkProtected asks the platform what protects a token file and refuses one
// another local user could rewrite. On Unix the answer is the file's mode; on
// Windows it is the file's access control list, because the mode there says
// 0666 for every ordinary file and a mode check could only ever say "writable
// by everyone". A platform that cannot answer at all is a refusal too, never an
// assumed pass: a token the node cannot prove protected is not a scope.
func checkProtected(path, why string) error {
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil // Open creates the operator token; nothing to protect yet
		}
		return err
	}
	_, err := secretfile.Check(path, secretfile.Token)
	if err == nil {
		return nil
	}
	var un *secretfile.Unavailable
	if errors.As(err, &un) {
		return err
	}
	return fmt.Errorf("%w; %s", err, why)
}

// ValidAgent reports whether a is a usable agent name: the same shape a roster
// agent name has.
func ValidAgent(a string) bool {
	if a == "" || len(a) > 64 {
		return false
	}
	for i, c := range a {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case (c == '.' || c == '_' || c == '-') && i > 0:
		default:
			return false
		}
	}
	return true
}

func (s *Store) add(agent, token, path string) error {
	if len(token) < MinuteLen {
		return fmt.Errorf("%s: the token is shorter than %d characters", path, MinuteLen)
	}
	if other, dup := s.byTok[token]; dup {
		return fmt.Errorf("%s and the token of agent %q are the same token; a bearer must identify exactly one agent", path, other)
	}
	s.tokens[agent] = token
	s.byTok[token] = agent
	return nil
}

// Agent returns the agent a presented bearer token is scoped to. An empty or
// unknown token names nobody.
func (s *Store) Agent(token string) (string, bool) {
	if token == "" || s == nil {
		return "", false
	}
	for agent, want := range s.tokens {
		if subtle.ConstantTimeCompare([]byte(token), []byte(want)) == 1 {
			return agent, true
		}
	}
	return "", false
}

// Agents lists the scoped agents, operator first, then in name order.
func (s *Store) Agents() []string {
	out := make([]string, 0, len(s.tokens))
	for a := range s.tokens {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i] == OperatorAgent {
			return true
		}
		if out[j] == OperatorAgent {
			return false
		}
		return out[i] < out[j]
	})
	return out
}

// Has reports whether agent has a token.
// List returns the agents that hold a local bearer token under dataDir, without
// creating, repairing or writing anything: it is for readers - `a2a doctor` -
// that must not change the node they inspect. A missing directory is no agents.
// It reads names, not tokens: whether every token is usable is Open's question,
// and Open writes.
func List(dataDir string) ([]string, error) {
	dir := filepath.Join(dataDir, "run", "agents")
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".token") {
			continue
		}
		out = append(out, strings.TrimSuffix(name, ".token"))
	}
	sort.Strings(out)
	return out, nil
}

func (s *Store) Has(agent string) bool {
	_, ok := s.tokens[agent]
	return ok
}
