// Package agenttok holds the local API's bearer tokens. Each token names
// exactly one principal (SPEC 3; docs/design/principals.md).
//
// Before principals, one bearer token covered the whole host: any holder of it
// could speak as any agent, read every agent's queue and acknowledge any
// message. That is a host credential, not an agent one, and it makes "who did
// this" unanswerable on a host that runs several agents. A token now names one
// principal, and the local API refuses a request that would act as a different
// one.
//
// A principal is either a human (`human:mark`) or an agent (`agent:node/name`).
// The legacy operator bearer (`run/api.token`, principal `operator`) is a third
// scope form for as long as the migration needs it: it is unchanged, and it is
// NOT silently rewritten to human:mark. That rewrite is a later migration step
// (principals.md, migration 4) and doing it here would take the operator's
// existing credential away.
//
// Step two of the host-signature work is NOT this. Step two gives every agent
// its own signing key, so the agent signs its own envelopes and the host stops
// signing on its behalf; then a peer can tell one agent on a host from another
// from the wire alone. Until then the host still signs every envelope it
// sends, and the token scope governs only the local API.
package agenttok

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/secretfile"
)

// OperatorAgent is the agent name the host's own operator credential is scoped
// to: the bearer in run/api.token. It is the identity a node has before any
// other principal is named, and it stays a distinct scope kind until the
// migration makes it an alias for a human.
const OperatorAgent = "operator"

// MinuteLen is the shortest token accepted. A token shorter than this is a
// guessable one. For a scoped token the length applies to the secret part, not
// to the scope prefix that names the principal.
const MinuteLen = 32

// Kind is what a bearer names: a legacy operator, a human, or an agent.
type Kind string

const (
	// KindLegacy is the operator bearer in run/api.token. It always passes the
	// start-up scope check, exactly as it did before principals existed.
	KindLegacy Kind = "legacy"
	// KindHuman is a person. The id is a roster.humans id. A human may act
	// from any node: their home is advisory, never authority.
	KindHuman Kind = "human"
	// KindAgent is an agent on exactly one node. The id is node/name.
	KindAgent Kind = "agent"
)

// Scope is one principal a bearer can name. ID is the principal's identifier:
// "operator" for the legacy bearer, a human id for a human, and node/name for
// an agent. An agent scope read from a legacy per-agent token file (one written
// before scopes existed) carries only the agent name, because that file never
// recorded the node; Node then reports "" and callers treat it as this node.
type Scope struct {
	Kind Kind
	ID   string
}

// Principal is the canonical scope form: "operator", "human:<id>" or
// "agent:<node>/<name>". It is also the prefix a minted token carries, so a
// token file is self-describing.
func (s Scope) Principal() string {
	switch s.Kind {
	case KindLegacy:
		return OperatorAgent
	case KindHuman:
		return "human:" + s.ID
	case KindAgent:
		return "agent:" + s.ID
	}
	return ""
}

// String is Principal; a Scope printed in a log or an error is the principal a
// person can name.
func (s Scope) String() string { return s.Principal() }

// Actor is the value that travels as from_agent: the human id, the agent name,
// or "operator". The envelope's from field still carries the node, so an agent
// principal's node part is not repeated in from_agent.
func (s Scope) Actor() string {
	switch s.Kind {
	case KindHuman:
		return s.ID
	case KindAgent:
		if _, name, ok := strings.Cut(s.ID, "/"); ok {
			return name
		}
		return s.ID
	case KindLegacy:
		return OperatorAgent
	}
	return ""
}

// Node is the node an agent principal belongs to, or "" when the scope is not
// an agent or the file predates scoped agents.
func (s Scope) Node() string {
	if s.Kind != KindAgent {
		return ""
	}
	if node, _, ok := strings.Cut(s.ID, "/"); ok {
		return node
	}
	return ""
}

// Name is the principal's short name: the agent name, the human id, or
// "operator".
func (s Scope) Name() string {
	switch s.Kind {
	case KindHuman:
		return s.ID
	case KindAgent:
		if _, name, ok := strings.Cut(s.ID, "/"); ok {
			return name
		}
		return s.ID
	}
	return OperatorAgent
}

// IsOperator reports whether the scope is the legacy operator bearer. It is a
// kind test, not an id test: a human who happens to be called "operator" is
// refused at parse, so no other scope can pass for the operator.
func (s Scope) IsOperator() bool { return s.Kind == KindLegacy }

// Describe is how a refusal names the scope. A caller that can set a flag
// freely must be shown that the bearer, not the flag, named the sender.
func (s Scope) Describe() string {
	switch s.Kind {
	case KindHuman:
		return fmt.Sprintf("human %q", s.ID)
	case KindAgent:
		return fmt.Sprintf("agent %q", s.ID)
	case KindLegacy:
		return fmt.Sprintf("the operator (legacy bearer %q)", OperatorAgent)
	}
	return fmt.Sprintf("principal %q", s.ID)
}

var (
	humanIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,31}$`)
	nodeIDRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
)

// ValidHumanID reports whether id has the shape of a human principal id
// (lowercase letters, digits, dash, underscore; 2-32 characters).
func ValidHumanID(id string) bool { return humanIDRe.MatchString(id) }

// ParseScope reads one of the three scope forms:
//
//	operator
//	human:<id>
//	agent:<node>/<name>
//
// A malformed scope is an error, never a guess: a start-up that guessed would
// hand out an identity nobody meant to create. "operator" is accepted only as
// the bare legacy form; human:operator is refused because it would be
// indistinguishable from the legacy bearer in from_agent.
func ParseScope(v string) (Scope, error) {
	v = strings.TrimSpace(v)
	if v == OperatorAgent {
		return Scope{Kind: KindLegacy, ID: OperatorAgent}, nil
	}
	switch {
	case strings.HasPrefix(v, "human:"):
		id := strings.TrimPrefix(v, "human:")
		if !humanIDRe.MatchString(id) {
			return Scope{}, fmt.Errorf("human id %q is not a short lowercase id (lowercase letters, digits, dash, underscore; 2-32 characters)", id)
		}
		if id == OperatorAgent {
			return Scope{}, fmt.Errorf("human:%s is refused: %q is the legacy operator principal, and a human scope must not be able to answer for it", id, id)
		}
		return Scope{Kind: KindHuman, ID: id}, nil
	case strings.HasPrefix(v, "agent:"):
		id := strings.TrimPrefix(v, "agent:")
		node, name, ok := strings.Cut(id, "/")
		if !ok || node == "" || name == "" {
			return Scope{}, fmt.Errorf("agent scope %q must be agent:<node>/<name>", v)
		}
		if !nodeIDRe.MatchString(node) {
			return Scope{}, fmt.Errorf("agent scope %q: %q is not a node id", v, node)
		}
		if !ValidAgent(name) {
			return Scope{}, fmt.Errorf("agent scope %q: %q is not a usable agent name", v, name)
		}
		if name == OperatorAgent {
			return Scope{}, fmt.Errorf("agent scope %q: %q is reserved for the legacy operator bearer", v, name)
		}
		return Scope{Kind: KindAgent, ID: node + "/" + name}, nil
	case v == "":
		return Scope{}, errors.New("empty scope: want human:<id>, agent:<node>/<name>, or operator")
	default:
		return Scope{}, fmt.Errorf("%q is not a principal scope: want human:<id>, agent:<node>/<name>, or operator", v)
	}
}

// scopeFromToken reads the self-describing prefix a minted token carries. It
// returns false for a token with no prefix, which is the pre-principals shape:
// the file name then supplies the principal, exactly as before.
func scopeFromToken(tok string) (Scope, bool) {
	for _, prefix := range []string{"human:", "agent:"} {
		if !strings.HasPrefix(tok, prefix) {
			continue
		}
		rest := strings.TrimPrefix(tok, prefix)
		id, secret, ok := strings.Cut(rest, ":")
		if !ok || len(secret) < MinuteLen {
			return Scope{}, false
		}
		s, err := ParseScope(prefix + id)
		if err != nil {
			return Scope{}, false
		}
		return s, true
	}
	return Scope{}, false
}

// firstTokenPart names the scope a malformed token tried to carry without
// repeating the secret that followed it.
func firstTokenPart(tok string) string {
	for _, prefix := range []string{"human:", "agent:"} {
		if strings.HasPrefix(tok, prefix) {
			id, _, _ := strings.Cut(strings.TrimPrefix(tok, prefix), ":")
			return prefix + id
		}
	}
	return tok
}

// Store is the set of bearers of one node, one per principal.
type Store struct {
	tokens map[string]tokenEntry // principal -> entry
	byTok  map[string]Scope      // token -> principal
	dir    string
}

type tokenEntry struct {
	token string
	scope Scope
	path  string
}

// Open loads the bearers under <dataDir>/run:
//
//   - run/api.token is the legacy operator bearer;
//   - run/agents/<agent>.token is an agent principal on this node;
//   - run/humans/<id>.token is a human principal.
//
// A minted token carries its principal as a prefix (`human:mark:<secret>`).
// A token file without one is read the way every earlier release read it: the
// file name supplies the principal. Missing files are created for the operator
// only, so an existing deployment keeps working.
//
// It returns an error for anything that would make a token ambiguous - the same
// token in two files, two credentials for one principal, a short token, an
// unusable file name, a token file another user could write - because a
// start-up that guessed would hand out an identity nobody meant to create.
func Open(dataDir string) (*Store, error) {
	s := &Store{
		tokens: map[string]tokenEntry{},
		byTok:  map[string]Scope{},
		dir:    filepath.Join(dataDir, "run", "agents"),
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, err
	}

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
	if err := s.add(Scope{Kind: KindLegacy, ID: OperatorAgent}, strings.TrimSpace(string(tok)), opPath); err != nil {
		return nil, err
	}

	// Agent tokens. The same layout every earlier release used.
	if err := s.loadDir(s.dir, KindAgent); err != nil {
		return nil, err
	}
	// Human tokens are a new directory: a human is not a property of a
	// machine, so a human bearer does not live under the agents directory.
	humanDir := filepath.Join(dataDir, "run", "humans")
	if err := os.MkdirAll(humanDir, 0o700); err != nil {
		return nil, err
	}
	if err := s.loadDir(humanDir, KindHuman); err != nil {
		return nil, err
	}
	return s, nil
}

// loadDir loads one token directory. filenameKind is the principal kind the
// directory names when a token carries no prefix.
func (s *Store) loadDir(dir string, filenameKind Kind) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".token") {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".token")
		if filenameKind == KindHuman {
			if !humanIDRe.MatchString(name) {
				return fmt.Errorf("%s: %q is not a usable human id", filepath.Join(dir, e.Name()), name)
			}
			if name == OperatorAgent {
				return fmt.Errorf("%s: %q is the legacy operator; a human bearer cannot answer for it", filepath.Join(dir, e.Name()), name)
			}
		} else {
			if !ValidAgent(name) {
				return fmt.Errorf("%s: %q is not a usable agent name", filepath.Join(dir, e.Name()), name)
			}
			if name == OperatorAgent {
				return fmt.Errorf("%s: the operator token lives in run/api.token; agents/%s.token would be a second credential for one agent",
					filepath.Join(dir, e.Name()), name)
			}
		}
		p := filepath.Join(dir, e.Name())
		if err := checkProtected(p, "a bearer token another user can rewrite is not a scope"); err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		token := strings.TrimSpace(string(b))
		sc, prefixed := scopeFromToken(token)
		if !prefixed && (strings.HasPrefix(token, "human:") || strings.HasPrefix(token, "agent:")) {
			return fmt.Errorf("%s: the token carries a malformed scope: %q", p, firstTokenPart(token))
		}
		switch {
		case prefixed:
			if sc.Kind != filenameKind {
				return fmt.Errorf("%s: the token names %s, but a %s token belongs in the %s directory",
					p, sc.Describe(), filenameKind, dirName(filenameKind))
			}
			if sc.Name() != name {
				return fmt.Errorf("%s: the token names %s, but the file name says %q: one file, one principal",
					p, sc.Describe(), name)
			}
		case filenameKind == KindHuman:
			sc = Scope{Kind: KindHuman, ID: name}
		default:
			// The pre-principals shape: an agent token file never recorded
			// the node, so the caller treats this as an agent on this node.
			sc = Scope{Kind: KindAgent, ID: name}
		}
		if err := s.add(sc, token, p); err != nil {
			return err
		}
	}
	return nil
}

func dirName(k Kind) string {
	if k == KindHuman {
		return "run/humans"
	}
	return "run/agents"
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

func (s *Store) add(sc Scope, token, path string) error {
	if len(token) < MinuteLen {
		return fmt.Errorf("%s: the token is shorter than %d characters", path, MinuteLen)
	}
	if other, dup := s.byTok[token]; dup {
		return fmt.Errorf("%s and %s are the same token; a bearer must identify exactly one principal", path, other.Describe())
	}
	key := sc.Principal()
	if prev, dup := s.tokens[key]; dup {
		return fmt.Errorf("%s and %s are two credentials for %s; a principal has exactly one bearer", path, prev.path, sc.Describe())
	}
	// from_agent carries only the actor: a human "mark" and an agent
	// "node/mark" are the same name on the wire, and a pre-principals agent
	// token records only the name, so it and a minted agent:node/name token are
	// the same actor too. Two bearers for one actor on one host would make
	// "who did this" ambiguous again, which is the hole this package closes.
	if sc.Kind != KindLegacy {
		for _, e := range s.tokens {
			if e.scope.Kind != KindLegacy && e.scope.Actor() == sc.Actor() {
				return fmt.Errorf("%s and %s both speak for %q; a principal has exactly one bearer", path, e.path, sc.Actor())
			}
		}
	}
	s.tokens[key] = tokenEntry{token: token, scope: sc, path: path}
	s.byTok[token] = sc
	return nil
}

// Scope returns the principal a presented bearer token names. An empty or
// unknown token names nobody.
func (s *Store) Scope(token string) (Scope, bool) {
	if token == "" || s == nil {
		return Scope{}, false
	}
	for tok, sc := range s.byTok {
		if subtle.ConstantTimeCompare([]byte(token), []byte(tok)) == 1 {
			return sc, true
		}
	}
	return Scope{}, false
}

// Agent returns the actor a presented bearer is scoped to: the agent name, the
// human id, or "operator". It is Scope(token).Actor(): the queue-ownership
// half of the local API was written against a string and still is.
func (s *Store) Agent(token string) (string, bool) {
	sc, ok := s.Scope(token)
	if !ok {
		return "", false
	}
	return sc.Actor(), true
}

// Agents lists the scoped agent names, operator first, then in name order. It
// excludes human principals: they are not agents, and the view that shows
// agents must not list a person as one. Use Scopes for every principal.
func (s *Store) Agents() []string {
	out := []string{}
	for _, sc := range s.Scopes() {
		if sc.Kind == KindAgent || sc.Kind == KindLegacy {
			out = append(out, sc.Actor())
		}
	}
	return out
}

// Scopes lists every principal that holds a bearer, operator first, then in
// principal order. The order is deterministic so a start-up log and doctor's
// answer can be compared.
func (s *Store) Scopes() []Scope {
	out := make([]Scope, 0, len(s.tokens))
	for _, e := range s.tokens {
		out = append(out, e.scope)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsOperator() {
			return true
		}
		if out[j].IsOperator() {
			return false
		}
		return out[i].Principal() < out[j].Principal()
	})
	return out
}

// Has reports whether a principal with this agent/human name holds a bearer.
func (s *Store) Has(name string) bool {
	for _, e := range s.tokens {
		if e.scope.Actor() == name {
			return true
		}
	}
	return false
}

// Mint writes a fresh bearer for exactly one principal and returns the file it
// was written to. The secret is never returned, printed or logged by this
// package: the caller gets a path, which is the only thing a person needs.
//
// The file is mode 0600 and goes through secretfile, so a platform that cannot
// protect it refuses the write instead of leaving a bearer on disk. Re-minting
// replaces the file: that is how a bearer is re-issued. The legacy operator is
// not mintable here - run/api.token is the daemon's own bearer and changing its
// protection would break the adapters that read it - so a caller asking for it
// is told to leave it alone.
func Mint(dataDir string, sc Scope) (string, error) {
	path, err := TokenPath(dataDir, sc)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	token := sc.Principal() + ":" + ids.Random(32)
	if _, err := secretfile.Write(path, []byte(token+"\n"), 0o600, secretfile.Token); err != nil {
		return "", err
	}
	return path, nil
}

// TokenPath is where Mint puts a principal's bearer.
func TokenPath(dataDir string, sc Scope) (string, error) {
	switch sc.Kind {
	case KindHuman:
		if !humanIDRe.MatchString(sc.ID) {
			return "", fmt.Errorf("%q is not a usable human id", sc.ID)
		}
		return filepath.Join(dataDir, "run", "humans", sc.ID+".token"), nil
	case KindAgent:
		name := sc.Name()
		if !ValidAgent(name) {
			return "", fmt.Errorf("%q is not a usable agent name", name)
		}
		return filepath.Join(dataDir, "run", "agents", name+".token"), nil
	case KindLegacy:
		return "", fmt.Errorf("the operator bearer is run/api.token, which the daemon creates and owns; it is not minted here")
	}
	return "", fmt.Errorf("unknown principal kind %q", sc.Kind)
}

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

// ListScopes returns every principal that holds a bearer under dataDir,
// without creating, repairing or writing anything. It reads file names and the
// self-describing prefix a minted token carries; a token file with neither a
// usable name nor a prefix is reported as an error, because a doctor that
// skipped it would say "every scope is granted" about a file it could not
// interpret.
func ListScopes(dataDir string) ([]Scope, error) {
	var out []Scope
	opPath := filepath.Join(dataDir, "run", "api.token")
	if _, err := os.Stat(opPath); err == nil {
		out = append(out, Scope{Kind: KindLegacy, ID: OperatorAgent})
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, k := range []struct {
		dir  string
		kind Kind
	}{
		{filepath.Join(dataDir, "run", "agents"), KindAgent},
		{filepath.Join(dataDir, "run", "humans"), KindHuman},
	} {
		ents, err := os.ReadDir(k.dir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		for _, e := range ents {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".token") {
				continue
			}
			name := strings.TrimSuffix(e.Name(), ".token")
			p := filepath.Join(k.dir, e.Name())
			b, err := os.ReadFile(p)
			if err != nil {
				return nil, err
			}
			sc, ok := scopeFromToken(strings.TrimSpace(string(b)))
			if ok {
				out = append(out, sc)
				continue
			}
			if tok := strings.TrimSpace(string(b)); strings.HasPrefix(tok, "human:") || strings.HasPrefix(tok, "agent:") {
				return nil, fmt.Errorf("%s: the token carries a malformed scope: %q", p, firstTokenPart(tok))
			}
			if k.kind == KindHuman {
				if !humanIDRe.MatchString(name) || name == OperatorAgent {
					return nil, fmt.Errorf("%s: %q is not a usable human id", p, name)
				}
				out = append(out, Scope{Kind: KindHuman, ID: name})
				continue
			}
			if !ValidAgent(name) || name == OperatorAgent {
				return nil, fmt.Errorf("%s: %q is not a usable agent name", p, name)
			}
			out = append(out, Scope{Kind: KindAgent, ID: name})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsOperator() {
			return true
		}
		if out[j].IsOperator() {
			return false
		}
		return out[i].Principal() < out[j].Principal()
	})
	return out, nil
}
