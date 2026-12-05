package identity

// Per-agent signing keys (batch nineteen, part B): one key per agent per host.
//
// Until this, one host key signed on behalf of every agent on a host, and the
// scope checks lived in the local API. That meant a compromised tenant process
// on a shared host could ask the host key to sign as another agent on the same
// host, and the signature looked exactly like a legitimate one - a peer had no
// way to tell the two apart.
//
// An agent key lives beside the host key, named for the agent:
//
//	keys/node.ed25519                 the host key (unchanged)
//	keys/agent-<agent>.ed25519        that agent's own signing key
//	keys/agent-<agent>.json           what the key is: agent, node, public key
//
// The JSON record beside the private key is not an authority: the authority is
// the roster, which may pin the agent's public key in that node's agent scope.
// The record exists so `a2a agent list` can say since when a key has existed
// without opening a private key, and so a key copied to another host's data
// directory is caught by name.

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/ids"
)

// AgentNameRe is the shape an agent name must have: the same rule the roster
// applies to its agent scope, so a key can never exist for a name the roster
// could not carry (and so the file name it produces is safe everywhere).
var AgentNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

// AgentKey is one agent's own signing key on this host.
type AgentKey struct {
	Agent     string
	Node      string
	Sign      ed25519.PrivateKey
	CreatedAt string
}

// AgentRecord is what sits beside the private key.
type AgentRecord struct {
	Agent     string `json:"agent"`
	Node      string `json:"node"`
	SignKey   string `json:"sign_key"` // ed25519:<hex>
	CreatedAt string `json:"created_at"`
}

// AgentKeyInfo is one agent key as an operator sees it: no private material.
type AgentKeyInfo struct {
	Agent     string `json:"agent"`
	Node      string `json:"node"`
	SignKey   string `json:"sign_key"`
	KeyID     string `json:"key_id"`
	CreatedAt string `json:"created_at"`
	// Note says what is wrong with this key's record, if anything.
	Note string `json:"note,omitempty"`
}

func agentBase(dataDir, agent string) string {
	return filepath.Join(keyDir(dataDir), "agent-"+agent)
}

// AgentKeyPath is where an agent's private key lives.
func AgentKeyPath(dataDir, agent string) string { return agentBase(dataDir, agent) + ".ed25519" }

// AgentRecordPath is where the record beside it lives.
func AgentRecordPath(dataDir, agent string) string { return agentBase(dataDir, agent) + ".json" }

// ValidAgentName reports whether name can carry a key (and a roster entry).
func ValidAgentName(name string) bool { return AgentNameRe.MatchString(name) }

// ErrAgentKeyUnbound is returned when an agent's key cannot be tied to the
// agent it is about to sign as: no record beside it, a record naming another
// agent, or a record that pins a different public key (batch twenty, item 6).
// It is a hard refusal: a key whose metadata is missing or wrong never signs.
var ErrAgentKeyUnbound = errors.New("agent key is not bound to its agent")

// CreateAgentKey generates an agent key. It refuses an existing one rather than
// overwriting a key that signed traffic: silent re-keying is a downgrade nobody
// can see.
//
// The key file is created exclusively and the record is written after it, so
// two concurrent creations cannot both succeed and neither can leave a key
// without its record (batch twenty, item 10): the winner holds the name, the
// loser is told it exists.
func CreateAgentKey(dataDir, node, agent string) (*AgentKey, error) {
	if !ValidAgentName(agent) {
		return nil, fmt.Errorf("identity: %q is not an agent name (lowercase letters, digits, dot, dash, underscore; 1-64 characters)", agent)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	k := &AgentKey{Agent: agent, Node: node, Sign: priv, CreatedAt: ids.Now()}
	if err := writePKCS8Exclusive(AgentKeyPath(dataDir, agent), priv); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("identity: agent %q already has a signing key at %s; it is not overwritten", agent, AgentKeyPath(dataDir, agent))
		}
		return nil, err
	}
	rec := AgentRecord{Agent: agent, Node: node, SignKey: SignKeyString(pub), CreatedAt: k.CreatedAt}
	if _, err := fsutil.WriteJSONAtomic(AgentRecordPath(dataDir, agent), rec, 0o600); err != nil {
		// The key file was created exclusively by this call, so removing it
		// cannot take another creator's key away.
		_ = os.Remove(AgentKeyPath(dataDir, agent))
		return nil, err
	}
	return k, nil
}

// LoadAgentKey reads one agent's key and proves it is that agent's key.
//
// A private key on disk is not by itself the authority to sign as anybody: the
// record beside it names the agent and pins the public key. Without both - and
// without them agreeing with the file this call was asked for and the key it
// read - the load fails, naming both sides (batch twenty, item 6).
func LoadAgentKey(dataDir, agent string) (*AgentKey, error) {
	if !ValidAgentName(agent) {
		return nil, fmt.Errorf("identity: %q is not an agent name", agent)
	}
	rec, err := ReadAgentRecord(dataDir, agent)
	if err != nil {
		return nil, fmt.Errorf("%w: agent %q has no readable record beside its key at %s (%v); a key without its metadata may not sign",
			ErrAgentKeyUnbound, agent, AgentRecordPath(dataDir, agent), err)
	}
	if rec.Agent != agent {
		return nil, fmt.Errorf("%w: the key at %s is asked for as agent %q, but its record names agent %q",
			ErrAgentKeyUnbound, AgentKeyPath(dataDir, agent), agent, rec.Agent)
	}
	raw, err := readPKCS8(AgentKeyPath(dataDir, agent))
	if err != nil {
		return nil, err
	}
	sign, ok := raw.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("identity: %s is not an Ed25519 private key", AgentKeyPath(dataDir, agent))
	}
	k := &AgentKey{Agent: agent, Node: rec.Node, CreatedAt: rec.CreatedAt, Sign: sign}
	recPub, perr := ParseSignKey(rec.SignKey)
	if perr != nil {
		return nil, fmt.Errorf("%w: the record for agent %q names a public key that does not parse (%v)",
			ErrAgentKeyUnbound, agent, perr)
	}
	have, pinned := Fingerprint(sign.Public().(ed25519.PublicKey)), Fingerprint(recPub)
	if have != pinned {
		return nil, fmt.Errorf("%w: the key at %s signs as %s, but its record pins %s: the key and its metadata disagree, so neither signs as agent %q",
			ErrAgentKeyUnbound, AgentKeyPath(dataDir, agent), have, pinned, agent)
	}
	return k, nil
}

// HasAgentKey reports whether this host holds a key for agent.
func HasAgentKey(dataDir, agent string) bool {
	_, err := os.Stat(AgentKeyPath(dataDir, agent))
	return err == nil
}

// ReadAgentRecord reads the record beside an agent key.
func ReadAgentRecord(dataDir, agent string) (AgentRecord, error) {
	var rec AgentRecord
	err := fsutil.ReadJSON(AgentRecordPath(dataDir, agent), &rec)
	return rec, err
}

// AgentKeyID is the fingerprint a peer compares against the roster's pin.
func (k *AgentKey) KeyID() string {
	return Fingerprint(k.Sign.Public().(ed25519.PublicKey))
}

// AgentKeys lists the agent keys this host holds, by agent name.
func AgentKeys(dataDir string) ([]AgentKeyInfo, error) {
	ents, err := os.ReadDir(keyDir(dataDir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []AgentKeyInfo
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, "agent-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		agent := strings.TrimSuffix(strings.TrimPrefix(name, "agent-"), ".json")
		rec, err := ReadAgentRecord(dataDir, agent)
		if err != nil {
			// The record is gone or unreadable but the key may still be there:
			// report the agent with what can be said about it.
			out = append(out, AgentKeyInfo{Agent: agent, KeyID: "", Note: "the record beside the key is unreadable: " + err.Error()})
			continue
		}
		pub, perr := ParseSignKey(rec.SignKey)
		info := AgentKeyInfo{Agent: agent, Node: rec.Node, SignKey: rec.SignKey, CreatedAt: rec.CreatedAt}
		if perr == nil {
			info.KeyID = Fingerprint(pub)
		} else {
			info.Note = "the recorded public key does not parse: " + perr.Error()
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Agent < out[j].Agent })
	return out, nil
}

// CheckAgentKeyOwnership refuses a key whose record names another node: a data
// directory copied to a second host must not sign as the first.
func CheckAgentKeyOwnership(info AgentKeyInfo, node string) error {
	if info.Node == "" {
		return nil
	}
	if info.Node != node {
		return errors.New("the key was created on node " + info.Node + ", not on " + node)
	}
	return nil
}

// FingerprintHex is the hex body of a KeyID, for callers that want to compare a
// key id without the scheme.
func FingerprintHex(id string) string { return strings.TrimPrefix(id, "sha256:") }

// DescribeMissingKey is the one sentence a refusal uses when an agent has no key
// on this host and the node requires one: it says how to enrol.
func DescribeMissingKey(agent string) string {
	return fmt.Sprintf("agent %q has no signing key on this host and this node requires one (config require_agent_keys); enrol it with: a2a agent keygen --agent %s",
		agent, agent)
}
