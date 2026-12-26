package publicgateway

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/identity"
)

var (
	// ErrGatewayIdentity means the configured dedicated gateway agent does not
	// have its own enrolled, bound key assigned to the local node. There is no
	// host-key fallback.
	ErrGatewayIdentity = errors.New("public_gateway.gateway_agent: dedicated gateway agent key is unavailable or invalid")
	// ErrGatewayEnvelope means the signer was asked to sign something other
	// than an ordinary text envelope authored by the dedicated gateway agent.
	ErrGatewayEnvelope = errors.New("gateway identity refused to sign envelope")
)

// GatewayIdentity is the dedicated gateway agent's own signing identity. It
// loads and uses only keys/agent-<agent>.ed25519 through identity.LoadAgentKey,
// which binds the key file to its agent record. It never reads or falls back to
// the host key.
type GatewayIdentity struct {
	nodeID string
	agent  string
	sign   ed25519.PrivateKey
	pub    ed25519.PublicKey
	keyID  string
}

// LoadGatewayIdentity loads the dedicated gateway agent key and verifies its
// roster placement and optional pinned key. Any missing, unbound or mismatched
// key fails closed.
func LoadGatewayIdentity(dataDir, nodeID, agent string, roster RosterView) (*GatewayIdentity, error) {
	if dataDir == "" || !identity.ValidNodeID(nodeID) || !agenttok.ValidAgent(agent) ||
		agent == agenttok.OperatorAgent || roster == nil || roster.LocalNodeID() != nodeID ||
		!roster.HasAgent(nodeID, agent) {
		return nil, ErrGatewayIdentity
	}
	key, err := identity.LoadAgentKey(dataDir, agent)
	if err != nil || key == nil || key.Agent != agent || key.Node != nodeID ||
		len(key.Sign) != ed25519.PrivateKeySize {
		return nil, ErrGatewayIdentity
	}
	pub, ok := key.Sign.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, ErrGatewayIdentity
	}
	if pinned, ok := roster.AgentKey(nodeID, agent); ok {
		pinnedPub, err := identity.ParseSignKey(pinned)
		if err != nil || !bytes.Equal(pinnedPub, pub) {
			return nil, ErrGatewayIdentity
		}
	}
	return &GatewayIdentity{
		nodeID: nodeID,
		agent:  agent,
		sign:   key.Sign,
		pub:    append(ed25519.PublicKey(nil), pub...),
		keyID:  identity.Fingerprint(pub),
	}, nil
}

func (g *GatewayIdentity) NodeID() string { return g.nodeID }
func (g *GatewayIdentity) Agent() string  { return g.agent }
func (g *GatewayIdentity) KeyID() string  { return g.keyID }
func (g *GatewayIdentity) PublicKey() ed25519.PublicKey {
	if g == nil {
		return nil
	}
	return append(ed25519.PublicKey(nil), g.pub...)
}

// SignEnvelope signs exactly one ordinary text envelope as the dedicated
// gateway agent on its local node. It refuses another author, another agent,
// operator or host identity, non-text kinds, attachments, delegation, reply or
// correlation fields, and any caller-chosen key id.
func (g *GatewayIdentity) SignEnvelope(e *envelope.Envelope) (json.RawMessage, error) {
	if g == nil || len(g.sign) != ed25519.PrivateKeySize || len(g.pub) != ed25519.PublicKeySize || e == nil {
		return nil, ErrGatewayEnvelope
	}
	if e.From != g.nodeID || e.FromAgent != g.agent || e.FromAgent == "" || e.FromAgent == agenttok.OperatorAgent {
		return nil, ErrGatewayEnvelope
	}
	if e.Kind != envelope.KindText || e.Delegation != "" || e.CorrelationID != "" || e.InReplyTo != "" ||
		len(e.PayloadRefs) != 0 {
		return nil, ErrGatewayEnvelope
	}
	if !validGatewayTextPayload(e.Payload, e.PayloadHash) {
		return nil, ErrGatewayEnvelope
	}
	if !identity.ValidNodeID(e.To) || e.To == g.nodeID {
		return nil, ErrGatewayEnvelope
	}
	if e.ToAgent != "" && (!agenttok.ValidAgent(e.ToAgent) || e.ToAgent == agenttok.OperatorAgent) {
		return nil, ErrGatewayEnvelope
	}
	if e.KeyID != "" && e.KeyID != g.keyID {
		return nil, ErrGatewayEnvelope
	}
	e.KeyID = g.keyID
	return envelope.Sign(e, g.sign)
}

// validGatewayTextPayload enforces the closed text-envelope shape at the
// signer: a sealed payload with the exact gateway text content type, a valid
// payload hash form, and a ciphertext length consistent with the declared
// plaintext size. A missing or non-text payload can never be signed even by a
// caller that bypasses the authorization layer.
func validGatewayTextPayload(p *envelope.Payload, payloadHash string) bool {
	if p == nil || p.Enc != envelope.EncScheme || p.ContentType != GatewayTextContentType {
		return false
	}
	if p.Size <= 0 || p.Size > int64(MaxTextBytes) || !validBoundedASCII(p.RcptKey, 128) {
		return false
	}
	const hashPrefix = "sha256:"
	if !strings.HasPrefix(payloadHash, hashPrefix) || len(payloadHash) != len(hashPrefix)+64 {
		return false
	}
	for i := len(hashPrefix); i < len(payloadHash); i++ {
		c := payloadHash[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(p.CT)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != p.CT {
		return false
	}
	// Seal overhead: 32-byte ephemeral public key, 12-byte GCM nonce and
	// 16-byte GCM authentication tag.
	const sealedOverhead = 32 + 12 + 16
	return int64(len(raw)) == p.Size+sealedOverhead
}
