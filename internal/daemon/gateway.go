package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/googlea2a"
	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/publicgateway"
)

// PublicGatewayStatus is the local, safe gateway state reported by the daemon
// without exposing configuration values or internal error text.
type PublicGatewayStatus struct {
	State  string `json:"state"`
	Field  string `json:"field,omitempty"`
	Code   string `json:"code,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// isLoopbackListen reports whether a legacy google_a2a listen address binds
// loopback only. The legacy gateway is development compatibility; public
// exposure belongs to public_gateway.
func isLoopbackListen(listen string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(listen))
	if err != nil || host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// startGoogleGateway binds the legacy A2A adapter. It is not called when the
// listen address is empty, which is the default, so a normal daemon does not
// open this port. Only a loopback bind is accepted; non-loopback exposure must
// migrate to public_gateway.
func (n *Node) startGoogleGateway(ctx context.Context) error {
	g := n.cfg.GoogleA2A
	if strings.TrimSpace(g.Listen) == "" {
		return nil
	}
	if !isLoopbackListen(g.Listen) {
		return errConfig("google_a2a.listen must bind loopback only; migrate non-loopback gateways to public_gateway")
	}
	if !agenttok.ValidAgent(g.Agent) || isHostIdentity(g.Agent) {
		return errConfig("google_a2a.agent must name an enrolled agent on this node, not the operator")
	}
	rn, ok := n.rosterNode(n.cfg.NodeID)
	if !ok || rn == nil || !rn.HasAgent(g.Agent) {
		return errConfig("google_a2a.agent is not an agent on this node in the current roster")
	}
	token, err := os.ReadFile(g.TokenFile)
	if err != nil {
		return errConfig("google_a2a.token_file: " + err.Error())
	}
	token = []byte(strings.TrimSpace(string(token)))
	if len(token) < 16 {
		return errConfig("google_a2a.token_file must contain at least 16 characters")
	}
	srv, err := googlea2a.Start(ctx, googlea2a.Config{
		Listen: g.Listen, Token: token, NodeID: n.cfg.NodeID, Agent: g.Agent,
		DefaultPeer: g.Peer, Version: n.version,
	}, n.gatewaySend)
	if err != nil {
		return err
	}
	n.gw = srv
	n.log.Info("public A2A gateway listening", "listen", srv.Addr, "agent", g.Agent,
		"detail", "message/send is mapped to a signed native envelope; other methods return an error")
	return nil
}

// evaluatePublicGateway validates the optional public_gateway block and
// records a safe local status. It never binds a listener in this slice and
// never returns an error: invalid gateway configuration disables only the
// gateway, and the daemon's direct service continues (approved OD-12). A
// missing or disabled block does nothing at all, with no log or audit noise.
func (n *Node) evaluatePublicGateway() PublicGatewayStatus {
	status := PublicGatewayStatus{State: "disabled"}
	cfg := n.cfg.PublicGateway
	if !cfg.Enabled {
		n.setPublicGatewayStatus(status)
		return status
	}
	err := publicgateway.Validate(&cfg, publicgateway.Deps{
		DataDir: n.dataDir,
		Now:     time.Now(),
		RosterAgent: func(agent string) bool {
			if n.rs == nil {
				return false
			}
			rn, ok := n.rosterNode(n.cfg.NodeID)
			return ok && rn != nil && rn.HasAgent(agent)
		},
	})
	if err != nil {
		field, code := "", "configuration_invalid"
		fields := make([]string, 0, 4)
		var verr *publicgateway.ValidationError
		if errors.As(err, &verr) && len(verr.Problems) > 0 {
			field = verr.Problems[0].Field
			code = verr.Problems[0].Code
			for i, p := range verr.Problems {
				if i == 8 {
					break
				}
				if p.Field != "" {
					fields = append(fields, p.Field)
				}
			}
		}
		status = PublicGatewayStatus{State: "unavailable", Field: field, Code: code, Reason: "configuration refused"}
		n.setPublicGatewayStatus(status)
		if n.log != nil {
			n.log.Error("public A2A gateway configuration refused; gateway disabled",
				"event", "gateway_config_refused",
				"field", field, "code", code, "problems", len(fields), "fields", strings.Join(fields, ","))
		}
		ev := map[string]any{
			"side": "gateway", "event": "gateway_config_refused",
			"state": status.State, "reason": code,
		}
		if field != "" {
			ev["field"] = field
		}
		n.auditPublicGateway(ev)
		return status
	}
	status = PublicGatewayStatus{
		State:  "unavailable",
		Code:   "listener_not_implemented",
		Reason: "public gateway listener is not implemented in this slice",
	}
	n.setPublicGatewayStatus(status)
	if n.log != nil {
		n.log.Warn("public A2A gateway is configured but unavailable",
			"event", "gateway_unavailable", "gateway_id", cfg.GatewayID, "reason", status.Code)
	}
	n.auditPublicGateway(map[string]any{
		"side": "gateway", "event": "gateway_unavailable",
		"state": status.State, "reason": status.Code,
		"gateway_id": cfg.GatewayID,
	})
	return status
}

func (n *Node) setPublicGatewayStatus(status PublicGatewayStatus) {
	n.pubGwMu.Lock()
	n.pubGwStatus = status
	n.pubGwMu.Unlock()
}

// PublicGatewayStatus returns the last evaluated safe gateway status.
func (n *Node) PublicGatewayStatus() PublicGatewayStatus {
	n.pubGwMu.Lock()
	defer n.pubGwMu.Unlock()
	return n.pubGwStatus
}

func (n *Node) auditPublicGateway(ev map[string]any) {
	if n.st == nil {
		return
	}
	if err := n.st.Audit(ev); err != nil && n.log != nil {
		n.log.Warn("gateway audit event not made durable", "event", fmt.Sprint(ev["event"]), "err", err.Error())
	}
}

func validateOptionalConfig(cfg *config.Config) error {
	if cfg.Relay.Enabled {
		if strings.TrimSpace(cfg.Relay.Hub) == "" {
			return errors.New("relay.enabled is true but relay.hub is empty")
		}
		if !identity.ValidNodeID(cfg.Relay.Hub) {
			return fmt.Errorf("relay.hub %q is not a node id", cfg.Relay.Hub)
		}
	}
	if strings.TrimSpace(cfg.GoogleA2A.Listen) != "" {
		if !isLoopbackListen(cfg.GoogleA2A.Listen) {
			return errors.New("google_a2a.listen must bind loopback only; migrate non-loopback gateways to public_gateway")
		}
		if !agenttok.ValidAgent(cfg.GoogleA2A.Agent) || cfg.GoogleA2A.Agent == agenttok.OperatorAgent {
			return errors.New("google_a2a.agent must name an enrolled agent on this node, not the operator")
		}
		if strings.TrimSpace(cfg.GoogleA2A.TokenFile) == "" {
			return errors.New("google_a2a.listen requires google_a2a.token_file")
		}
	}
	// public_gateway is intentionally not validated here: invalid gateway
	// configuration disables only the gateway and must not refuse the daemon.
	return nil
}

func errConfig(msg string) error { return &configError{msg} }

type configError struct{ msg string }

func (e *configError) Error() string { return e.msg }

func (n *Node) gatewaySend(ctx context.Context, peer, text string) (string, string, error) {
	agent := n.cfg.GoogleA2A.Agent
	if isHostIdentity(agent) {
		return "", "", errConfig("the gateway is not allowed to send as the operator")
	}
	scope := agenttok.Scope{Kind: agenttok.KindAgent, ID: n.cfg.NodeID + "/" + agent}
	req := localapi.SendRequest{To: peer, Text: text, Kind: string(envelope.KindText), FromAgent: agent}
	r, err := http.NewRequestWithContext(context.WithValue(ctx, principalKey{}, scope), http.MethodPost, "/local/v1/send", nil)
	if err != nil {
		return "", "", err
	}
	r.RemoteAddr = "gateway"
	res, err := n.sendDecoded(r, req)
	if err != nil {
		return "", "", err
	}
	sent, ok := res.(*localapi.SendResponse)
	if !ok || sent == nil || sent.MsgID == "" {
		return "", "", errConfig("the native send did not return a message id")
	}
	return sent.MsgID, sent.State, nil
}
