package daemon

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
)

func (n *Node) hubDraining() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.hubDrain
}

func (n *Node) hubIsRetired() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.hubRetired
}

// relayControlView is the shared answer for status, drain and retire.
func (n *Node) relayControlView() map[string]any {
	n.mu.Lock()
	draining, retired := n.hubDrain, n.hubRetired
	n.mu.Unlock()
	res := map[string]any{
		"relay_enabled": n.relayOn(),
		"hub":           n.cfg.Relay.Hub,
		"is_hub":        n.isHub(),
		"draining":      draining,
		"retired":       retired,
	}
	if n.hub != nil && !retired {
		if stats, err := n.hub.Stats(); err == nil {
			res["mailbox_recipients"] = stats.Recipients
			res["mailbox_envelopes"] = stats.Envelopes
			res["mailbox_bytes"] = stats.Bytes
			if !stats.Oldest.IsZero() {
				res["mailbox_oldest_at"] = ids.Format(stats.Oldest)
			}
		}
	}
	return res
}

func (n *Node) apiRelayStatus(r *http.Request) (any, error) {
	if err := operatorOnly(r, "relay status"); err != nil {
		return nil, err
	}
	return n.relayControlView(), nil
}

func (n *Node) apiRelayDrain(r *http.Request) (any, error) {
	if err := operatorOnly(r, "relay drain"); err != nil {
		return nil, err
	}
	var req struct {
		Drain *bool `json:"drain"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			return nil, apiErr(localapi.CodeBadRequest, "expected {\"drain\":true|false}")
		}
	}
	drain := true
	if req.Drain != nil {
		drain = *req.Drain
	}
	n.mu.Lock()
	if n.hubRetired {
		n.mu.Unlock()
		return nil, apiErr(localapi.CodeConflict, "the hub mailbox is already retired")
	}
	n.hubDrain = drain
	n.mu.Unlock()
	if drain {
		n.log.Info("hub draining: new deposits refused; fetch and ack continue")
	} else {
		n.log.Info("hub drain cleared: new deposits accepted again")
	}
	return n.relayControlView(), nil
}

func (n *Node) apiRelayRetire(r *http.Request) (any, error) {
	if err := operatorOnly(r, "relay retire"); err != nil {
		return nil, err
	}
	if !n.isHub() {
		return nil, apiErr(localapi.CodeBadRequest, "the relay hub role is not enabled on this node")
	}
	n.mu.Lock()
	draining, retired := n.hubDrain, n.hubRetired
	n.mu.Unlock()
	if retired {
		return n.relayControlView(), nil
	}
	if !draining {
		return nil, apiErr(localapi.CodeConflict, "enable drain before retiring the hub mailbox")
	}
	if _, err := n.hub.Sweep(wallClock(time.Now())); err != nil {
		return nil, err
	}
	stats, err := n.hub.Stats()
	if err != nil {
		return nil, err
	}
	if stats.Envelopes > 0 {
		return nil, apiErr(localapi.CodeConflict,
			"the hub mailbox still holds %d envelope(s) for %d recipient(s); fetch/ack or wait for expiry before retiring",
			stats.Envelopes, stats.Recipients)
	}
	if err := n.hub.Close(); err != nil {
		return nil, err
	}
	dir := filepath.Join(n.dataDir, "state", "hub")
	if err := os.RemoveAll(dir); err != nil {
		return nil, err
	}
	n.mu.Lock()
	n.hubRetired = true
	n.mu.Unlock()
	n.log.Warn("hub mailbox retired: the empty mailbox directory was removed", "dir", dir)
	return n.relayControlView(), nil
}
