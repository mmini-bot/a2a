package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/hub"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
)

// relayControlState is the persisted drain and retire state of the hub
// mailbox. It is written when an operator changes either flag and reapplied
// at startup, so a restart cannot silently undo a drain or a retirement
// (STAGE-2 relay audit, R6).
type relayControlState struct {
	Drain   bool `json:"drain,omitempty"`
	Retired bool `json:"retired,omitempty"`
}

func relayControlPath(dataDir string) string {
	return filepath.Join(dataDir, "state", "relay-control.json")
}

// loadRelayControl reads the persisted control state. A missing file means
// no drain and no retirement. A file that exists but cannot be read is an
// error: guessing would silently re-enable deposits.
func loadRelayControl(dataDir string) (relayControlState, error) {
	var st relayControlState
	err := fsutil.ReadJSON(relayControlPath(dataDir), &st)
	if errors.Is(err, os.ErrNotExist) {
		return relayControlState{}, nil
	}
	return st, err
}

// persistRelayControl writes the current control state durably. The caller
// rolls its in-memory change back when this fails, so memory and disk never
// disagree about a change that was reported to the operator.
// Callers hold relayCtlMu from the in-memory change through this write.
func (n *Node) persistRelayControl() error {
	n.mu.Lock()
	st := relayControlState{Drain: n.hubDrain, Retired: n.hubRetired}
	n.mu.Unlock()
	path := relayControlPath(n.dataDir)
	if n.relayControlWrite != nil {
		return n.relayControlWrite(path, st)
	}
	_, err := fsutil.WriteJSONAtomic(path, st, 0o600)
	return err
}

// openHubMailbox restores the persisted control state and opens the hub
// mailbox. A retired mailbox is not reopened: retirement removed the mailbox
// directory and must survive restarts instead of being undone by them.
func (n *Node) openHubMailbox() error {
	ctl, err := loadRelayControl(n.dataDir)
	if err != nil {
		return fmt.Errorf("relay control state: %w", err)
	}
	n.mu.Lock()
	n.hubDrain, n.hubRetired = ctl.Drain, ctl.Retired
	n.mu.Unlock()
	if ctl.Retired {
		return nil
	}
	mb, err := hub.Open(filepath.Join(n.dataDir, "state", "hub"))
	if err != nil {
		return err
	}
	n.hub = mb
	return nil
}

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
	n.relayCtlMu.Lock()
	defer n.relayCtlMu.Unlock()
	n.mu.Lock()
	if n.hubRetired {
		n.mu.Unlock()
		return nil, apiErr(localapi.CodeConflict, "the hub mailbox is already retired")
	}
	prev := n.hubDrain
	n.hubDrain = drain
	n.mu.Unlock()
	if err := n.persistRelayControl(); err != nil {
		n.mu.Lock()
		n.hubDrain = prev
		n.mu.Unlock()
		return nil, fmt.Errorf("the drain change could not be persisted: %w", err)
	}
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
	n.relayCtlMu.Lock()
	defer n.relayCtlMu.Unlock()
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
	// Persist the retirement before removing the directory: a crash between
	// the two must not let a restart reopen the mailbox.
	n.mu.Lock()
	n.hubRetired = true
	n.mu.Unlock()
	if err := n.persistRelayControl(); err != nil {
		n.mu.Lock()
		n.hubRetired = false
		n.mu.Unlock()
		return nil, fmt.Errorf("the retirement could not be persisted: %w", err)
	}
	if err := n.hub.Close(); err != nil {
		return nil, err
	}
	dir := filepath.Join(n.dataDir, "state", "hub")
	if err := os.RemoveAll(dir); err != nil {
		return nil, err
	}
	n.log.Warn("hub mailbox retired: the empty mailbox directory was removed", "dir", dir)
	return n.relayControlView(), nil
}
