package acceptance

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRelayDrainRetireCLI(t *testing.T) {
	t.Parallel()
	h := &Host{Name: "h"}
	_ = prepareLocalBench(t, PairOptions{}, h)
	configureRelay(t, h, true)
	h.StartDaemon()
	defer h.KillDaemon()

	if _, se, code := h.Run("relay", "retire"); code == 0 {
		t.Fatalf("retire without drain succeeded: %s", se)
	}
	if _, se, code := h.Run("relay", "drain"); code != 0 {
		t.Fatalf("relay drain failed: exit %d: %s", code, se)
	}
	if _, se, code := h.Run("relay", "status"); code != 0 {
		t.Fatalf("relay status failed: exit %d: %s", code, se)
	}
	if _, se, code := h.Run("relay", "retire"); code != 0 {
		t.Fatalf("relay retire after drain failed: exit %d: %s", code, se)
	}
	if _, err := os.Stat(filepath.Join(h.Dir, "state", "hub")); !os.IsNotExist(err) {
		t.Fatalf("retired hub mailbox directory still exists: %v", err)
	}
}
