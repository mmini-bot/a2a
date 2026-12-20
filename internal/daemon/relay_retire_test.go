package daemon

import (
	"context"
	"io/fs"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
)

func TestRelayDisabledHubRetainsMailboxUntilReenabled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _, h := relayPeers(t, false)
		_, raw, err := a.makeEnvelope("b", envelope.KindText, []byte("retire sweep"), "text/plain",
			envOpts{Deadline: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.hub.Put(raw, time.Now()); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(h.dataDir, "state", "hub")
		count := func() int {
			n := 0
			_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
				// Only stored envelopes count: the generation identity and
				// the durability journal are mailbox metadata, not mail.
				if err == nil && !d.IsDir() && d.Name() != "generation" && d.Name() != "journal.jsonl" {
					n++
				}
				return nil
			})
			return n
		}
		before := count()
		if before == 0 {
			t.Fatal("mailbox has no stored files")
		}
		h.cfg.Relay = config.RelayConfig{}
		time.Sleep(2 * time.Hour)
		h.hubExchange(context.Background())
		if after := count(); after != before {
			t.Fatalf("disabled hub swept mailbox: %d -> %d files", before, after)
		}
		h.cfg.Relay = config.RelayConfig{Enabled: true, Hub: "h"}
		h.hubExchange(context.Background())
		if after := count(); after >= before {
			t.Fatalf("re-enabled hub did not sweep expired mail: %d -> %d files", before, after)
		}
		if left, err := h.hub.List("b", time.Now()); err != nil || len(left) != 0 {
			t.Fatalf("expired mail still listed: %d %v", len(left), err)
		}
	})
}
