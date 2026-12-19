package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/store"
)

func TestDirectAndRelayRaceCreatesOneInboxRow(t *testing.T) {
	for _, order := range []string{"hub-first", "direct-first"} {
		t.Run(order, func(t *testing.T) {
			a, b, _, _ := receiptNodes(t)
			mb := localMailbox(t, b)
			_, id := queueText(t, a, "b", "race "+order)
			o, _ := a.st.GetOut(id)
			if err := mb.Put(o.Envelope, time.Now()); err != nil {
				t.Fatal(err)
			}
			check := func(stage string) int {
				in, ok := b.st.FindIn(id)
				if !ok || in.State != envelope.RxAvailable {
					t.Fatalf("%s: inbox row = %v %+v", stage, ok, in)
				}
				rows := b.st.ListIn(func(r *store.InRecord) bool {
					return r.From == "a" && r.Kind != envelope.KindReceipt
				})
				if len(rows) != 1 {
					t.Fatalf("%s: ordinary inbox rows = %d", stage, len(rows))
				}
				return receiptRowsFor(b, id)
			}
			if order == "hub-first" {
				b.hubPull(context.Background())
				before := check("after hub")
				if ans := b.acceptInbound("a", envelope.Wrapper{Envelope: o.Envelope}, pathPushedByPeer); ans.Status != store.AnswerAccepted {
					t.Fatalf("direct redelivery: %+v", ans)
				}
				if after := check("after direct"); after != before {
					t.Fatalf("receipt rows changed on redelivery: %d -> %d", before, after)
				}
			} else {
				if ans := b.acceptInbound("a", envelope.Wrapper{Envelope: o.Envelope}, pathPushedByPeer); ans.Status != store.AnswerAccepted {
					t.Fatalf("direct first: %+v", ans)
				}
				if before := check("after direct"); before != 0 {
					t.Fatalf("direct first queued %d receipts", before)
				}
				b.hubPull(context.Background())
				if after := check("after hub"); after != 1 {
					t.Fatalf("hub redelivery queued %d receipts, want one", after)
				}
				b.hubPull(context.Background())
				if after := check("after second hub poll"); after != 1 {
					t.Fatalf("receipt rows changed on second poll: %d", after)
				}
			}
		})
	}
}
