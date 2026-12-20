package daemon

import (
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/quota"
)

func TestIdleQuotaBucketsArePruned(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	n := &Node{quota: quota.NewWithClock(quota.Limits{Rate: 1, Burst: 1}, func() time.Time { return now })}
	if ok, _ := n.limiter().Allow("a"); !ok {
		t.Fatal("first request was refused")
	}
	if removed := n.pruneQuota(); removed != 0 {
		t.Fatalf("pruned %d fresh buckets, want 0", removed)
	}
	now = now.Add(2 * time.Second)
	if removed := n.pruneQuota(); removed != 1 {
		t.Fatalf("pruned %d idle buckets, want 1", removed)
	}
	if ok, _ := n.limiter().Allow("a"); !ok {
		t.Fatal("fresh bucket after pruning was refused")
	}
}
