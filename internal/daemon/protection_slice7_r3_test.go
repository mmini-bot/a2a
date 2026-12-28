package daemon

import (
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	dp "github.com/mmini-bot/a2a/internal/delegationprotection"
	"github.com/mmini-bot/a2a/internal/delegationprovisioning"
)

// TestProvisionedProtectionConcurrentProfileCheckPreservesPending pauses an
// apply after its pending record is durable while the roster profile-check
// path runs concurrently. The profile-check path must wait for the protection
// store lock and must not discard the in-flight record; after the post-commit
// crash the committed mutation is recovered by exactly one audit event.
func TestProvisionedProtectionConcurrentProfileCheckPreservesPending(t *testing.T) {
	api, node, n, _ := provisionedProtectionFixture(t)
	head := provisionedHead(t, n)
	c3 := provisionedNextCandidate(t, head, func(c *dp.Change) {
		c.Rules[0].State = dp.RequiredFresh
	})
	digest, err := c3.Digest()
	if err != nil {
		t.Fatal(err)
	}
	body := protectionBody(t, c3, n.keys.Sign, "enable_fresh")

	published := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseApply := func() { releaseOnce.Do(func() { close(release) }) }
	crash := errors.New("crash after journal commit")
	restorePending := dp.InjectFaultAfterPendingPublish(func(*dp.Change) error {
		close(published)
		<-release
		return nil
	})
	restoreCommit := dp.InjectFaultAfterJournalCommit(func(*dp.Change) error { return crash })
	defer func() {
		releaseApply()
		restoreCommit()
		restorePending()
	}()

	applied := make(chan int, 1)
	go func() {
		code, _, _ := protectionPostRaw(t, api, body)
		applied <- code
	}()
	select {
	case <-published:
	case <-time.After(10 * time.Second):
		t.Fatal("apply did not publish its pending record")
	}
	if pendingProtectionCount(t, n) != 1 {
		t.Fatal("pending protection record missing after publication")
	}

	rosterDone := make(chan struct{})
	go func() {
		defer close(rosterDone)
		node.publishProfileViolationCheck()
	}()
	select {
	case <-rosterDone:
		t.Fatal("roster profile check completed while apply held the protection store lock")
	case <-time.After(250 * time.Millisecond):
	}
	if pendingProtectionCount(t, n) != 1 {
		t.Fatal("concurrent roster profile check removed in-flight pending protection record")
	}

	releaseApply()
	select {
	case code := <-applied:
		if code != http.StatusInternalServerError {
			t.Fatalf("interrupted apply status = %d, want 500", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("apply did not return after release")
	}
	select {
	case <-rosterDone:
	case <-time.After(10 * time.Second):
		t.Fatal("roster profile check did not complete after apply released the lock")
	}

	protectionEvents := func() int {
		count := 0
		for _, rec := range provisionedAuditRecords(t, n) {
			if rec.Event.DetailDigest == digest &&
				(rec.Event.Kind == "protection_state_change" || rec.Event.Kind == "protection_downgrade") {
				count++
			}
		}
		return count
	}
	if pendingProtectionCount(t, n) != 0 || protectionEvents() != 1 {
		t.Fatalf("after concurrent resolution pending=%d events=%d", pendingProtectionCount(t, n), protectionEvents())
	}
	if _, err := delegationprovisioning.LoadProtectionHead(n.dir, n.keys.Sign); err != nil {
		t.Fatalf("load protection head after concurrent resolution: %v", err)
	}
	if err := n.check(); err != nil {
		t.Fatalf("startup recovery after concurrent check: %v", err)
	}
	if pendingProtectionCount(t, n) != 0 || protectionEvents() != 1 {
		t.Fatalf("after startup recovery pending=%d events=%d", pendingProtectionCount(t, n), protectionEvents())
	}
}
