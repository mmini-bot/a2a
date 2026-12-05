package auth

// Tests for review finding 2.2: replay protection must survive a restart. A
// verifier built from the same state directory, as the daemon builds it at
// start-up, must still refuse a nonce the previous process accepted, and the
// nonce must be on disk before VerifyRequest lets the request through.
//
// VerifyResponse is not covered here: it keeps no state. It checks that a
// response is bound to the nonce of the request this node itself just sent
// (and signed by the expected peer, inside Skew); there is nothing to remember
// across a restart, because a response to a request from before the restart
// is never waited for.

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/identity"
)

const receiver = "receiver"

func peerKeys(t *testing.T) *identity.Keys {
	t.Helper()
	k, err := identity.Init(t.TempDir(), "peer")
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func lookupFor(k *identity.Keys) KeyLookup {
	pub := identity.SignKeyString(k.Sign.Public().(ed25519.PublicKey))
	return func(node string) (string, bool) {
		if node == k.NodeID {
			return pub, true
		}
		return "", false
	}
}

// signedRequest is one captured request: its header, nonce and body.
type signedRequest struct {
	header, nonce string
	body          []byte
}

func newRequest(k *identity.Keys) signedRequest {
	body := []byte(`{"envelopes":[]}`)
	h, nonce := SignRequest(k, "POST", "/v1/sync", body, receiver)
	return signedRequest{header: h, nonce: nonce, body: body}
}

func (r signedRequest) verify(v *Verifier, k *identity.Keys) error {
	_, err := v.VerifyRequest(r.header, "POST", "/v1/sync", r.body, lookupFor(k))
	return err
}

func durable(t *testing.T, dir string) *Verifier {
	t.Helper()
	v, err := NewDurableVerifier(receiver, dir)
	if err != nil {
		t.Fatalf("building a verifier from %s failed: %v", dir, err)
	}
	return v
}

// recordFiles lists the nonce records in dir (not temporary files).
func recordFiles(t *testing.T, dir string) (records, temps []string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			temps = append(temps, e.Name())
		} else if !e.IsDir() {
			records = append(records, filepath.Join(dir, e.Name()))
		}
	}
	return records, temps
}

// A captured request replayed after the receiver restarts is refused.
//
// Expected to fail on the code before the fix: the verifier's nonce memory
// was a map in memory only (auth.go, NewVerifier), so a new process accepted
// the same nonce again.
func TestReplayAfterARestartIsRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nonces")
	k := peerKeys(t)
	req := newRequest(k)
	if err := req.verify(durable(t, dir), k); err != nil {
		t.Fatalf("the first delivery was refused: %v", err)
	}
	restarted := durable(t, dir)
	err := req.verify(restarted, k)
	if err == nil || !strings.Contains(err.Error(), "replayed") {
		t.Errorf("the same request after a restart was answered %v; want it refused as a replay", err)
	}
	if err := newRequest(k).verify(restarted, k); err != nil {
		t.Errorf("a fresh request after the restart was refused: %v", err)
	}
}

// When VerifyRequest returns nil the nonce is already on disk, so a handler is
// only ever reached for a nonce a restart would remember. Checked from a
// verifier built fresh from the same directory, without calling any handler.
//
// Expected to fail on the code before the fix: nothing was written.
func TestAnAcceptedNonceIsOnDiskWhenVerifyReturns(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nonces")
	k := peerKeys(t)
	req := newRequest(k)
	if err := req.verify(durable(t, dir), k); err != nil {
		t.Fatal(err)
	}
	if !durable(t, dir).Seen(k.NodeID, req.nonce) {
		t.Errorf("a verifier built from the same directory does not report the accepted nonce as seen")
	}
}

// If the nonce cannot be recorded durably, the request is refused: it must
// not reach a handler, and nothing about it is remembered.
//
// Expected to fail on the code before the fix: the request was accepted.
func TestARequestWhoseNonceCannotBeRecordedIsRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nonces")
	k := peerKeys(t)
	v := durable(t, dir)
	req := newRequest(k)
	restore := fsutil.InjectFileSyncFailure(dir, errors.New("simulated: the disk did not take the record"))
	err := req.verify(v, k)
	restore()
	if err == nil {
		t.Fatalf("a request whose nonce could not be recorded was accepted")
	}
	if durable(t, dir).Seen(k.NodeID, req.nonce) {
		t.Errorf("a nonce whose record failed is reported as seen after a restart")
	}
	if _, temps := recordFiles(t, dir); len(temps) != 0 {
		t.Errorf("temporary files were left behind: %v", temps)
	}
}

// NonceKeep and the clock. A request's timestamp must be inside Skew (15 min)
// of the verification time and NonceKeep is 30 min, so with honest clocks the
// same request can never be valid again once its nonce has expired. These
// tests move the verifier's clock, which is the rule being tested: the
// verification time is the later of the wall clock and the monotonic floor, and
// a request signed at the verifier's clock is accepted after a step.
func TestNonceKeepIsHonouredAndTheClockMovingBackDoesNotForget(t *testing.T) {
	k := peerKeys(t)
	t0 := time.Now()
	at := func(v *Verifier, d time.Duration) { v.now = func() time.Time { return t0.Add(d) } }

	t.Run("a nonce recorded inside NonceKeep is refused", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "nonces")
		v := durable(t, dir)
		at(v, 0)
		req := newRequest(k)
		if err := req.verify(v, k); err != nil {
			t.Fatal(err)
		}
		at(v, NonceKeep-time.Minute)
		if err := req.verify(v, k); err == nil {
			t.Errorf("a nonce recorded %s ago was accepted again", NonceKeep-time.Minute)
		}
	})

	t.Run("a nonce recorded outside NonceKeep is forgotten, in memory and on disk", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "nonces")
		v := durable(t, dir)
		at(v, 0)
		old1, old2 := requestAt(t, k, t0), requestAt(t, k, t0)
		if err := old1.verify(v, k); err != nil {
			t.Fatal(err)
		}
		if err := old2.verify(v, k); err != nil {
			t.Fatal(err)
		}
		at(v, NonceKeep+time.Minute)
		if err := requestAt(t, k, t0.Add(NonceKeep+time.Minute)).verify(v, k); err != nil {
			t.Fatal(err)
		}
		if v.Seen(k.NodeID, old2.nonce) {
			t.Errorf("a nonce recorded %s ago is still reported as seen", NonceKeep+time.Minute)
		}
		if records, _ := recordFiles(t, dir); len(records) != 1 {
			t.Errorf("want only the newest record left on disk after pruning, found %d", len(records))
		}
		// The record is gone; the timestamp is now outside the floor's window,
		// so the request is refused as stale rather than accepted as a replay.
		if err := old1.verify(v, k); err == nil {
			t.Errorf("a purged nonce was accepted after the clock moved on")
		}
	})

	t.Run("a nonce recorded in the future of the clock still counts as seen", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "nonces")
		v := durable(t, dir)
		at(v, 0)
		req := newRequest(k)
		if err := req.verify(v, k); err != nil {
			t.Fatal(err)
		}
		at(v, -2*time.Hour) // the wall clock was moved back
		if err := newRequest(k).verify(v, k); err != nil {
			t.Fatal(err) // also gives pruning a chance to run at the earlier time
		}
		if err := req.verify(v, k); err == nil {
			t.Errorf("after the clock moved back, a nonce recorded 'in the future' was accepted again")
		}
		if !v.Seen(k.NodeID, req.nonce) {
			t.Errorf("after the clock moved back, the nonce is no longer reported as seen")
		}
	})
}

// Two verifiers over one directory, as two processes would be: each request,
// delivered to both at once, is accepted exactly once; every record left is
// whole; and a restart reads them all back.
//
// Expected to fail on the code before the fix: each verifier had its own
// memory and both accepted every request.
func TestTwoVerifiersOverOneDirectoryNeverAcceptTheSameNonceTwice(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nonces")
	k := peerKeys(t)
	v1, v2 := durable(t, dir), durable(t, dir)
	const n = 40
	reqs := make([]signedRequest, n)
	accepted := make([]int, n)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := range reqs {
		reqs[i] = newRequest(k)
		for _, v := range []*Verifier{v1, v2} {
			wg.Add(1)
			go func(i int, v *Verifier) {
				defer wg.Done()
				if reqs[i].verify(v, k) == nil {
					mu.Lock()
					accepted[i]++
					mu.Unlock()
				}
			}(i, v)
		}
	}
	wg.Wait()
	for i, c := range accepted {
		if c != 1 {
			t.Errorf("request %d was accepted %d times by two verifiers over one directory, want exactly once", i, c)
		}
	}
	records, temps := recordFiles(t, dir)
	if len(records) != n || len(temps) != 0 {
		t.Errorf("want %d whole records and no temporary files, found %d records and %d temporary files", n, len(records), len(temps))
	}
	for _, path := range records {
		b, err := os.ReadFile(path)
		var rec map[string]any
		if err != nil || json.Unmarshal(b, &rec) != nil || rec["node"] == "" || rec["nonce"] == "" || rec["at"] == "" {
			t.Errorf("record %s is not whole: %q (%v)", filepath.Base(path), b, err)
		}
	}
	restarted := durable(t, dir)
	for i, r := range reqs {
		if !restarted.Seen(k.NodeID, r.nonce) {
			t.Errorf("after a restart, the nonce of request %d is not reported as seen", i)
		}
	}
}
