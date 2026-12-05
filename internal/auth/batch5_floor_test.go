package auth

// Batch 5, item 4 (round one 17): a clock step must not reopen a nonce window.
// The verifier keeps the highest time it has observed (a floor); a forward step
// raises it, purging the records it makes useless, and a later backward step
// does not lower it, so a request whose ts is older than the floor minus Skew
// is refused wherever the wall clock has gone.
//
// Expected to fail on the code before the fix: pruning used the wall clock
// alone, so a forward step deleted live records and a step back made the same
// request acceptable again.

import (
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/identity"
	"github.com/mmini-bot/a2a/internal/ids"
)

// requestAt is a captured request signed with an explicit timestamp, as a peer
// whose clock reads ts would send it.
func requestAt(t *testing.T, k *identity.Keys, ts time.Time) signedRequest {
	t.Helper()
	body := []byte(`{"envelopes":[]}`)
	f := &Fields{Node: k.NodeID, Key: identity.SignKeyString(k.Sign.Public().(ed25519.PublicKey)),
		TS: ids.Format(ts), Nonce: ids.Random(16), Body: bodyHash(body), Target: receiver}
	f.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(k.Sign, signingString(kindReq, http.MethodPost, "/v1/sync", f)))
	return signedRequest{header: f.String(), nonce: f.Nonce, body: body}
}

func TestForwardClockStepCannotReopenAPurgedNonce(t *testing.T) {
	k := peerKeys(t)
	base := time.Now()
	v := NewVerifier(receiver)
	v.now = func() time.Time { return base }

	r1 := requestAt(t, k, base)
	if err := r1.verify(v, k); err != nil {
		t.Fatalf("the first delivery was refused: %v", err)
	}

	// The clock jumps forward past NonceKeep and a request is accepted there,
	// which is what purges r1's record.
	jumped := base.Add(NonceKeep + time.Minute)
	v.now = func() time.Time { return jumped }
	// This request is a peer's, signed by the wall clock, so a verifier with a
	// floor refuses it as stale. Either way the local clock reading at the
	// jump is evidence: the floor moves and the prune runs before the
	// timestamp is judged.
	_ = requestAt(t, k, time.Now()).verify(v, k)

	// The clock steps back inside r1's timestamp window. The nonce record is
	// gone; the floor is not.
	v.now = func() time.Time { return base.Add(time.Minute) }
	if err := r1.verify(v, k); err == nil {
		t.Errorf("after a forward step and a step back, a purged nonce was accepted again")
	}
}

func TestTheFloorSurvivesARestart(t *testing.T) {
	k := peerKeys(t)
	base := time.Now()
	dir := filepath.Join(t.TempDir(), "nonces")
	v := durable(t, dir)
	v.now = func() time.Time { return base }

	r1 := requestAt(t, k, base)
	if err := r1.verify(v, k); err != nil {
		t.Fatal(err)
	}
	jumped := base.Add(NonceKeep + time.Minute)
	v.now = func() time.Time { return jumped }
	_ = requestAt(t, k, time.Now()).verify(v, k)

	// A new process, with the wall clock back where it was.
	restarted := durable(t, dir)
	restarted.now = func() time.Time { return base.Add(time.Minute) }
	if err := r1.verify(restarted, k); err == nil {
		t.Errorf("after a restart, a forward clock step was forgotten and the nonce was accepted again")
	}
	if err := requestAt(t, k, base.Add(time.Minute)).verify(restarted, k); err == nil {
		t.Errorf("a request older than the floor minus Skew was accepted; the node must fail closed")
	}
}

func TestABackwardStepWithinSkewStillServes(t *testing.T) {
	k := peerKeys(t)
	base := time.Now()
	v := NewVerifier(receiver)
	v.now = func() time.Time { return base }
	if err := requestAt(t, k, base).verify(v, k); err != nil {
		t.Fatal(err)
	}
	// A five-minute correction back: inside the 15-minute tolerance.
	v.now = func() time.Time { return base.Add(-5 * time.Minute) }
	if err := requestAt(t, k, base.Add(-5*time.Minute)).verify(v, k); err != nil {
		t.Errorf("a backward clock step of five minutes refused a correctly signed request: %v", err)
	}
}
