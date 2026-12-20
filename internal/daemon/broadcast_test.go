package daemon

import (
	"errors"
	"fmt"
	"testing"

	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/roster"
)

func TestBroadcastPeerIDsStayBounded(t *testing.T) {
	got, err := broadcastPeerIDs([]string{"a", "b", "a", ""}, "a")
	if err != nil || len(got) != 1 || got[0] != "b" {
		t.Fatalf("got %v %v", got, err)
	}
	if _, err := broadcastPeerIDs([]string{"a"}, "a"); err != errBroadcastNone {
		t.Fatalf("self only: %v", err)
	}
	var ids []string
	for i := 0; i < maxBroadcastRecipients+1; i++ {
		ids = append(ids, fmt.Sprintf("node-%02d", i))
	}
	if _, err := broadcastPeerIDs(ids, "nobody"); err != errBroadcastWide {
		t.Fatalf("wide roster: %v", err)
	}
	ok, err := broadcastPeerIDs(ids[:maxBroadcastRecipients], "nobody")
	if err != nil || len(ok) != maxBroadcastRecipients {
		t.Fatalf("cap: %d %v", len(ok), err)
	}
	for _, tc := range []struct {
		peers int
		wide  bool
	}{
		{63, false},
		{64, false},
		{65, true},
	} {
		out, err := broadcastPeerIDs(ids[:tc.peers], "nobody")
		if len(out) != tc.peers {
			t.Fatalf("%d peers returned %d ids", tc.peers, len(out))
		}
		if tc.wide && !errors.Is(err, errBroadcastWide) {
			t.Fatalf("%d peers: err = %v, want errBroadcastWide", tc.peers, err)
		}
		if !tc.wide && err != nil {
			t.Fatalf("%d peers: unexpected err %v", tc.peers, err)
		}
	}
}

// broadRoster installs a roster on a with peerCount other nodes. The other
// entries reuse a's public fields under unique ids; broadcastTargets only
// needs a valid signed roster and never dials the placeholder peers.
func broadRoster(t *testing.T, peerCount int) *reachNode {
	t.Helper()
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	nodes := []roster.Node{withListen(a.pub, "https://"+a.listen)}
	for i := 0; i < peerCount; i++ {
		n := a.pub
		n.ID = fmt.Sprintf("n%02d", i)
		n.Listen = nil
		nodes = append(nodes, n)
	}
	rs.publish(nodes, a)
	return a
}

func TestBroadcastTargetsHonor63And64And65Peers(t *testing.T) {
	for _, tc := range []struct {
		peers int
		wide  bool
	}{
		{63, false},
		{64, false},
		{65, true},
	} {
		a := broadRoster(t, tc.peers)
		targets, err := a.broadcastTargets()
		if tc.wide {
			var le *localapi.Error
			if !errors.As(err, &le) || le.Code != localapi.CodeBroadcastTooWide {
				t.Fatalf("%d peers: err = %v, want BROADCAST_TOO_WIDE", tc.peers, err)
			}
			if le.Resolved != tc.peers || le.Limit != maxBroadcastRecipients || le.Guidance == "" {
				t.Fatalf("%d peers: refusal = %+v", tc.peers, le)
			}
			if len(targets) != 0 {
				t.Fatalf("%d peers: targets = %v, want none", tc.peers, targets)
			}
			continue
		}
		if err != nil || len(targets) != tc.peers {
			t.Fatalf("%d peers: got %d targets, err=%v", tc.peers, len(targets), err)
		}
	}
}

func TestBroadcastRefuses65WithoutQueueing(t *testing.T) {
	a := broadRoster(t, 65)
	_, err := postSend(t, a, `{"to":"*","broadcast":true,"text":"all hands"}`)
	var le *localapi.Error
	if !errors.As(err, &le) || le.Code != localapi.CodeBroadcastTooWide {
		t.Fatalf("65-peer broadcast error = %v", err)
	}
	if le.Resolved != 65 || le.Limit != maxBroadcastRecipients || le.Guidance == "" {
		t.Fatalf("65-peer refusal = %+v", le)
	}
	if rows := a.st.ListOut(nil); len(rows) != 0 {
		t.Fatalf("65-peer broadcast queued %d row(s), want 0", len(rows))
	}
}

func TestBroadcastSkipsUnreachablePeerAndNamesIt(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNodeWith(t, "a", rs.pub, false)
	b := newReachNode(t, "b", rs.pub)
	c := newReachNodeWith(t, "c", rs.pub, false)
	rs.publish([]roster.Node{
		a.pub,
		withListen(b.pub, "https://"+b.listen),
		c.pub,
	}, a, b, c)
	out, err := postSend(t, a, `{"to":"*","broadcast":true,"text":"all hands"}`)
	if err != nil {
		t.Fatal(err)
	}
	resp := out.(*localapi.SendResponse)
	if len(resp.Recipients) != 1 || resp.Recipients[0].Peer != "b" {
		t.Fatalf("recipients = %+v, want only b", resp.Recipients)
	}
	if len(resp.Skipped) != 1 || resp.Skipped[0].Peer != "c" ||
		(resp.Skipped[0].Code != localapi.CodeUnroutable && resp.Skipped[0].Code != localapi.CodeNoCurrentPath) {
		t.Fatalf("skipped = %+v, want c skipped as unroutable", resp.Skipped)
	}
}

func TestBroadcastRefusesEmptyRecipientSet(t *testing.T) {
	a := broadRoster(t, 0)
	_, err := postSend(t, a, `{"to":"*","broadcast":true,"text":"all hands"}`)
	var le *localapi.Error
	if !errors.As(err, &le) || le.Code != localapi.CodeBroadcastNone {
		t.Fatalf("empty broadcast error = %v", err)
	}
	if rows := a.st.ListOut(nil); len(rows) != 0 {
		t.Fatalf("empty broadcast queued %d row(s)", len(rows))
	}
}

func TestBroadcastRefusesReceiptAndAccessKinds(t *testing.T) {
	a := broadRoster(t, 1)
	for _, kind := range []string{"receipt", "access.request"} {
		_, err := postSend(t, a, fmt.Sprintf(`{"to":"*","broadcast":true,"kind":%q,"text":"x"}`, kind))
		var le *localapi.Error
		if !errors.As(err, &le) || le.Code != localapi.CodeBadRequest {
			t.Fatalf("broadcast kind %s: err = %v, want BAD_REQUEST", kind, err)
		}
	}
	if rows := a.st.ListOut(nil); len(rows) != 0 {
		t.Fatalf("refused kinds queued %d row(s)", len(rows))
	}
}
