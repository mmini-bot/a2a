package daemon

// Tests for L1/L2 destination-path enforcement, driven through apiSend and
// apiBroadcast with the existing in-process daemon fixtures.

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/blob"
	"github.com/mmini-bot/a2a/internal/l3scan"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/roster"
)

// l1l2Cluster builds a and b in one signed roster with b's listen endpoints
// set by the caller. a keeps its real loopback listener; b needs no real
// listener because these tests inspect the local queue.
func l1l2Cluster(t *testing.T, bListen ...string) (*reachNode, *reachNode) {
	t.Helper()
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNodeWith(t, "b", rs.pub, false)
	rs.publish([]roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, bListen...),
	}, a, b)
	return a, b
}

func wantL1L2Refused(t *testing.T, n *reachNode, err error, peer, class string) {
	t.Helper()
	wantRefusal(t, err, localapi.CodeL1L2PublicPathForbidden)
	var le *localapi.Error
	if !errors.As(err, &le) {
		t.Fatalf("error is not *localapi.Error: %v", err)
	}
	if !strings.Contains(le.Message, peer) {
		t.Fatalf("refusal message %q does not name roster peer %q", le.Message, peer)
	}
	evs := auditEvents(t, n.dataDir, "l1l2_public_path_forbidden")
	if len(evs) != 1 {
		t.Fatalf("%d refusal events, want 1", len(evs))
	}
	ev := evs[0]
	if ev["side"] != "sender" || ev["reason"] != "public_path" ||
		ev["peer"] != peer || ev["data_class"] != class {
		t.Fatalf("refusal event = %v, want sender/public_path/%s/%s", ev, peer, class)
	}
	if _, ok := ev["from_agent"]; !ok {
		t.Fatalf("refusal event lacks from_agent: %v", ev)
	}
}

func TestL1L2PublicIPv4Refused(t *testing.T) {
	for _, dc := range []string{"L1", "L2"} {
		t.Run(dc, func(t *testing.T) {
			a, _ := l1l2Cluster(t, "https://203.0.113.10:9443")
			const canary = "CANARY-L1L2-payload-8f3a"
			_, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: dc, Text: canary})
			wantL1L2Refused(t, a, err, "b", dc)
			noRowQueued(t, a)
			var le *localapi.Error
			errors.As(err, &le)
			if strings.Contains(le.Message, canary) {
				t.Fatalf("refusal message echoes the payload: %q", le.Message)
			}
			if logs := auditText(t, a); strings.Contains(logs, canary) {
				t.Fatalf("audit log echoes the refused payload: %s", logs)
			}
		})
	}
}

func TestL1L2PublicRefusalWritesNothing(t *testing.T) {
	a, _ := l1l2Cluster(t, "https://203.0.113.10:9443")
	payload := []byte("L1 attachment bytes")
	hash := blob.HashBytes(payload)
	_, err := sendL3(t, a, localapi.SendRequest{
		To: "b", Kind: "file", DataClass: "L1",
		AttachData: base64.StdEncoding.EncodeToString(payload), AttachName: "doc.txt",
		IdempotencyKey: "l1-idem", Text: "note",
	})
	wantL1L2Refused(t, a, err, "b", "L1")
	noRowQueued(t, a)
	if blob.Has(a.dataDir, hash) {
		t.Fatal("attachment blob was written for a refused L1 send")
	}
	if _, ok := a.st.FindOutByIdem("l1-idem"); ok {
		t.Fatal("idempotency record exists for a refused L1 send")
	}
}

func TestL1L2LocalAndOverlayPathsAccepted(t *testing.T) {
	for _, tc := range []struct {
		name   string
		class  string
		listen []string
	}{
		{"L1 RFC1918 10/8", "L1", []string{"https://10.1.2.3:9443"}},
		{"L1 RFC1918 172.16/12", "L1", []string{"https://172.16.5.6:9443"}},
		{"L1 RFC1918 192.168/16", "L1", []string{"https://192.168.1.9:9443"}},
		{"L2 CGNAT 100.64/10", "L2", []string{"https://100.64.12.34:9443"}},
		{"loopback IPv4", "L1", []string{"https://127.0.0.1:9443"}},
		{"loopback IPv6", "L2", []string{"https://[::1]:9443"}},
		{"IPv6 ULA", "L2", []string{"https://[fd12:3456::1]:9443"}},
		{"IPv4 link-local", "L1", []string{"https://169.254.1.2:9443"}},
		{"IPv6 link-local", "L2", []string{"https://[fe80::1]:9443"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := l1l2Cluster(t, tc.listen...)
			resp, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: tc.class, Text: "hello"})
			if err != nil {
				t.Fatalf("send refused: %v", err)
			}
			if resp.MsgID == "" {
				t.Fatal("send returned no message id")
			}
			if rows := a.st.ListOut(nil); len(rows) != 1 || rows[0].Peer != "b" {
				t.Fatalf("outbox rows = %+v, want one row to b", rows)
			}
			if evs := auditEvents(t, a.dataDir, "l1l2_public_path_forbidden"); len(evs) != 0 {
				t.Fatalf("unexpected refusal events: %v", evs)
			}
		})
	}
}

func TestL1L2PublicOrNonLiteralPathsRefused(t *testing.T) {
	for _, tc := range []struct {
		name   string
		class  string
		listen []string
	}{
		{"public IPv6", "L1", []string{"https://[2001:db8::1]:9443"}},
		{"mixed private and public", "L1", []string{"https://10.0.0.5:9443", "https://203.0.113.10:9443"}},
		{"hostname", "L2", []string{"https://peer.example.test:9443"}},
		{"localhost hostname", "L1", []string{"https://localhost:9443"}},
		{"no listen endpoints", "L1", nil},
		{"unspecified IPv4", "L1", []string{"https://0.0.0.0:9443"}},
		{"unspecified IPv6", "L2", []string{"https://[::]:9443"}},
		{"multicast IPv4", "L1", []string{"https://224.0.0.1:9443"}},
		{"multicast IPv6", "L2", []string{"https://[ff02::1]:9443"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := l1l2Cluster(t, tc.listen...)
			_, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: tc.class, Text: "hello"})
			wantL1L2Refused(t, a, err, "b", tc.class)
			noRowQueued(t, a)
		})
	}
}

func TestL0AndUnclassifiedToPublicAccepted(t *testing.T) {
	for _, dc := range []string{"L0", ""} {
		t.Run("class="+dc, func(t *testing.T) {
			a, _ := l1l2Cluster(t, "https://203.0.113.10:9443")
			resp, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: dc, Text: "hello"})
			if err != nil {
				t.Fatalf("send to public peer refused: %v", err)
			}
			if resp.MsgID == "" {
				t.Fatal("send returned no message id")
			}
			if rows := a.st.ListOut(nil); len(rows) != 1 {
				t.Fatalf("%d outbox rows, want 1", len(rows))
			}
			if evs := auditEvents(t, a.dataDir, "l1l2_public_path_forbidden"); len(evs) != 0 {
				t.Fatalf("unexpected refusal events: %v", evs)
			}
		})
	}
}

func TestDeclaredL1L2ReplyToPublicRefused(t *testing.T) {
	a, _ := l1l2Cluster(t, "https://203.0.113.10:9443")
	parent, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: "L0", Text: "parent"})
	if err != nil {
		t.Fatalf("L0 parent send failed: %v", err)
	}
	before := len(a.st.ListOut(nil))
	for i, dc := range []string{"L1", "L2"} {
		_, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: dc, InReplyTo: parent.MsgID, Text: "reply"})
		wantRefusal(t, err, localapi.CodeL1L2PublicPathForbidden)
		if n := len(a.st.ListOut(nil)); n != before {
			t.Fatalf("reply %s queued a row: %d -> %d", dc, before, n)
		}
		evs := auditEvents(t, a.dataDir, "l1l2_public_path_forbidden")
		if len(evs) != i+1 || evs[i]["peer"] != "b" || evs[i]["data_class"] != dc || evs[i]["reason"] != "public_path" {
			t.Fatalf("refusal events = %v, want one %s event for b", evs, dc)
		}
	}
}

func TestEffectiveL3ToPublicUnchanged(t *testing.T) {
	a, _ := l1l2Cluster(t, "https://203.0.113.10:9443")
	a.l3 = allowL3("b")
	// Declared L3 follows L3 rules, not the L1/L2 path check.
	parent, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: "L3", Text: refBody()})
	if err != nil {
		t.Fatalf("declared L3 to public peer refused: %v", err)
	}
	if out, ok := a.st.GetOut(parent.MsgID); !ok || out.ContentType != l3scan.MediaRef {
		t.Fatalf("declared L3 row = %+v, want marker type %s", out, l3scan.MediaRef)
	}
	// A marker content type makes a declared L1 effective-L3.
	marker, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: "L1", ContentType: l3scan.MediaRef, Text: refBody()})
	if err != nil {
		t.Fatalf("marker-typed L1 to public peer refused: %v", err)
	}
	if out, ok := a.st.GetOut(marker.MsgID); !ok || out.ContentType != l3scan.MediaRef {
		t.Fatalf("marker-typed row = %+v, want marker type %s", out, l3scan.MediaRef)
	}
	// A reply whose parent is L3 is effective-L3 even when declared L2.
	answer, err := sendL3(t, a, localapi.SendRequest{To: "b", DataClass: "L2", InReplyTo: parent.MsgID,
		Text: outcomeBody("ARCH-342", "done")})
	if err != nil {
		t.Fatalf("effective-L3 reply to public peer refused: %v", err)
	}
	if out, ok := a.st.GetOut(answer.MsgID); !ok || out.ContentType != l3scan.MediaOutcome {
		t.Fatalf("effective-L3 reply row = %+v, want marker type %s", out, l3scan.MediaOutcome)
	}
	if evs := auditEvents(t, a.dataDir, "l1l2_public_path_forbidden"); len(evs) != 0 {
		t.Fatalf("effective-L3 traffic wrote L1/L2 refusal events: %v", evs)
	}
}

func TestL1L2BroadcastSkipsPublicPeer(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNodeWith(t, "b", rs.pub, false)
	c := newReachNodeWith(t, "c", rs.pub, false)
	rs.publish([]roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, "https://10.0.0.7:9443"),
		withListen(c.pub, "https://198.51.100.9:9443"),
	}, a, b, c)
	out, err := postSend(t, a, `{"to":"*","broadcast":true,"data_class":"L1","text":"all hands"}`)
	if err != nil {
		t.Fatalf("broadcast failed: %v", err)
	}
	resp, ok := out.(*localapi.SendResponse)
	if !ok {
		t.Fatalf("broadcast answered %T", out)
	}
	if len(resp.Recipients) != 1 || resp.Recipients[0].Peer != "b" {
		t.Fatalf("recipients = %+v, want only b", resp.Recipients)
	}
	if len(resp.Skipped) != 1 || resp.Skipped[0].Peer != "c" ||
		resp.Skipped[0].Code != localapi.CodeL1L2PublicPathForbidden {
		t.Fatalf("skipped = %+v, want c skipped with %s", resp.Skipped, localapi.CodeL1L2PublicPathForbidden)
	}
	rows := a.st.ListOut(nil)
	if len(rows) != 1 || rows[0].Peer != "b" {
		t.Fatalf("outbox rows = %+v, want one for b", rows)
	}
	evs := auditEvents(t, a.dataDir, "l1l2_public_path_forbidden")
	if len(evs) != 1 || evs[0]["peer"] != "c" || evs[0]["data_class"] != "L1" {
		t.Fatalf("refusal events = %v, want one for c", evs)
	}
}

func TestL1L2BroadcastOnlyPublicPeersReturnsBroadcastNone(t *testing.T) {
	rs := newRosterSigner(t)
	a := newReachNode(t, "a", rs.pub)
	b := newReachNodeWith(t, "b", rs.pub, false)
	c := newReachNodeWith(t, "c", rs.pub, false)
	rs.publish([]roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, "https://198.51.100.9:9443"),
		withListen(c.pub, "https://[2001:db8::2]:9443"),
	}, a, b, c)
	_, err := postSend(t, a, `{"to":"*","broadcast":true,"data_class":"L2","text":"all hands"}`)
	var le *localapi.Error
	if !errors.As(err, &le) || le.Code != localapi.CodeBroadcastNone {
		t.Fatalf("broadcast error = %v, want %s", err, localapi.CodeBroadcastNone)
	}
	noRowQueued(t, a)
	if evs := auditEvents(t, a.dataDir, "l1l2_public_path_forbidden"); len(evs) != 2 {
		t.Fatalf("%d refusal events, want 2", len(evs))
	}
}

func TestL1L2PathClassifier(t *testing.T) {
	allowed := []string{
		"https://127.0.0.1:9443", "https://127.5.5.5", "https://[::1]:9443",
		"https://10.0.0.1", "https://172.31.255.254", "https://192.168.0.1",
		"https://169.254.169.254:9443", "https://[fe80::1]:9443",
		"https://[fc00::1]", "https://[fdff::1]",
		"https://[fd12:3456::1%25eth0]:9443", "https://[fe80::1%25eth0]:9443",
		"https://100.64.0.1", "https://100.127.255.254",
	}
	for _, raw := range allowed {
		if !l1l2ListenAllowed(raw) {
			t.Errorf("%q was classified public, want local or overlay", raw)
		}
	}
	refused := []string{
		"https://8.8.8.8", "https://203.0.113.10", "https://[2001:4860:4860::8888]",
		"https://100.63.255.255", "https://100.128.0.1",
		"https://172.15.0.1", "https://172.32.0.1", "https://192.169.0.1",
		"https://0.0.0.0", "https://[::]", "https://224.0.0.1", "https://[ff02::1]",
		"https://localhost:9443", "https://peer.example:9443",
		"https://", "not a url", "https://[::1", "https://127.0.0.1:bad",
		"", "//127.0.0.1:9443", "127.0.0.1:9443",
		"http://127.0.0.1:9443", "https://127.0.0.1:9443/?q=1",
		"https://127.0.0.1:9443/#frag", "https://user@127.0.0.1:9443",
		"https://::1:9443", "https://[127.0.0.1]:9443",
		"https://10.0.0.1:0", "https://10.0.0.1:65536", "https://10.0.0.1:99999",
		"https://10.0.0.1:", "https://[2001:db8::1%25eth0]:9443",
	}
	for _, raw := range refused {
		if l1l2ListenAllowed(raw) {
			t.Errorf("%q was classified local, want public or malformed", raw)
		}
	}
	if l1l2PathAllowed(nil) {
		t.Error("a node with no listen URLs was allowed")
	}
	if l1l2PathAllowed([]string{"https://10.0.0.1", "https://8.8.8.8"}) {
		t.Error("mixed private and public listen URLs were allowed")
	}
	if !l1l2PathAllowed([]string{"https://10.0.0.1", "https://[fd00::1]:9443"}) {
		t.Error("two local listen URLs were refused")
	}
}
