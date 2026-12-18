package daemon

import "testing"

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
		ids = append(ids, "node-"+string(rune('a'+i/26))+string(rune('a'+i%26)))
	}
	if _, err := broadcastPeerIDs(ids, "nobody"); err != errBroadcastWide {
		t.Fatalf("wide roster: %v", err)
	}
	ok, err := broadcastPeerIDs(ids[:maxBroadcastRecipients], "nobody")
	if err != nil || len(ok) != maxBroadcastRecipients {
		t.Fatalf("cap: %d %v", len(ok), err)
	}
}
