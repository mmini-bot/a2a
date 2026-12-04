package localapi

import (
	"encoding/json"
	"testing"
)

// The cap is one number the daemon and the CLI both apply, so a wait can never
// be longer on the wire than the node will hold the connection.
func TestClampInboxWaitS(t *testing.T) {
	for _, tc := range []struct {
		in, want int
	}{
		{-5, 0}, {0, 0}, {1, 1}, {59, 59}, {60, 60}, {61, 60}, {600, 60},
	} {
		if got := ClampInboxWaitS(tc.in); got != tc.want {
			t.Errorf("ClampInboxWaitS(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

// The wait answer carries the timeout mark beside the list; the field names are
// the contract a CLI decodes.
func TestInboxWaitResponseJSON(t *testing.T) {
	b, err := json.Marshal(InboxWaitResponse{Messages: []Message{}, TimedOut: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(b); got != `{"messages":[],"timed_out":true}` {
		t.Fatalf("InboxWaitResponse = %s", got)
	}
}
