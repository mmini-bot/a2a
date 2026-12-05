package cli

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/localapi"
)

// --wait takes either spelling a person types, and refuses a wait that is not
// one: a zero or negative duration is a caller mistake, not "poll once".
func TestWaitDuration(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"20s", 20 * time.Second, true},
		{"1m", time.Minute, true},
		{"250ms", 250 * time.Millisecond, true},
		{"20", 20 * time.Second, true},
		{"0s", 0, true},
		{"-5s", -5 * time.Second, true},
		{"soon", 0, false},
	} {
		got, err := waitDuration(tc.in)
		if tc.ok && (err != nil || got != tc.want) {
			t.Errorf("waitDuration(%q) = %v, %v; want %v", tc.in, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Errorf("waitDuration(%q) = %v, nil; want an error", tc.in, got)
		}
	}
}

// The wait the CLI asks for is the one the daemon will honour - in whole
// seconds, under the shared 60 s cap - and its answer is the marked object a
// looping adapter can branch on.
func TestInboxWaitAsksTheDaemonAndPrintsTheMark(t *testing.T) {
	stageResolution(t)
	seen := make(chan string, 4)
	dd := t.TempDir()
	fakeDaemon(t, dd, map[string]http.HandlerFunc{
		"/local/v1/inbox": func(w http.ResponseWriter, r *http.Request) {
			seen <- r.URL.RawQuery
			body, _ := json.Marshal(localapi.InboxWaitResponse{Messages: []localapi.Message{}, TimedOut: true})
			jsonRoute(http.StatusOK, string(body))(w, r)
		},
	})
	code, out, errs := cliRun(t, "inbox", "--wait", "30s", "--json", "--data-dir", dd)
	if code != ExitOK {
		t.Fatalf("inbox --wait: exit %d, stderr %q", code, errs)
	}
	if q := <-seen; !strings.Contains(q, "wait=30") {
		t.Fatalf("the CLI asked for %q, want the wait in seconds", q)
	}
	var wr localapi.InboxWaitResponse
	if err := json.Unmarshal([]byte(out), &wr); err != nil {
		t.Fatalf("inbox --wait --json did not print the marked object: %v\n%s", err, out)
	}
	if !wr.TimedOut || len(wr.Messages) != 0 {
		t.Fatalf("printed %s, want an empty list marked as a timeout", out)
	}

	// Without --json stdout stays exactly the (empty) table it always was, and
	// the reason is on stderr: a script parsing stdout sees no new shape.
	code, out, errs = cliRun(t, "inbox", "--wait", "30s", "--data-dir", dd)
	if code != ExitOK {
		t.Fatalf("inbox --wait: exit %d, stderr %q", code, errs)
	}
	if strings.Contains(out, "timed_out") || !strings.Contains(out, "MSG_ID") {
		t.Fatalf("inbox --wait printed %q on stdout, want the usual table", out)
	}
	if !strings.Contains(errs, "no matching message within 30s") {
		t.Fatalf("the human was not told why the list is empty: %q", errs)
	}
	<-seen // the second call's query, already checked by the first

	// A wait past the cap is sent as the cap: the CLI and the daemon agree on
	// one number, so the client's own timeout is never shorter than the wait.
	if code, _, errs := cliRun(t, "inbox", "--wait", "10m", "--json", "--data-dir", dd); code != ExitOK {
		t.Fatalf("inbox --wait 10m: exit %d, stderr %q", code, errs)
	}
	if q := <-seen; !strings.Contains(q, "wait=60") {
		t.Fatalf("the CLI asked for %q for a ten-minute wait, want the 60 s cap", q)
	}
}
