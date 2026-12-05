// The start-up diagnosis for "every peer failed its first probe": one line,
// once, naming the macOS Local Network permission failure. This is the check
// that turns an evening of guessing into one log line.

package daemon

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/roster"
)

func TestProbeWatchDecidesAfterTheWholeFirstRound(t *testing.T) {
	if fire, decided := (&probeWatch{}).note("a", false, 2); fire || decided {
		t.Fatalf("a half round decided: fire=%v decided=%v", fire, decided)
	}
	w := &probeWatch{}
	w.note("a", false, 2)
	if fire, decided := w.note("b", false, 2); !fire || !decided {
		t.Fatalf("every first probe failed and no line fired: fire=%v decided=%v", fire, decided)
	}
	if fire, _ := w.note("c", false, 3); fire {
		t.Fatal("the verdict was reopened by a later peer")
	}

	one := &probeWatch{}
	one.note("a", false, 2)
	if fire, decided := one.note("b", true, 2); fire || !decided {
		t.Fatalf("one peer answered and the line fired: fire=%v decided=%v", fire, decided)
	}

	if fire, decided := (&probeWatch{}).note("a", false, 0); fire || decided {
		t.Fatalf("a node with no listening peer reached a verdict: fire=%v decided=%v", fire, decided)
	}
}

func TestFirstProbeFailureLogsTheLocalNetworkSignatureOnce(t *testing.T) {
	s := newRosterSigner(t)
	a := newReachNode(t, "a", s.pub)
	b := newReachNodeWith(t, "b", s.pub, false)
	a.probes = &probeWatch{first: map[string]bool{}}
	var buf bytes.Buffer
	a.log = slog.New(slog.NewJSONHandler(&buf, nil))

	// b advertises an endpoint where nothing listens: every dial is refused.
	dead := withListen(b.pub, nothingListening(t))
	s.publish([]roster.Node{withListen(a.pub, "https://"+a.listen), dead}, a)

	p, ok := a.peer("b")
	if !ok {
		t.Fatal("a has no peer b")
	}
	a.probeOnce(a.ctx, p)
	line := buf.String()
	if !strings.Contains(line, "every peer failed its first probe") ||
		!strings.Contains(line, "local-network permission problem") ||
		!strings.Contains(line, "no route to host") {
		t.Fatalf("the first failed round did not log the diagnosis:\n%s", line)
	}
	if strings.Count(line, "every peer failed its first probe") != 1 {
		t.Fatalf("the diagnosis was logged more than once:\n%s", line)
	}
	a.probeOnce(a.ctx, p)
	if strings.Count(buf.String(), "every peer failed its first probe") != 1 {
		t.Fatalf("a second failed round logged the diagnosis again:\n%s", buf.String())
	}
}

func TestFirstProbeSuccessLogsNoDiagnosis(t *testing.T) {
	s := newRosterSigner(t)
	a := newReachNode(t, "a", s.pub)
	b := newReachNode(t, "b", s.pub)
	a.probes = &probeWatch{first: map[string]bool{}}
	var buf bytes.Buffer
	a.log = slog.New(slog.NewJSONHandler(&buf, nil))

	s.publish([]roster.Node{
		withListen(a.pub, "https://"+a.listen),
		withListen(b.pub, "https://"+b.listen),
	}, a, b)

	p, ok := a.peer("b")
	if !ok {
		t.Fatal("a has no peer b")
	}
	a.probeOnce(a.ctx, p)
	if strings.Contains(buf.String(), "local-network permission problem") {
		t.Fatalf("a working pair produced the failure diagnosis:\n%s", buf.String())
	}
}
