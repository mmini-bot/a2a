package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/localapi"
)

// The peers table stays one line per peer: a count when no endpoint of the
// peer is failing, and only the failing endpoints, each with its failures and
// when it is due again, when one is.
func TestPeersTableShowsOnlyFailingEndpoints(t *testing.T) {
	res := []localapi.PathInfo{
		{Peer: "quiet", Mode: "DUPLEX", Endpoints: []localapi.EndpointInfo{
			{Endpoint: "https://10.0.0.1:9443", LastOK: "2026-11-27T10:00:00.000Z"},
			{Endpoint: "https://10.0.0.2:9443"},
		}},
		{Peer: "troubled", Mode: "DUPLEX", Endpoints: []localapi.EndpointInfo{
			{Endpoint: "https://10.0.0.3:9443", Failures: 3, LastError: "connection refused",
				BackoffUntil: "2026-11-27T10:00:30.000Z"},
			{Endpoint: "https://10.0.0.4:9443", LastOK: "2026-11-27T10:00:00.000Z"},
		}},
	}
	var out bytes.Buffer
	if err := printPeers(&out, res); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	t.Logf("a2a peers:\n%s", text)
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], "ENDPOINTS") {
		t.Fatalf("want a header with ENDPOINTS and one line per peer, got:\n%s", text)
	}
	if !strings.Contains(lines[1], "2, none failing") {
		t.Errorf("a peer with no failing endpoint should show only the count: %s", lines[1])
	}
	if strings.Contains(lines[1], "10.0.0.") {
		t.Errorf("a peer with no failing endpoint should not list its endpoints: %s", lines[1])
	}
	if !strings.Contains(lines[2], "1 of 2 failing: https://10.0.0.3:9443 failures=3 due=2026-11-27T10:00:30.000Z") {
		t.Errorf("the failing endpoint, its failures and its due time are not shown: %s", lines[2])
	}
	if strings.Contains(lines[2], "10.0.0.4") {
		t.Errorf("the healthy endpoint of a troubled peer should not be listed: %s", lines[2])
	}
}

// The REFUSED column answers "is someone hammering us" from the table an
// operator already reads; zero refusals show as "-" so that a well-behaved peer
// is not made to look like a problem.
func TestPeersTableCountsQuotaRefusals(t *testing.T) {
	res := []localapi.PathInfo{
		{Peer: "quiet", Mode: "DUPLEX"},
		{Peer: "loud", Mode: "DUPLEX", QuotaRefused: 412, QuotaLastRefused: "2026-11-27T10:00:00.000Z"},
	}
	var out bytes.Buffer
	if err := printPeers(&out, res); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], "REFUSED") {
		t.Fatalf("want a header with REFUSED and one line per peer, got:\n%s", out.String())
	}
	if !strings.Contains(lines[1], "-") {
		t.Errorf("a peer with no refusals should show '-' rather than a count: %s", lines[1])
	}
	if !strings.Contains(lines[2], "412") {
		t.Errorf("the refusals the peer earned are not shown: %s", lines[2])
	}
}
