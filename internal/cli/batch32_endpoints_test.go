package cli

// Batch thirty-two, finding two: the `endpoints` check must be able to pass on
// a node that can never dial its peers (a NAT'd node whose peers dial it), and
// must still fail when a peer it has reached goes dark. Severity follows one
// question - has this node ever reached that peer from here?

import (
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/roster"
)

// Every advertised endpoint answers: PASS.
func TestEndpointsPassWhenEveryEndpointAnswers(t *testing.T) {
	f := buildDoctorFixture(t)
	stageResolution(t)
	fakePeers(t, f.dd, []localapi.PathInfo{{Peer: "a"}})

	rep, code, _ := runDoctorJSON(t, f.dd)
	if code != ExitOK {
		t.Fatalf("doctor closed the gate on a reachable endpoint: exit %d", code)
	}
	st, det, ok := statusOf(rep, "endpoints")
	if !ok || st != "pass" {
		t.Fatalf("endpoints = %q (%s), want pass", st, det)
	}
}

// A peer this node has never reached is a WARN with the reason it may be fine,
// and every unreachable endpoint is still listed. This is the NAT'd node: the
// four peers dial it, it cannot dial them, and that is the designed path.
func TestEndpointsNeverReachableIsAWarning(t *testing.T) {
	f := buildDoctorFixture(t)
	stageResolution(t)
	f.stopEndpoint()
	// The daemon knows the endpoint is failing and has never reached the peer.
	fakePeers(t, f.dd, []localapi.PathInfo{{
		Peer: "a",
		Endpoints: []localapi.EndpointInfo{{
			Endpoint: f.out.Listen[0], Failures: 4, LastError: "dial tcp 127.0.0.1: connect: connection refused",
		}},
	}})

	rep, code, stderr := runDoctorJSON(t, f.dd)
	if code != ExitOK {
		t.Fatalf("doctor failed a node whose peer has never been reachable from here: exit %d, stderr %q", code, stderr)
	}
	if rep.Fail != 0 {
		t.Fatalf("a warning-only endpoints row counted %d failure(s)", rep.Fail)
	}
	st, det, ok := statusOf(rep, "endpoints")
	if !ok || st != "warn" {
		t.Fatalf("endpoints = %q (%s), want warn", st, det)
	}
	for _, want := range []string{
		"never reachable from this node",
		"that is the designed path (mode I_DIAL / THEY_DIAL)",
		"1 of 1 advertised endpoint(s)",
		f.out.Listen[0],
	} {
		if !strings.Contains(det, want) {
			t.Fatalf("the warning does not carry %q: %s", want, det)
		}
	}
}

// A peer this node HAS reached, which no longer answers, is a regression: FAIL,
// and the doctor's exit status follows it.
func TestEndpointsPreviouslyReachableGoingDarkIsAFailure(t *testing.T) {
	f := buildDoctorFixture(t)
	stageResolution(t)
	f.stopEndpoint()
	fakePeers(t, f.dd, []localapi.PathInfo{{
		Peer:       "a",
		LastDialOK: "2026-12-03T08:00:00Z",
		Endpoints: []localapi.EndpointInfo{{
			Endpoint: f.out.Listen[0], Failures: 1, LastError: "dial tcp 127.0.0.1: connect: connection refused",
		}},
	}})

	rep, code, stderr := runDoctorJSON(t, f.dd)
	if code == ExitOK {
		t.Fatalf("doctor passed a peer that answered before and does not now; stderr %q", stderr)
	}
	st, det, ok := statusOf(rep, "endpoints")
	if !ok || st != "fail" {
		t.Fatalf("endpoints = %q (%s), want fail", st, det)
	}
	if !strings.Contains(det, "no longer reachable") || !strings.Contains(det, "regression") {
		t.Fatalf("the failure does not say it is a regression: %s", det)
	}
	if !strings.Contains(det, f.out.Listen[0]) {
		t.Fatalf("the failure does not name the endpoint: %s", det)
	}
	if rep.Fail == 0 {
		t.Fatal("the report counted no failure for a failing endpoints row")
	}
}

// The the Windows host case, in full: four advertised peers, none of them ever reachable
// from this node. WARN, the count of unreachable endpoints is in the message,
// and every one of them is listed - nothing is hidden behind one sentence.
func TestEndpointsFourNeverReachablePeersWarnAndAreAllListed(t *testing.T) {
	f := buildDoctorFixture(t)
	stageResolution(t)
	var advertise []string
	for i := 0; i < 4; i++ {
		advertise = append(advertise, "https://"+freeAPIAddr(t))
	}
	f.reSign(t, func(n *roster.Node) { n.Listen = advertise })
	fakePeers(t, f.dd, []localapi.PathInfo{{Peer: "a"}})

	rep, code, stderr := runDoctorJSON(t, f.dd)
	if code != ExitOK {
		t.Fatalf("doctor failed a node whose four peers were never reachable from here: exit %d, stderr %q", code, stderr)
	}
	st, det, ok := statusOf(rep, "endpoints")
	if !ok || st != "warn" {
		t.Fatalf("endpoints = %q (%s), want warn", st, det)
	}
	if !strings.Contains(det, "4 of 4 advertised endpoint(s)") {
		t.Fatalf("the warning does not count the unreachable endpoints: %s", det)
	}
	for _, ep := range advertise {
		if !strings.Contains(det, ep) {
			t.Fatalf("the warning does not list %s: %s", ep, det)
		}
	}
}

// An inbound session is not proof that this node can reach the peer: on a
// NAT'd node the peers dial it and it can never dial them back, and that is the
// designed path. The the Windows host case is exactly this - a peer that contacted us is
// still "never reachable from this node" for the purpose of this check.
func TestEndpointsInboundContactIsNotProofOfReachability(t *testing.T) {
	f := buildDoctorFixture(t)
	stageResolution(t)
	f.stopEndpoint()
	fakePeers(t, f.dd, []localapi.PathInfo{{
		Peer:        "a",
		LastContact: "2026-12-03T08:00:00Z",
		Endpoints: []localapi.EndpointInfo{{
			Endpoint: f.out.Listen[0], Failures: 2, LastError: "dial tcp 127.0.0.1: connect: connection refused",
		}},
	}})

	rep, code, stderr := runDoctorJSON(t, f.dd)
	if code != ExitOK {
		t.Fatalf("doctor failed a peer that dialled us and cannot be dialled back: exit %d, stderr %q", code, stderr)
	}
	st, det, ok := statusOf(rep, "endpoints")
	if !ok || st != "warn" {
		t.Fatalf("endpoints = %q (%s), want warn", st, det)
	}
	if !strings.Contains(det, "never reachable from this node") {
		t.Fatalf("the warning does not say the peer was never reachable from here: %s", det)
	}
}

// A per-endpoint success is proof too: an endpoint that answered and now does
// not is the same regression, even when the peer row has no LastDialOK.
func TestEndpointsPerEndpointSuccessIsAlsoProof(t *testing.T) {
	f := buildDoctorFixture(t)
	stageResolution(t)
	f.stopEndpoint()
	fakePeers(t, f.dd, []localapi.PathInfo{{
		Peer: "a",
		Endpoints: []localapi.EndpointInfo{{
			Endpoint: f.out.Listen[0], LastOK: "2026-12-03T08:00:00Z",
			Failures: 1, LastError: "dial tcp 127.0.0.1: connect: connection refused",
		}},
	}})

	rep, code, stderr := runDoctorJSON(t, f.dd)
	if code == ExitOK {
		t.Fatalf("doctor passed an endpoint that had answered before; stderr %q", stderr)
	}
	if st, det, ok := statusOf(rep, "endpoints"); !ok || st != "fail" {
		t.Fatalf("endpoints = %q (%s), want fail", st, det)
	}
}
