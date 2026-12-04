package acceptance

// T5 capture analysis: group packets into flows (one per distinct 4-tuple and
// protocol), classify every flow, and report everything that is not provably
// A2A traffic between the two daemons or excluded for a stated reason.

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// ClientConn is one outbound peer connection a daemon recorded in its log.
type ClientConn struct {
	Node       string // dialling daemon
	LocalPort  uint16 // its client port
	RemotePort uint16 // the peer listener port it dialled
	Opened     time.Time
}

// Known is what the scenario knows independently of the capture.
type Known struct {
	Loopback    netip.Addr
	Listen      map[uint16]string // daemon listener port -> node
	API         map[uint16]string // daemon local API port -> node
	Observer    uint16
	Control     map[uint16]string // client ports of the test's own control dials -> purpose
	Clients     []ClientConn      // every outbound connection the daemons recorded
	WindowStart time.Time
	WindowEnd   time.Time
	// Strict (A2A_T5_STRICT=1) fails every flow in the window that is not
	// A2A or excluded, including traffic that touches no daemon endpoint.
	// Default: such flows are classed "unrelated" and listed, not failed.
	Strict bool
}

// Flow is one distinct 4-tuple (and protocol) seen in the capture.
type Flow struct {
	Proto          string
	Client, Server netip.AddrPort
	DirKnown       bool // a SYN showed who dialled
	Packets        int  // all packets of the flow
	InWindow       int  // packets inside this run's window
	First, Last    time.Time
	Class          string // A2A | excluded | FAIL
	Reason         string
}

func (f *Flow) tuple() string {
	arrow := "->"
	if !f.DirKnown {
		arrow = "<>"
	}
	return fmt.Sprintf("%s %s %s %s", f.Proto, f.Client, arrow, f.Server)
}

type flowKey struct {
	proto string
	a, b  netip.AddrPort
}

// Analyze classifies every flow and returns the flows (sorted by first
// packet) and the list of problems; T5 passes only with no problems.
func Analyze(pkts []Packet, k Known) ([]*Flow, []string) {
	flows := map[flowKey]*Flow{}
	var order []*Flow
	var problems []string
	var failing []*Flow
	inWin := func(t time.Time) bool {
		return t.IsZero() || !t.Before(k.WindowStart) && !t.After(k.WindowEnd)
	}
	for _, p := range pkts {
		src, dst := netip.AddrPortFrom(p.Src, p.SrcPort), netip.AddrPortFrom(p.Dst, p.DstPort)
		a, b := src, dst
		if b.Compare(a) < 0 {
			a, b = b, a
		}
		key := flowKey{p.Proto, a, b}
		f, ok := flows[key]
		if !ok {
			f = &Flow{Proto: p.Proto, Client: src, Server: dst, First: p.TS}
			flows[key] = f
			order = append(order, f)
		}
		f.Packets++
		f.Last = p.TS
		if inWin(p.TS) {
			f.InWindow++
		}
		if p.Proto == "tcp" && p.SYN && !p.ACK && !f.DirKnown {
			f.Client, f.Server, f.DirKnown = src, dst, true
		}
	}

	byClientPort := map[uint16]ClientConn{}
	for _, c := range k.Clients {
		byClientPort[c.LocalPort] = c
	}
	serverPort := func(port uint16) bool {
		_, l := k.Listen[port]
		_, a := k.API[port]
		return l || a || port == k.Observer
	}
	a2aSeen := map[uint16]bool{}
	for _, f := range order {
		if !f.DirKnown && serverPort(f.Client.Port()) && !serverPort(f.Server.Port()) {
			f.Client, f.Server = f.Server, f.Client // orient by the known server port
		}
		if f.InWindow == 0 {
			f.Class, f.Reason = "excluded", "outside this run's window"
			continue
		}
		f.Class = "FAIL"
		cp, sp := f.Client.Port(), f.Server.Port()
		switch {
		case f.Proto == "non-ip":
			f.Reason = "non-IP frame inside the window"
		case f.Client.Addr() != k.Loopback || f.Server.Addr() != k.Loopback:
			f.Reason = "third address: only " + k.Loopback.String() + " may appear"
			if cp == 53 || sp == 53 {
				f.Reason += "; DNS (port 53)"
			}
		case cp == 53 || sp == 53:
			f.Reason = "DNS (port 53) inside the window"
		case cp == k.Observer || sp == k.Observer:
			f.Reason = fmt.Sprintf("the observer (port %d, a third process running no A2A code) is an endpoint", k.Observer)
		case f.Proto != "tcp":
			f.Reason = "non-TCP traffic on loopback inside the window"
		case k.API[sp] != "":
			if c, ok := byClientPort[cp]; ok {
				f.Reason = fmt.Sprintf("daemon %s's peer client port reached local API of %s", c.Node, k.API[sp])
			} else {
				f.Class, f.Reason = "excluded", fmt.Sprintf("local API of %s (CLI or test -> its own daemon; never peer traffic)", k.API[sp])
			}
		case k.Control[cp] != "":
			f.Class, f.Reason = "excluded", "test control dial: "+k.Control[cp]
		case k.Listen[sp] != "":
			server := k.Listen[sp]
			c, ok := byClientPort[cp]
			switch {
			case !ok:
				// No daemon claims this client port, so there is no record to
				// compare with: a listener reached from nowhere is a failure
				// whatever the kernel did with port numbers.
				f.Reason = fmt.Sprintf("listener of %s reached from client port %d that no daemon recorded", server, cp)
			case isPeerConnection(f, k, c):
				f.Class = "A2A"
				f.Reason = fmt.Sprintf("%s -> %s: %s's listener, %s's recorded client port", c.Node, server, server, c.Node)
				a2aSeen[cp] = true
			default:
				// The port number is one a daemon used, but this flow is not
				// the connection it recorded (see isPeerConnection): it is
				// another socket that was handed the number. Listed, not
				// charged to the daemon.
				f.Class = "unrelated"
				f.Reason = "not attributed to " + c.Node + ": " + whyNotPeer(f, k, c)
			}
		default:
			c, ok := byClientPort[cp]
			switch {
			case !ok:
				f.Reason = "unclassified: not between the two daemons, not the local API, not a test control dial"
			case isPeerConnection(f, k, c):
				// isPeerConnection requires a roster listener as the
				// destination, so this branch is only reachable if that rule
				// and this one disagree; fail rather than guess.
				f.Reason = fmt.Sprintf("recorded peer connection of %s to port %d, which is not a listener", c.Node, sp)
			default:
				f.Class = "unrelated"
				f.Reason = "not attributed to " + c.Node + ": " + whyNotPeer(f, k, c)
			}
		}
		// A flow that only shares a port number with a recorded connection is
		// not evidence about the daemons, but it is not explained either:
		// strict mode, which fails every flow that is neither A2A nor
		// excluded, keeps failing it, with the reason it is not the daemon's.
		if f.Class == "unrelated" && k.Strict {
			f.Class = "FAIL"
			f.Reason = "strict (A2A_T5_STRICT=1): " + f.Reason
		}
		// Scope: a failing flow that touches no daemon endpoint (listener,
		// local API, recorded client port) and not the observer has nothing to
		// do with the A2A path: host chatter, mDNS, a resolver stub.
		if f.Class == "FAIL" && !touches(k, byClientPort, cp) && !touches(k, byClientPort, sp) {
			if k.Strict {
				f.Reason = "strict (A2A_T5_STRICT=1): " + f.Reason
			} else {
				f.Class = "unrelated"
			}
		}
		if f.Class == "FAIL" {
			failing = append(failing, f)
		}
	}

	// A recorded peer client port can be handed by the kernel to a later
	// control dial once its peer connection has closed, so one port number
	// belongs to two different sockets. The capture shows them apart: the peer
	// connection is its own flow, and the two flows do not overlap in time.
	// Only in that case is a recorded client port reaching a local API a reuse
	// of a port number rather than peer traffic; anything else still fails.
	for _, f := range failing {
		if f.Proto != "tcp" {
			continue
		}
		cp, sp := f.Client.Port(), f.Server.Port()
		api, isAPI := k.API[sp]
		if !isAPI {
			continue
		}
		c, recorded := byClientPort[cp]
		if !recorded {
			continue
		}
		peer := peerFlow(order, k, c)
		if peer == nil || !disjointInTime(f, peer) {
			continue
		}
		f.Class = "excluded"
		f.Reason = fmt.Sprintf("daemon %s's recorded client port %d reused by a local dial to the API of %s: a different socket, "+
			"the peer connection on that port is its own flow and the two do not overlap in time", c.Node, cp, api)
	}
	for _, f := range failing {
		if f.Class == "FAIL" {
			problems = append(problems, fmt.Sprintf("%s: %s", f.tuple(), f.Reason))
		}
	}
	for _, c := range k.Clients {
		// A daemon that recorded a connection to its own listener dialled
		// itself. The record proves it; the capture need not show it.
		if server, ok := k.Listen[c.RemotePort]; ok && server == c.Node {
			problems = append(problems, fmt.Sprintf("daemon %s dialled its own listener (recorded client port %d to port %d)",
				c.Node, c.LocalPort, c.RemotePort))
			continue
		}
		if !a2aSeen[c.LocalPort] {
			problems = append(problems, fmt.Sprintf("daemon %s recorded connection 127.0.0.1:%d -> 127.0.0.1:%d at %s, but the capture "+
				"has no A2A flow for it (capture not on loopback, started late, or filtered)", c.Node, c.LocalPort, c.RemotePort,
				c.Opened.UTC().Format("15:04:05.000")))
		}
	}
	if len(k.Clients) == 0 {
		problems = append(problems, "the daemons recorded no peer connections; nothing was tested")
	}
	sort.SliceStable(order, func(i, j int) bool { return order[i].First.Before(order[j].First) })
	return order, problems
}

// peerFlow returns the flow that carried recorded connection c, if the
// capture shows it.
func peerFlow(flows []*Flow, k Known, c ClientConn) *Flow {
	for _, f := range flows {
		if isPeerConnection(f, k, c) {
			return f
		}
	}
	return nil
}

// isPeerConnection reports whether f can be the connection c that a daemon
// recorded opening. All three conditions are needed, and each is here because
// relaxing it makes T5 accuse the code of the one thing T5 exists to disprove:
//
//  1. The whole 4-tuple must match the record, not just the client port. The
//     kernel hands a port number to another socket as soon as one closes, so a
//     client port alone names no socket: in a parallel run, another test's
//     connection can hold the number before the daemon's does, and matching on
//     the number alone charged that flow to the daemon.
//  2. The destination must be the peer's configured listen port - a listener
//     of another roster node, not a port nobody listens on and not the
//     dialling daemon's own. Without this, a flow from the recorded port to a
//     third party would be read as our peer traffic, which is the shape of the
//     failure T5 must report and must never invent.
//  3. The flow must have started inside the capture window. A connection first
//     seen before the window opened existed before this run began, so it
//     cannot be what the daemons did during it; a flow that merely had packets
//     in the window is not evidence that the daemon opened it.
//
// A flow that fails any of the three is not the recorded connection and is
// listed as unrelated; it is never charged to the daemon.
func isPeerConnection(f *Flow, k Known, c ClientConn) bool {
	if f.Proto != "tcp" {
		return false
	}
	if f.Client.Addr() != k.Loopback || f.Server.Addr() != k.Loopback {
		return false
	}
	if f.Client.Port() != c.LocalPort || f.Server.Port() != c.RemotePort {
		return false
	}
	if peer := k.Listen[f.Server.Port()]; peer == "" || peer == c.Node {
		return false
	}
	return !f.First.Before(k.WindowStart)
}

// whyNotPeer names the condition a flow on a recorded client port failed, so
// the flow table says why it was not counted as the peer connection.
func whyNotPeer(f *Flow, k Known, c ClientConn) string {
	switch {
	case f.Server.Port() != c.RemotePort:
		return fmt.Sprintf("port %d is a client port %s recorded, but that connection was recorded to port %d, "+
			"so this flow is a different socket", c.LocalPort, c.Node, c.RemotePort)
	case k.Listen[f.Server.Port()] == "":
		return fmt.Sprintf("port %d is not the listen port of any node in the roster", f.Server.Port())
	case k.Listen[f.Server.Port()] == c.Node:
		return fmt.Sprintf("port %d is %s's own listener, not a peer's", f.Server.Port(), c.Node)
	case f.First.Before(k.WindowStart):
		return fmt.Sprintf("it was already open at %s, before the capture window opened at %s, so it predates "+
			"the connection %s opened", f.First.UTC().Format("15:04:05.000"), k.WindowStart.UTC().Format("15:04:05.000"), c.Node)
	}
	return "its 4-tuple is not the recorded connection's"
}

// disjointInTime reports whether two flows cannot be the same socket: no
// packet of one was on the wire while the other existed.
func disjointInTime(a, b *Flow) bool {
	return a.Last.Before(b.First) || b.Last.Before(a.First)
}

// touches reports whether port is a daemon endpoint, a recorded daemon client
// port, or the observer.
func touches(k Known, clients map[uint16]ClientConn, port uint16) bool {
	_, l := k.Listen[port]
	_, a := k.API[port]
	_, c := clients[port]
	return l || a || c || port == k.Observer
}

// FlowTable renders every flow, one per line.
func FlowTable(flows []*Flow) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%-3s %-5s %-22s %-2s %-22s %6s %6s  %-12s  %-8s %s\n", "#", "proto", "client", "", "server", "pkts", "in-win", "first", "class", "reason")
	for i, f := range flows {
		arrow := "->"
		if !f.DirKnown {
			arrow = "<>"
		}
		first := "-"
		if !f.First.IsZero() {
			first = f.First.UTC().Format("15:04:05.000")
		}
		fmt.Fprintf(&b, "%-3d %-5s %-22s %-2s %-22s %6d %6d  %-12s  %-8s %s\n", i+1, f.Proto, f.Client, arrow, f.Server,
			f.Packets, f.InWindow, first, f.Class, f.Reason)
	}
	return b.String()
}
