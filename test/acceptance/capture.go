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
				f.Reason = fmt.Sprintf("listener of %s reached from client port %d that no daemon recorded", server, cp)
			case c.Node == server:
				f.Reason = fmt.Sprintf("daemon %s dialled its own listener", server)
			case c.RemotePort != sp:
				f.Reason = fmt.Sprintf("client port %d of %s was recorded dialling port %d, not %d", cp, c.Node, c.RemotePort, sp)
			default:
				f.Class = "A2A"
				f.Reason = fmt.Sprintf("%s -> %s: %s's listener, %s's recorded client port", c.Node, server, server, c.Node)
				a2aSeen[cp] = true
			}
		default:
			if c, ok := byClientPort[cp]; ok {
				f.Reason = fmt.Sprintf("daemon %s's client port %d reached port %d, which is not a peer listener", c.Node, cp, sp)
			} else {
				f.Reason = "unclassified: not between the two daemons, not the local API, not a test control dial"
			}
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

	for _, f := range failing {
		if f.Class == "FAIL" {
			problems = append(problems, fmt.Sprintf("%s: %s", f.tuple(), f.Reason))
		}
	}
	for _, c := range k.Clients {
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

// a2aFlowOfClientPort returns the flow that carried the recorded peer
// connection of clientPort, if the capture shows it.
func a2aFlowOfClientPort(flows []*Flow, clientPort uint16) *Flow {
	for _, f := range flows {
		if f.Class == "A2A" && f.Client.Port() == clientPort {
			return f
		}
	}
	return nil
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
