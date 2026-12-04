package acceptance

// A packet-capture reader in pure Go (no cgo, no libpcap, no external tools).
// It reads what `tcpdump -w` writes: classic pcap (either byte order,
// microsecond or nanosecond timestamps) and pcapng (section, interface,
// enhanced/simple/obsolete packet blocks; other blocks are skipped). Link
// layers: Ethernet (Linux lo), BSD NULL and LOOP (macOS lo0), raw IP, Linux
// cooked SLL and SLL2 (Linux -i any). A file still being written (tcpdump -U)
// is read up to its last complete record.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"
)

// Packet is the part of one captured frame that T5 needs.
type Packet struct {
	TS       time.Time
	Proto    string // tcp | udp | icmp | ip-<n> | non-ip
	Src, Dst netip.Addr
	SrcPort  uint16
	DstPort  uint16
	SYN, ACK bool
}

// Link-layer type numbers (tcpdump.org/linktypes.html).
const (
	linkNull     = 0
	linkEthernet = 1
	linkRaw      = 101
	linkLoop     = 108
	linkSLL      = 113
	linkSLL2     = 276
)

// ReadCapture parses a pcap or pcapng file and returns its packets and a
// one-line description of the format.
func ReadCapture(path string) ([]Packet, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 1<<20)
	magic, err := r.Peek(4)
	if err != nil {
		return nil, "", fmt.Errorf("%s: too short to be a capture (%v)", path, err)
	}
	switch {
	case magic[0] == 0x0a && magic[1] == 0x0d && magic[2] == 0x0d && magic[3] == 0x0a:
		return readPcapng(r)
	default:
		return readPcap(r)
	}
}

func readPcap(r io.Reader) ([]Packet, string, error) {
	var hdr [24]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, "", fmt.Errorf("pcap header: %w", err)
	}
	var bo binary.ByteOrder
	nano := false
	switch m := binary.LittleEndian.Uint32(hdr[0:4]); m {
	case 0xa1b2c3d4:
		bo = binary.LittleEndian
	case 0xa1b23c4d:
		bo, nano = binary.LittleEndian, true
	case 0xd4c3b2a1:
		bo = binary.BigEndian
	case 0x4d3cb2a1:
		bo, nano = binary.BigEndian, true
	default:
		return nil, "", fmt.Errorf("not a pcap or pcapng file (magic %08x)", m)
	}
	link := int(bo.Uint32(hdr[20:24]) & 0xffff)
	desc := fmt.Sprintf("pcap, link type %d, %s timestamps", link, map[bool]string{false: "microsecond", true: "nanosecond"}[nano])
	var pkts []Packet
	var rec [16]byte
	for {
		if _, err := io.ReadFull(r, rec[:]); err != nil {
			return pkts, desc, nil // EOF or a record still being written
		}
		sec, frac, caplen := bo.Uint32(rec[0:4]), bo.Uint32(rec[4:8]), bo.Uint32(rec[8:12])
		if caplen > 1<<26 {
			return pkts, desc, fmt.Errorf("pcap record of %d bytes: corrupt file", caplen)
		}
		data := make([]byte, caplen)
		if _, err := io.ReadFull(r, data); err != nil {
			return pkts, desc, nil
		}
		ns := int64(frac) * 1000
		if nano {
			ns = int64(frac)
		}
		p, err := decodeFrame(link, data)
		if err != nil {
			return pkts, desc, err
		}
		p.TS = time.Unix(int64(sec), ns)
		pkts = append(pkts, p)
	}
}

type pcapngIface struct {
	link int
	res  time.Duration // duration of one timestamp unit; 0 means 1 us
	unit float64       // seconds per unit, for non-integer resolutions
}

func readPcapng(r io.Reader) ([]Packet, string, error) {
	var bo binary.ByteOrder = binary.LittleEndian
	var ifaces []pcapngIface
	var pkts []Packet
	desc := "pcapng"
	for {
		var h [8]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return pkts, desc, nil
		}
		btype := binary.LittleEndian.Uint32(h[0:4])
		if btype == 0x0a0d0d0a { // section header: learn byte order first
			var bom [4]byte
			if _, err := io.ReadFull(r, bom[:]); err != nil {
				return pkts, desc, nil
			}
			switch binary.LittleEndian.Uint32(bom[:]) {
			case 0x1a2b3c4d:
				bo = binary.LittleEndian
			case 0x4d3c2b1a:
				bo = binary.BigEndian
			default:
				return pkts, desc, errors.New("pcapng: bad byte-order magic")
			}
			total := bo.Uint32(h[4:8])
			if total < 28 || total > 1<<26 {
				return pkts, desc, fmt.Errorf("pcapng: bad section header length %d", total)
			}
			if _, err := io.CopyN(io.Discard, r, int64(total)-12); err != nil {
				return pkts, desc, nil
			}
			ifaces = nil
			continue
		}
		btype = bo.Uint32(h[0:4])
		total := bo.Uint32(h[4:8])
		if total < 12 || total%4 != 0 || total > 1<<26 {
			return pkts, desc, fmt.Errorf("pcapng: bad block length %d", total)
		}
		body := make([]byte, total-8)
		if _, err := io.ReadFull(r, body); err != nil {
			return pkts, desc, nil // block still being written
		}
		body = body[:len(body)-4] // trailing length copy
		switch btype {
		case 1: // interface description
			if len(body) < 8 {
				return pkts, desc, errors.New("pcapng: short interface block")
			}
			ifc := pcapngIface{link: int(bo.Uint16(body[0:2])), res: time.Microsecond}
			for opts := body[8:]; len(opts) >= 4; {
				code, ln := bo.Uint16(opts[0:2]), int(bo.Uint16(opts[2:4]))
				if code == 0 || 4+ln > len(opts) {
					break
				}
				if code == 9 && ln >= 1 { // if_tsresol
					v := opts[4]
					if v&0x80 == 0 {
						ifc.res = 0
						ifc.unit = 1
						for i := byte(0); i < v; i++ {
							ifc.unit /= 10
						}
						if v <= 9 {
							d := time.Second
							for i := byte(0); i < v; i++ {
								d /= 10
							}
							ifc.res = d
						}
					} else {
						ifc.res = 0
						ifc.unit = 1 / float64(uint64(1)<<(v&0x7f))
					}
				}
				opts = opts[4+(ln+3)&^3:]
			}
			ifaces = append(ifaces, ifc)
			desc = fmt.Sprintf("pcapng, link type %d", ifc.link)
		case 6, 2: // enhanced packet, obsolete packet
			if len(body) < 20 {
				return pkts, desc, errors.New("pcapng: short packet block")
			}
			var id int
			if btype == 6 {
				id = int(bo.Uint32(body[0:4]))
			} else {
				id = int(bo.Uint16(body[0:2]))
			}
			if id >= len(ifaces) {
				return pkts, desc, fmt.Errorf("pcapng: packet for undeclared interface %d", id)
			}
			ts := uint64(bo.Uint32(body[4:8]))<<32 | uint64(bo.Uint32(body[8:12]))
			caplen := int(bo.Uint32(body[12:16]))
			if 20+caplen > len(body) {
				return pkts, desc, errors.New("pcapng: packet longer than its block")
			}
			p, err := decodeFrame(ifaces[id].link, body[20:20+caplen])
			if err != nil {
				return pkts, desc, err
			}
			p.TS = pcapngTime(ifaces[id], ts)
			pkts = append(pkts, p)
		case 3: // simple packet: no timestamp
			if len(ifaces) == 0 || len(body) < 4 {
				return pkts, desc, errors.New("pcapng: simple packet without interface")
			}
			p, err := decodeFrame(ifaces[0].link, body[4:])
			if err != nil {
				return pkts, desc, err
			}
			pkts = append(pkts, p) // zero time: the analysis treats it as inside the window
		}
	}
}

func pcapngTime(ifc pcapngIface, ts uint64) time.Time {
	if ifc.res > 0 {
		sec := ts / uint64(time.Second/ifc.res)
		rem := ts % uint64(time.Second/ifc.res)
		return time.Unix(int64(sec), int64(rem)*int64(ifc.res))
	}
	s := float64(ts) * ifc.unit
	return time.Unix(0, int64(s*1e9))
}

// decodeFrame strips the link layer and decodes IP and the transport ports.
func decodeFrame(link int, b []byte) (Packet, error) {
	var l3 []byte
	var v6 bool
	switch link {
	case linkNull, linkLoop:
		if len(b) < 4 {
			return Packet{Proto: "non-ip"}, nil
		}
		// NULL stores the address family in the capturing host's byte order;
		// LOOP in network order. AF_INET is 2 everywhere; AF_INET6 is 10, 24,
		// 28 or 30 depending on the OS.
		af := binary.LittleEndian.Uint32(b[0:4])
		if link == linkLoop || af > 0xffff {
			af = binary.BigEndian.Uint32(b[0:4])
		}
		switch af {
		case 2:
		case 10, 24, 28, 30:
			v6 = true
		default:
			return Packet{Proto: "non-ip"}, nil
		}
		l3 = b[4:]
	case linkEthernet:
		if len(b) < 14 {
			return Packet{Proto: "non-ip"}, nil
		}
		et, off := binary.BigEndian.Uint16(b[12:14]), 14
		for et == 0x8100 || et == 0x88a8 {
			if len(b) < off+4 {
				return Packet{Proto: "non-ip"}, nil
			}
			et, off = binary.BigEndian.Uint16(b[off+2:off+4]), off+4
		}
		switch et {
		case 0x0800:
		case 0x86dd:
			v6 = true
		default:
			return Packet{Proto: "non-ip"}, nil
		}
		l3 = b[off:]
	case linkRaw, 12, 14:
		if len(b) < 1 {
			return Packet{Proto: "non-ip"}, nil
		}
		v6 = b[0]>>4 == 6
		l3 = b
	case linkSLL:
		if len(b) < 16 {
			return Packet{Proto: "non-ip"}, nil
		}
		switch binary.BigEndian.Uint16(b[14:16]) {
		case 0x0800:
		case 0x86dd:
			v6 = true
		default:
			return Packet{Proto: "non-ip"}, nil
		}
		l3 = b[16:]
	case linkSLL2:
		if len(b) < 20 {
			return Packet{Proto: "non-ip"}, nil
		}
		switch binary.BigEndian.Uint16(b[0:2]) {
		case 0x0800:
		case 0x86dd:
			v6 = true
		default:
			return Packet{Proto: "non-ip"}, nil
		}
		l3 = b[20:]
	default:
		return Packet{}, fmt.Errorf("unsupported capture link type %d (capture on lo/lo0 or any)", link)
	}
	return decodeIP(l3, v6), nil
}

func decodeIP(b []byte, v6 bool) Packet {
	var p Packet
	var proto byte
	var l4 []byte
	if !v6 {
		if len(b) < 20 || b[0]>>4 != 4 {
			return Packet{Proto: "non-ip"}
		}
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || len(b) < ihl {
			return Packet{Proto: "non-ip"}
		}
		p.Src, _ = netip.AddrFromSlice(b[12:16])
		p.Dst, _ = netip.AddrFromSlice(b[16:20])
		proto = b[9]
		if binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
			p.Proto = fmt.Sprintf("ip-%d-fragment", proto)
			return p
		}
		l4 = b[ihl:]
	} else {
		if len(b) < 40 {
			return Packet{Proto: "non-ip"}
		}
		p.Src, _ = netip.AddrFromSlice(b[8:24])
		p.Dst, _ = netip.AddrFromSlice(b[24:40])
		proto, l4 = b[6], b[40:]
		for proto == 0 || proto == 43 || proto == 60 || proto == 44 {
			if len(l4) < 8 {
				p.Proto = "ipv6-truncated"
				return p
			}
			next, ln := l4[0], (int(l4[1])+1)*8
			if proto == 44 {
				ln = 8
			}
			if len(l4) < ln {
				p.Proto = "ipv6-truncated"
				return p
			}
			proto, l4 = next, l4[ln:]
		}
	}
	switch proto {
	case 6:
		p.Proto = "tcp"
		if len(l4) >= 14 {
			p.SrcPort, p.DstPort = binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
			p.SYN, p.ACK = l4[13]&0x02 != 0, l4[13]&0x10 != 0
		}
	case 17:
		p.Proto = "udp"
		if len(l4) >= 4 {
			p.SrcPort, p.DstPort = binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
		}
	case 1, 58:
		p.Proto = "icmp"
	default:
		p.Proto = fmt.Sprintf("ip-%d", proto)
	}
	return p
}
