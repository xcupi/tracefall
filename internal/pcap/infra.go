package pcap

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"time"
)

const (
	defaultMaxDHCP = 10_000
	defaultMaxARP  = 10_000
	defaultMaxICMP = 10_000
)

var dhcpMagicCookie = []byte{0x63, 0x82, 0x53, 0x63}

// DHCPRecord captures host-to-MAC-to-IP attribution from a DHCPv4 exchange.
type DHCPRecord struct {
	Time        time.Time
	ClientIP    netip.Addr
	ServerIP    netip.Addr
	AssignedIP  netip.Addr
	MAC         string
	Hostname    string
	MessageType string // DISCOVER, OFFER, REQUEST, ACK, NAK, INFORM
	LeaseSec    uint32
}

// ARPRecord captures an IP-to-MAC mapping observed in ARP traffic, flagging
// conflicts (ARP spoofing / MITM) when multiple MAC addresses claim the same IP.
type ARPRecord struct {
	Time        time.Time
	SenderIP    netip.Addr
	SenderMAC   string
	TargetIP    netip.Addr
	Opcode      string // "request" or "reply"
	Conflict    bool
	PreviousMAC string
}

// ICMPRecord summarizes ICMP Echo Request/Reply activity between one pair of
// hosts for ICMP tunneling detection.
type ICMPRecord struct {
	First          time.Time
	Last           time.Time
	Src            netip.Addr
	Dst            netip.Addr
	EchoRequests   uint64
	EchoReplies    uint64
	MaxPayload     int
	TotalBytes     uint64
	UniquePayloads int

	seenPayloads map[string]struct{}
}

// dhcp parses BOOTP/DHCPv4 (UDP 67/68) packets for MAC, assigned/requested IP, and Hostname.
func (a *analyzer) dhcp(t time.Time, d Decoded) bool {
	p := d.Payload
	if len(p) < 240 || !bytes.Equal(p[236:240], dhcpMagicCookie) {
		return false
	}
	hlen := int(p[2])
	if hlen != 6 {
		return false
	}
	mac := formatMAC(p[28:34])
	yiaddr, _ := netip.AddrFromSlice(p[16:20])

	var (
		msgType  string
		hostname string
		reqIP    netip.Addr
		srvIP    netip.Addr
		leaseSec uint32
	)

	opts := p[240:]
	for len(opts) > 0 {
		code := opts[0]
		if code == 255 { // End
			break
		}
		if code == 0 { // Pad
			opts = opts[1:]
			continue
		}
		if len(opts) < 2 {
			break
		}
		ln := int(opts[1])
		if len(opts) < 2+ln {
			break
		}
		val := opts[2 : 2+ln]
		opts = opts[2+ln:]

		switch code {
		case 53: // DHCP Message Type
			if ln == 1 {
				msgType = dhcpMsgTypeName(val[0])
			}
		case 12: // Hostname
			hostname = cleanASCIIString(val, 128)
		case 50: // Requested IP
			if ln == 4 {
				reqIP, _ = netip.AddrFromSlice(val)
			}
		case 51: // IP Address Lease Time
			if ln == 4 {
				leaseSec = binary.BigEndian.Uint32(val)
			}
		case 54: // Server Identifier
			if ln == 4 {
				srvIP, _ = netip.AddrFromSlice(val)
			}
		}
	}

	if msgType == "" {
		return false
	}
	assigned := yiaddr
	if !assigned.IsValid() || assigned.IsUnspecified() {
		assigned = reqIP
	}
	if !srvIP.IsValid() || srvIP.IsUnspecified() {
		if d.SrcPort == 67 {
			srvIP = d.Src
		} else {
			srvIP = d.Dst
		}
	}

	maxDHCP := a.lim.MaxDHCP
	if maxDHCP <= 0 {
		maxDHCP = defaultMaxDHCP
	}
	if len(a.an.DHCP) < maxDHCP {
		a.an.DHCP = append(a.an.DHCP, DHCPRecord{
			Time:        t,
			ClientIP:    d.Src,
			ServerIP:    srvIP,
			AssignedIP:  assigned,
			MAC:         mac,
			Hostname:    hostname,
			MessageType: msgType,
			LeaseSec:    leaseSec,
		})
	} else {
		a.note("DHCP record limit reached: further DHCP leases are not recorded")
	}
	return true
}

func dhcpMsgTypeName(code byte) string {
	switch code {
	case 1:
		return "DISCOVER"
	case 2:
		return "OFFER"
	case 3:
		return "REQUEST"
	case 4:
		return "DECLINE"
	case 5:
		return "ACK"
	case 6:
		return "NAK"
	case 7:
		return "RELEASE"
	case 8:
		return "INFORM"
	default:
		return ""
	}
}

// inspectARP decodes EtherType 0x0806 ARP frames to detect IP-to-MAC conflicts (ARP spoofing).
func (a *analyzer) inspectARP(t time.Time, payload []byte) {
	// Ethernet/IPv4 ARP packet is 28 bytes:
	// htype=1(2), ptype=0x0800(2), hlen=6(1), plen=4(1), oper(2), sha(6), spa(4), tha(6), tpa(4)
	if len(payload) < 28 {
		return
	}
	if binary.BigEndian.Uint16(payload[0:2]) != 1 || binary.BigEndian.Uint16(payload[2:4]) != 0x0800 || payload[4] != 6 || payload[5] != 4 {
		return
	}
	oper := binary.BigEndian.Uint16(payload[6:8])
	if oper != 1 && oper != 2 {
		return
	}
	senderMAC := formatMAC(payload[8:14])
	senderIP, ok1 := netip.AddrFromSlice(payload[14:18])
	targetIP, _ := netip.AddrFromSlice(payload[24:28])
	if !ok1 || senderIP.IsUnspecified() || senderMAC == "00:00:00:00:00:00" {
		return
	}

	opStr := "request"
	if oper == 2 {
		opStr = "reply"
	}

	if a.arpTable == nil {
		a.arpTable = make(map[netip.Addr]string)
	}
	prevMAC, exists := a.arpTable[senderIP]
	conflict := exists && prevMAC != senderMAC
	if !exists {
		a.arpTable[senderIP] = senderMAC
	} else if conflict {
		a.arpTable[senderIP] = senderMAC
	} else {
		// Already recorded this exact IP -> MAC binding without conflict.
		return
	}

	maxARP := a.lim.MaxARP
	if maxARP <= 0 {
		maxARP = defaultMaxARP
	}
	if len(a.an.ARP) < maxARP {
		a.an.ARP = append(a.an.ARP, ARPRecord{
			Time:        t,
			SenderIP:    senderIP,
			SenderMAC:   senderMAC,
			TargetIP:    targetIP,
			Opcode:      opStr,
			Conflict:    conflict,
			PreviousMAC: prevMAC,
		})
	} else {
		a.note("ARP record limit reached: further ARP mappings are not recorded")
	}
}

type icmpKey struct {
	src netip.Addr
	dst netip.Addr
}

// icmp aggregates ICMPv4 / ICMPv6 Echo Request and Echo Reply traffic per host pair.
func (a *analyzer) icmp(t time.Time, d Decoded) {
	p := d.Payload
	if len(p) < 8 {
		return
	}
	typ := p[0]
	isReq := (d.Proto == ProtoICMP && typ == 8) || (d.Proto == ProtoICMPv6 && typ == 128)
	isRep := (d.Proto == ProtoICMP && typ == 0) || (d.Proto == ProtoICMPv6 && typ == 129)
	if !isReq && !isRep {
		return
	}

	data := p[8:]
	var k icmpKey
	if isReq {
		k = icmpKey{src: d.Src, dst: d.Dst}
	} else {
		// Group Echo Replies back under the requester -> responder pair.
		k = icmpKey{src: d.Dst, dst: d.Src}
	}
	if a.icmpPairs == nil {
		a.icmpPairs = make(map[icmpKey]*ICMPRecord)
	}
	rec, ok := a.icmpPairs[k]
	if !ok {
		maxICMP := a.lim.MaxICMP
		if maxICMP <= 0 {
			maxICMP = defaultMaxICMP
		}
		if len(a.icmpPairs) >= maxICMP {
			a.note("ICMP tracking table full: further ICMP pairs are not recorded")
			return
		}
		rec = &ICMPRecord{
			First:        t,
			Last:         t,
			Src:          k.src,
			Dst:          k.dst,
			seenPayloads: make(map[string]struct{}),
		}
		a.icmpPairs[k] = rec
	}
	if t.Before(rec.First) {
		rec.First = t
	}
	if t.After(rec.Last) {
		rec.Last = t
	}
	if isReq {
		rec.EchoRequests++
	} else {
		rec.EchoReplies++
	}
	if len(data) > rec.MaxPayload {
		rec.MaxPayload = len(data)
	}
	rec.TotalBytes += uint64(len(data))
	if len(data) > 0 && len(rec.seenPayloads) < 256 {
		sum := sha256.Sum256(data)
		rec.seenPayloads[hex.EncodeToString(sum[:8])] = struct{}{}
		rec.UniquePayloads = len(rec.seenPayloads)
	}
}

func formatMAC(b []byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

func cleanASCIIString(b []byte, maxLen int) string {
	var out []byte
	for _, c := range b {
		if c >= 0x20 && c <= 0x7e {
			out = append(out, c)
			if len(out) >= maxLen {
				break
			}
		}
	}
	return string(out)
}
