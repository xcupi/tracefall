package pcap

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

const defaultMaxTunnels = 10_000

// TunnelRecord describes a detected covert proxy, VPN, or encrypted DNS tunnel
// observed on the wire (SOCKS4/SOCKS5, WireGuard handshake, or DNS-over-HTTPS).
type TunnelRecord struct {
	Time       time.Time
	Proto      uint8
	Client     netip.Addr
	Server     netip.Addr
	ClientPort uint16
	ServerPort uint16
	Protocol   string // "socks5", "socks4", "wireguard", "doh"
	Target     string // proxied target host:port (SOCKS) or DoH host/path
	Detail     string
}

var knownDoHHosts = map[string]bool{
	"cloudflare-dns.com":         true,
	"mozilla.cloudflare-dns.com": true,
	"dns.google":                 true,
	"dns.google.com":             true,
	"dns.quad9.net":              true,
	"dns.nextdns.io":             true,
	"doh.opendns.com":            true,
	"dns.adguard-dns.com":        true,
	"doh.cleanbrowsing.org":      true,
}

func isKnownDoHHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.IndexByte(h, ':'); idx >= 0 {
		h = h[:idx]
	}
	return knownDoHHosts[h]
}

func (a *analyzer) recordTunnel(rec TunnelRecord) {
	maxT := a.lim.MaxTunnels
	if maxT <= 0 {
		maxT = defaultMaxTunnels
	}
	if len(a.an.Tunnels) >= maxT {
		return
	}
	if a.tunnelSeen == nil {
		a.tunnelSeen = map[string]bool{}
	}
	key := fmt.Sprintf("%s|%s|%s:%d|%s", rec.Protocol, rec.Client, rec.Server, rec.ServerPort, rec.Target)
	if a.tunnelSeen[key] {
		return
	}
	a.tunnelSeen[key] = true
	a.an.Tunnels = append(a.an.Tunnels, rec)
}

// inspectSOCKS inspects TCP payloads for SOCKS5 (RFC 1928) and SOCKS4/4a
// proxy negotiations (commonly produced by Chisel, Ligolo, SSH -D, Metasploit,
// and Cobalt Strike SOCKS pivots).
func (a *analyzer) inspectSOCKS(f *flow, toServer bool, t time.Time, payload []byte) {
	if len(payload) < 2 {
		return
	}
	// 1. SOCKS5 client greeting: VER=0x05, NMETHODS (1..8), METHODS...
	if toServer && !f.socks5Greeted && len(payload) >= 3 && len(payload) <= 10 && payload[0] == 0x05 {
		nMethods := int(payload[1])
		if nMethods >= 1 && nMethods <= 8 && len(payload) == 2+nMethods {
			valid := true
			for _, m := range payload[2:] {
				if m > 0x09 && m != 0x80 && m != 0xFF {
					valid = false
					break
				}
			}
			if valid {
				f.socks5Greeted = true
				return
			}
		}
	}
	// 2. SOCKS5 server choice: VER=0x05, METHOD (0x00/0x02)
	if !toServer && f.socks5Greeted && len(payload) == 2 && payload[0] == 0x05 && (payload[1] == 0x00 || payload[1] == 0x02) {
		f.socks5Confirmed = true
		if f.conv != nil && f.conv.Application == "" {
			f.conv.Application = "socks5"
		}
		return
	}
	// 3. SOCKS5 CONNECT/BIND/UDP_ASSOC request: VER=0x05, CMD=1..3, RSV=0x00, ATYP=1|3|4
	if toServer && (f.socks5Greeted || f.socks5Confirmed) && len(payload) >= 10 && payload[0] == 0x05 && (payload[1] >= 1 && payload[1] <= 3) && payload[2] == 0x00 {
		target, ok := parseSOCKS5Target(payload[3:])
		if ok {
			if f.conv != nil && f.conv.Application == "" {
				f.conv.Application = "socks5"
			}
			cmdName := map[byte]string{1: "CONNECT", 2: "BIND", 3: "UDP_ASSOCIATE"}[payload[1]]
			a.recordTunnel(TunnelRecord{
				Time:       t,
				Proto:      ProtoTCP,
				Client:     f.client.ip,
				Server:     f.server.ip,
				ClientPort: f.client.port,
				ServerPort: f.server.port,
				Protocol:   "socks5",
				Target:     target,
				Detail:     fmt.Sprintf("SOCKS5 %s proxy request to %s", cmdName, target),
			})
			return
		}
	}

	// 4. SOCKS4 / SOCKS4a CONNECT request: VER=0x04, CD=0x01, DSTPORT(2), DSTIP(4), USERID\0 [DOMAIN\0]
	if toServer && f.pkts <= 5 && len(payload) >= 9 && payload[0] == 0x04 && payload[1] == 0x01 {
		nullIdx := -1
		for i := 8; i < len(payload); i++ {
			if payload[i] == 0 {
				nullIdx = i
				break
			}
		}
		if nullIdx >= 8 {
			dstPort := binary.BigEndian.Uint16(payload[2:4])
			ip := netip.AddrFrom4([4]byte{payload[4], payload[5], payload[6], payload[7]})
			if dstPort > 0 {
				target := fmt.Sprintf("%s:%d", ip, dstPort)
				// SOCKS4a domain extension: 0.0.0.x (x != 0) followed by null-terminated hostname
				b4 := ip.As4()
				if b4[0] == 0 && b4[1] == 0 && b4[2] == 0 && b4[3] != 0 && nullIdx+2 < len(payload) {
					domBytes := payload[nullIdx+1:]
					if end := indexZero(domBytes); end > 0 && isPlausibleHost(string(domBytes[:end])) {
						target = fmt.Sprintf("%s:%d", string(domBytes[:end]), dstPort)
					}
				}
				if f.conv != nil && f.conv.Application == "" {
					f.conv.Application = "socks4"
				}
				a.recordTunnel(TunnelRecord{
					Time:       t,
					Proto:      ProtoTCP,
					Client:     f.client.ip,
					Server:     f.server.ip,
					ClientPort: f.client.port,
					ServerPort: f.server.port,
					Protocol:   "socks4",
					Target:     target,
					Detail:     fmt.Sprintf("SOCKS4 CONNECT proxy request to %s", target),
				})
			}
		}
	}
}

func parseSOCKS5Target(b []byte) (string, bool) {
	if len(b) < 4 {
		return "", false
	}
	switch b[0] {
	case 0x01: // IPv4
		if len(b) < 7 {
			return "", false
		}
		ip := netip.AddrFrom4([4]byte{b[1], b[2], b[3], b[4]})
		port := binary.BigEndian.Uint16(b[5:7])
		if port == 0 {
			return "", false
		}
		return fmt.Sprintf("%s:%d", ip, port), true
	case 0x03: // Domain name
		dlen := int(b[1])
		if dlen == 0 || len(b) < 2+dlen+2 {
			return "", false
		}
		host := string(b[2 : 2+dlen])
		if !isPlausibleHost(host) {
			return "", false
		}
		port := binary.BigEndian.Uint16(b[2+dlen : 4+dlen])
		if port == 0 {
			return "", false
		}
		return fmt.Sprintf("%s:%d", host, port), true
	case 0x04: // IPv6
		if len(b) < 19 {
			return "", false
		}
		var a16 [16]byte
		copy(a16[:], b[1:17])
		ip := netip.AddrFrom16(a16)
		port := binary.BigEndian.Uint16(b[17:19])
		if port == 0 {
			return "", false
		}
		return fmt.Sprintf("[%s]:%d", ip, port), true
	default:
		return "", false
	}
}

// inspectWireGuard fingerprints WireGuard Noise_IKpsk2 UDP handshakes:
//   - Type 1 Handshake Initiation: exact 148 bytes, hdr=[0x01,0x00,0x00,0x00], sender != 0
//   - Type 2 Handshake Response:   exact 92 bytes,  hdr=[0x02,0x00,0x00,0x00], sender != 0, receiver != 0
func (a *analyzer) inspectWireGuard(t time.Time, cl, sv endpoint, c *Conversation, payload []byte) {
	if len(payload) == 148 && payload[0] == 1 && payload[1] == 0 && payload[2] == 0 && payload[3] == 0 {
		sender := binary.LittleEndian.Uint32(payload[4:8])
		if sender != 0 {
			if a.wgInitSeen == nil {
				a.wgInitSeen = map[convKey]uint32{}
			}
			k := convKey{proto: ProtoUDP, client: cl.ip, server: sv.ip, serverPort: sv.port}
			a.wgInitSeen[k] = sender
			// Emit immediately if on canonical port 51820, or await Type 2 response on arbitrary port.
			if sv.port == 51820 {
				if c != nil && c.Application == "" {
					c.Application = "wireguard"
				}
				a.recordTunnel(TunnelRecord{
					Time:       t,
					Proto:      ProtoUDP,
					Client:     cl.ip,
					Server:     sv.ip,
					ClientPort: cl.port,
					ServerPort: sv.port,
					Protocol:   "wireguard",
					Target:     fmt.Sprintf("%s:%d", sv.ip, sv.port),
					Detail:     fmt.Sprintf("WireGuard Type 1 Handshake Initiation (sender=0x%08x)", sender),
				})
			}
		}
		return
	}
	if len(payload) == 92 && payload[0] == 2 && payload[1] == 0 && payload[2] == 0 && payload[3] == 0 {
		sender := binary.LittleEndian.Uint32(payload[4:8])
		receiver := binary.LittleEndian.Uint32(payload[8:12])
		if sender != 0 && receiver != 0 && a.wgInitSeen != nil {
			k := convKey{proto: ProtoUDP, client: cl.ip, server: sv.ip, serverPort: sv.port}
			if a.wgInitSeen[k] == receiver {
				if c != nil && c.Application == "" {
					c.Application = "wireguard"
				}
				a.recordTunnel(TunnelRecord{
					Time:       t,
					Proto:      ProtoUDP,
					Client:     cl.ip,
					Server:     sv.ip,
					ClientPort: cl.port,
					ServerPort: sv.port,
					Protocol:   "wireguard",
					Target:     fmt.Sprintf("%s:%d", sv.ip, sv.port),
					Detail:     fmt.Sprintf("WireGuard bidirectional handshake confirmed (init=0x%08x, resp=0x%08x)", receiver, sender),
				})
			}
		}
	}
}

func indexZero(b []byte) int {
	for i, c := range b {
		if c == 0 {
			return i
		}
	}
	return -1
}

func isPlausibleHost(s string) bool {
	if len(s) < 3 || len(s) > 253 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
