package pcap

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	defaultMaxSMB     = 50_000
	smb2HeaderSize    = 64
	smb2CmdSessSetup  = 0x0001
	smb2CmdTreeConn   = 0x0003
	smb2CmdCreate     = 0x0005
	smb2CmdRead       = 0x0008
	smb2CmdWrite      = 0x0009
	smb2CmdIoctl      = 0x000b
	smb2FlagResponse  = 0x00000001
	maxSMBFieldBytes  = 2048
	maxOpenWireProbes = 6
	maxOpenWireURL    = 512
)

var (
	smb2Magic     = []byte{0xfe, 'S', 'M', 'B'}
	ntlmsspMagic  = []byte("NTLMSSP\x00")
	openWireFull  = []byte("org.springframework.context.support.ClassPathXmlApplicationContext")
	openWireShort = []byte("ClassPathXmlApplicationContext")
)

// SMBRecord is one SMB2 protocol operation (tree connect, file create) or NTLM
// authentication message observed on the wire.
type SMBRecord struct {
	Time        time.Time
	Client      netip.Addr
	Server      netip.Addr
	ClientPort  uint16
	ServerPort  uint16
	Action      string // "tree_connect", "file_create", "ntlm_auth"
	Share       string
	File        string
	User        string
	Domain      string
	Workstation string
	Target      string
}

// inspectSMB2 scans a TCP payload for NetBIOS-framed or raw SMB2 headers and
// records tree connects, file creates, and NTLMSSP authentication messages.
func (a *analyzer) inspectSMB2(f *flow, t time.Time, p []byte) {
	if len(p) < smb2HeaderSize {
		return
	}
	// NetBIOS Session Service framing: 0x00 + 3-byte big-endian length + \xfeSMB.
	if len(p) >= 4+smb2HeaderSize && p[0] == 0x00 && bytes.Equal(p[4:8], smb2Magic) {
		for len(p) >= 4+smb2HeaderSize && p[0] == 0x00 && bytes.Equal(p[4:8], smb2Magic) {
			frameLen := int(p[1])<<16 | int(p[2])<<8 | int(p[3])
			if frameLen < smb2HeaderSize {
				break
			}
			end := 4 + frameLen
			if end > len(p) {
				end = len(p)
			}
			a.parseSMB2Messages(f, t, p[4:end])
			p = p[end:]
		}
		return
	}
	if bytes.Equal(p[:4], smb2Magic) {
		a.parseSMB2Messages(f, t, p)
	}
}

func (a *analyzer) parseSMB2Messages(f *flow, t time.Time, buf []byte) {
	for len(buf) >= smb2HeaderSize && bytes.Equal(buf[:4], smb2Magic) {
		if binary.LittleEndian.Uint16(buf[4:6]) != smb2HeaderSize {
			break
		}
		f.isSMB = true
		if f.conv != nil {
			f.conv.Application = "smb2"
		}
		cmd := binary.LittleEndian.Uint16(buf[12:14])
		flags := binary.LittleEndian.Uint32(buf[16:20])
		nextCmd := binary.LittleEndian.Uint32(buf[20:24])

		msg := buf
		if nextCmd > 0 && int(nextCmd) <= len(buf) {
			msg = buf[:nextCmd]
		}
		isResp := flags&smb2FlagResponse != 0

		switch cmd {
		case smb2CmdTreeConn:
			if !isResp && len(msg) >= 72 {
				pathOff := int(binary.LittleEndian.Uint16(msg[68:70]))
				pathLen := int(binary.LittleEndian.Uint16(msg[70:72]))
				if pathOff >= smb2HeaderSize && pathLen > 0 && pathLen <= maxSMBFieldBytes && pathOff+pathLen <= len(msg) {
					if share := decodeSMBUTF16LE(msg[pathOff : pathOff+pathLen]); share != "" {
						a.emitSMB(f, SMBRecord{
							Time: t, Client: f.client.ip, Server: f.server.ip,
							ClientPort: f.client.port, ServerPort: f.server.port,
							Action: "tree_connect", Share: share,
						}, "tree_connect\x00"+strings.ToLower(share))
					}
				}
			}
		case smb2CmdCreate:
			if !isResp && len(msg) >= 112 {
				nameOff := int(binary.LittleEndian.Uint16(msg[108:110]))
				nameLen := int(binary.LittleEndian.Uint16(msg[110:112]))
				if nameOff >= smb2HeaderSize && nameLen > 0 && nameLen <= maxSMBFieldBytes && nameOff+nameLen <= len(msg) {
					if name := decodeSMBUTF16LE(msg[nameOff : nameOff+nameLen]); name != "" {
						a.emitSMB(f, SMBRecord{
							Time: t, Client: f.client.ip, Server: f.server.ip,
							ClientPort: f.client.port, ServerPort: f.server.port,
							Action: "file_create", File: name,
						}, "file_create\x00"+strings.ToLower(name))
					}
				}
			}
		case smb2CmdSessSetup:
			a.parseNTLMSSP(f, t, msg[smb2HeaderSize:])
		case smb2CmdRead:
			if isResp && len(msg) >= smb2HeaderSize+8 && f.conv != nil {
				dataLen := uint64(binary.LittleEndian.Uint32(msg[smb2HeaderSize+4 : smb2HeaderSize+8]))
				f.conv.SMBReadBytes += dataLen
			}
		case smb2CmdWrite:
			if !isResp && len(msg) >= smb2HeaderSize+8 {
				dataOff := int(binary.LittleEndian.Uint16(msg[smb2HeaderSize+2 : smb2HeaderSize+4]))
				dataLen := binary.LittleEndian.Uint32(msg[smb2HeaderSize+4 : smb2HeaderSize+8])
				if f.conv != nil {
					f.conv.SMBWriteBytes += uint64(dataLen)
				}
				if dataOff >= smb2HeaderSize && dataOff < len(msg) {
					end := dataOff + int(dataLen)
					if end > len(msg) {
						end = len(msg)
					}
					if end-dataOff >= 24 {
						a.inspectDCERPC(f, t, "smb_pipe", msg[dataOff:end])
					}
				}
			}
		case smb2CmdIoctl:
			if !isResp && len(msg) >= smb2HeaderSize+36 {
				inOff := int(binary.LittleEndian.Uint32(msg[smb2HeaderSize+24 : smb2HeaderSize+28]))
				inLen := int(binary.LittleEndian.Uint32(msg[smb2HeaderSize+28 : smb2HeaderSize+32]))
				if inOff >= smb2HeaderSize && inLen >= 24 && inOff+inLen <= len(msg) {
					a.inspectDCERPC(f, t, "smb_pipe", msg[inOff:inOff+inLen])
				}
			}
		}

		if nextCmd == 0 || int(nextCmd) < smb2HeaderSize || int(nextCmd) > len(buf) {
			break
		}
		buf = buf[nextCmd:]
	}
}

func (a *analyzer) parseNTLMSSP(f *flow, t time.Time, body []byte) {
	idx := bytes.Index(body, ntlmsspMagic)
	if idx < 0 {
		return
	}
	ntlm := body[idx:]
	if len(ntlm) < 12 {
		return
	}
	msgType := binary.LittleEndian.Uint32(ntlm[8:12])
	switch msgType {
	case 2: // NTLMSSP_CHALLENGE (server -> client)
		if len(ntlm) < 20 {
			return
		}
		tLen := int(binary.LittleEndian.Uint16(ntlm[12:14]))
		tOff := int(binary.LittleEndian.Uint32(ntlm[16:20]))
		if tLen <= 0 || tLen > 512 || tOff < 20 || tOff+tLen > len(ntlm) {
			return
		}
		useUTF16 := looksUTF16LE(ntlm[tOff : tOff+tLen])
		if len(ntlm) >= 24 {
			useUTF16 = binary.LittleEndian.Uint32(ntlm[20:24])&0x00000001 != 0
		}
		target := decodeNTLMField(ntlm[tOff:tOff+tLen], useUTF16)
		if target != "" {
			a.emitSMB(f, SMBRecord{
				Time: t, Client: f.client.ip, Server: f.server.ip,
				ClientPort: f.client.port, ServerPort: f.server.port,
				Action: "ntlm_auth", Target: target,
			}, "ntlm_target\x00"+strings.ToLower(target))
		}
	case 3: // NTLMSSP_AUTH (client -> server)
		if len(ntlm) < 52 {
			return
		}
		hasFlags := len(ntlm) >= 64
		var flagUTF16 bool
		if hasFlags {
			flagUTF16 = binary.LittleEndian.Uint32(ntlm[60:64])&0x00000001 != 0
		}
		readSecBuf := func(off int) string {
			fLen := int(binary.LittleEndian.Uint16(ntlm[off : off+2]))
			fOff := int(binary.LittleEndian.Uint32(ntlm[off+4 : off+8]))
			if fLen <= 0 || fLen > 512 || fOff < 52 || fOff+fLen > len(ntlm) {
				return ""
			}
			raw := ntlm[fOff : fOff+fLen]
			u16 := flagUTF16
			if !hasFlags {
				u16 = looksUTF16LE(raw)
			}
			return decodeNTLMField(raw, u16)
		}
		domain := readSecBuf(28)
		user := readSecBuf(36)
		workstation := readSecBuf(44)
		if domain != "" || user != "" || workstation != "" {
			dedup := "ntlm_auth\x00" + strings.ToLower(domain) + "\x00" + strings.ToLower(user) + "\x00" + strings.ToLower(workstation)
			a.emitSMB(f, SMBRecord{
				Time: t, Client: f.client.ip, Server: f.server.ip,
				ClientPort: f.client.port, ServerPort: f.server.port,
				Action: "ntlm_auth", Domain: domain, User: user, Workstation: workstation,
			}, dedup)
		}
	}
}

func (a *analyzer) emitSMB(f *flow, rec SMBRecord, dedupKey string) {
	if f.smbSeen == nil {
		f.smbSeen = map[string]bool{}
	}
	if f.smbSeen[dedupKey] {
		return
	}
	maxSMB := a.lim.MaxSMB
	if maxSMB <= 0 {
		maxSMB = defaultMaxSMB
	}
	if len(a.an.SMB) >= maxSMB {
		a.note("SMB record table full: further SMB operations are not reported")
		return
	}
	f.smbSeen[dedupKey] = true
	a.an.SMB = append(a.an.SMB, rec)
}

func decodeNTLMField(raw []byte, useUTF16 bool) string {
	if useUTF16 {
		return decodeSMBUTF16LE(raw)
	}
	s := strings.TrimSpace(strings.TrimRight(string(raw), "\x00"))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return s
}

func looksUTF16LE(b []byte) bool {
	if len(b) < 2 || len(b)%2 != 0 {
		return false
	}
	zeros := 0
	for i := 1; i < len(b); i += 2 {
		if b[i] == 0 {
			zeros++
		}
	}
	return zeros*2 >= len(b)/2
}

func decodeSMBUTF16LE(b []byte) string {
	n := len(b) / 2
	if n == 0 {
		return ""
	}
	u := make([]uint16, 0, n)
	for i := 0; i+1 < len(b); i += 2 {
		v := binary.LittleEndian.Uint16(b[i : i+2])
		if v == 0 {
			continue
		}
		u = append(u, v)
	}
	s := strings.TrimSpace(string(utf16.Decode(u)))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return s
}

// inspectOpenWire checks non-HTTP/TLS/RDP/SMB TCP payloads for the Apache
// ActiveMQ OpenWire (CVE-2023-46604) ClassPathXmlApplicationContext payload.
func (a *analyzer) inspectOpenWire(f *flow, p []byte) {
	if f.conv == nil || len(p) < len(openWireShort) {
		return
	}
	var class string
	switch {
	case bytes.Contains(p, openWireFull):
		class = string(openWireFull)
	case bytes.Contains(p, openWireShort) && (bytes.Contains(p, []byte("http://")) || bytes.Contains(p, []byte("https://"))):
		class = string(openWireShort)
	default:
		return
	}
	f.conv.Application = "openwire"
	if f.conv.OpenWireClass == "" {
		f.conv.OpenWireClass = class
	}
	if f.conv.OpenWireURL == "" {
		if u := extractPayloadURL(p); u != "" {
			f.conv.OpenWireURL = u
		}
	}
}

func extractPayloadURL(p []byte) string {
	idx := bytes.Index(p, []byte("http://"))
	if idx2 := bytes.Index(p, []byte("https://")); idx2 >= 0 && (idx < 0 || idx2 < idx) {
		idx = idx2
	}
	if idx < 0 {
		return ""
	}
	end := idx
	for end < len(p) && end-idx < maxOpenWireURL {
		c := p[end]
		if c <= 0x20 || c >= 0x7f || c == '"' || c == '\'' || c == '<' || c == '>' {
			break
		}
		end++
	}
	if end <= idx+len("http://") {
		return ""
	}
	return string(p[idx:end])
}
