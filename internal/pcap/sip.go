package pcap

import (
	"bytes"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	defaultMaxSIP    = 25_000
	maxSIPFieldLen   = 256
	maxSIPTCPBuf     = 32 << 10
	maxSIPHeaderScan = 16 << 10
	maxSIPSDPScan    = 8192
)

// SIPRecord captures one SIP / VoIP signaling request or response observed
// over UDP or TCP. Authentication credentials/digest hashes are never stored.
type SIPRecord struct {
	Time         time.Time
	Proto        uint8 // ProtoUDP or ProtoTCP
	Client       netip.Addr
	Server       netip.Addr
	ClientPort   uint16
	ServerPort   uint16
	IsResponse   bool
	Method       string // INVITE, REGISTER, OPTIONS, ACK, BYE, CANCEL, MESSAGE, SUBSCRIBE, NOTIFY, ...
	RequestURI   string
	StatusCode   int
	Reason       string
	From         string
	To           string
	CallID       string
	UserAgent    string
	CSeq         string
	AuthUser     string // username from Authorization / Proxy-Authorization Digest (never response/nonce/password)
	SDPMediaIP   string // from application/sdp c=IN IP4/IP6 <ip>
	SDPMediaPort uint16 // from application/sdp m=audio <port>
}

type sipState struct {
	c2sBuf      []byte
	s2cBuf      []byte
	lastTimeC2S time.Time
	lastTimeS2C time.Time
}

var sipMethods = map[string]bool{
	"INVITE":    true,
	"REGISTER":  true,
	"OPTIONS":   true,
	"ACK":       true,
	"BYE":       true,
	"CANCEL":    true,
	"MESSAGE":   true,
	"SUBSCRIBE": true,
	"NOTIFY":    true,
	"INFO":      true,
	"REFER":     true,
	"PRACK":     true,
	"UPDATE":    true,
	"PUBLISH":   true,
}

func looksLikeSIPStart(p []byte) bool {
	p = bytes.TrimLeft(p, "\r\n")
	if len(p) < 12 {
		return false
	}
	// Response: "SIP/2.0 <3-digit-code>"
	if bytes.HasPrefix(p, []byte("SIP/2.0 ")) {
		if len(p) >= 11 && isDigitASCII(p[8]) && isDigitASCII(p[9]) && isDigitASCII(p[10]) {
			return len(p) == 11 || p[11] == ' ' || p[11] == '\r' || p[11] == '\n'
		}
		return false
	}
	// Request: "<METHOD> sip:..." or "<METHOD> sips:..."
	end := bytes.IndexByte(p, '\n')
	if end < 0 {
		end = min(len(p), 512)
	} else if end > 512 {
		end = 512
	}
	line := strings.TrimRight(string(p[:end]), "\r")
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 {
		return false
	}
	if !sipMethods[parts[0]] {
		return false
	}
	uriLower := strings.ToLower(parts[1])
	if strings.HasPrefix(uriLower, "sip:") || strings.HasPrefix(uriLower, "sips:") {
		return true
	}
	if len(parts) == 3 && strings.HasPrefix(strings.TrimSpace(parts[2]), "SIP/2.") {
		return true
	}
	return false
}

func isDigitASCII(b byte) bool {
	return b >= '0' && b <= '9'
}

func (a *analyzer) inspectSIPUDP(t time.Time, src, dst endpoint, c *Conversation, p []byte) {
	if len(p) < 12 {
		return
	}
	onSIPPort := src.port == 5060 || src.port == 5061 || dst.port == 5060 || dst.port == 5061
	if !onSIPPort && !looksLikeSIPStart(p) {
		return
	}
	rec, ok := parseSIPMessage(p)
	if !ok {
		return
	}
	rec.Time = t
	rec.Proto = ProtoUDP
	if rec.IsResponse {
		rec.Client, rec.ClientPort = dst.ip, dst.port
		rec.Server, rec.ServerPort = src.ip, src.port
	} else {
		rec.Client, rec.ClientPort = src.ip, src.port
		rec.Server, rec.ServerPort = dst.ip, dst.port
	}
	if c != nil && c.Application == "" {
		c.Application = "sip"
	}
	a.emitSIPRecord(rec)
}

func (a *analyzer) inspectSIPTCP(f *flow, toServer bool, t time.Time, p []byte) {
	if len(p) == 0 {
		return
	}
	onSIPPort := f.server.port == 5060 || f.server.port == 5061
	if !f.isSIP && !onSIPPort && !looksLikeSIPStart(p) {
		return
	}
	if f.sip == nil {
		// On SIP ports, still avoid allocating buffers for non-SIP noise (e.g. TLS on 5061).
		if !looksLikeSIPStart(p) {
			return
		}
		f.sip = &sipState{}
	}
	st := f.sip
	var buf *[]byte
	if toServer {
		buf = &st.c2sBuf
		st.lastTimeC2S = t
	} else {
		buf = &st.s2cBuf
		st.lastTimeS2C = t
	}
	if len(*buf)+len(p) > maxSIPTCPBuf {
		// Flush what we can and reset to prevent unbounded growth.
		a.drainSIPTCP(f, buf, t, true)
		if len(p) > maxSIPTCPBuf {
			*buf = append([]byte(nil), p[:maxSIPTCPBuf]...)
		} else {
			*buf = append([]byte(nil), p...)
		}
	} else {
		*buf = append(*buf, p...)
	}
	a.drainSIPTCP(f, buf, t, false)
}

func (a *analyzer) flushSIP(f *flow) {
	if f.sip == nil {
		return
	}
	st := f.sip
	if len(st.c2sBuf) > 0 {
		ts := st.lastTimeC2S
		if ts.IsZero() {
			ts = f.last
		}
		a.drainSIPTCP(f, &st.c2sBuf, ts, true)
	}
	if len(st.s2cBuf) > 0 {
		ts := st.lastTimeS2C
		if ts.IsZero() {
			ts = f.last
		}
		a.drainSIPTCP(f, &st.s2cBuf, ts, true)
	}
}

func (a *analyzer) drainSIPTCP(f *flow, buf *[]byte, t time.Time, force bool) {
	for len(*buf) > 0 {
		trimmed := bytes.TrimLeft(*buf, "\r\n")
		if len(trimmed) == 0 {
			*buf = nil
			return
		}
		if len(trimmed) != len(*buf) {
			*buf = append([]byte(nil), trimmed...)
		}
		if !looksLikeSIPStart(*buf) {
			if force || len(*buf) > 64 {
				*buf = nil
			}
			return
		}
		end, sepLen := headerEnd(*buf)
		if end < 0 {
			if force {
				if rec, ok := parseSIPMessage(*buf); ok {
					a.recordTCPSIP(f, t, rec)
				}
				*buf = nil
			}
			return
		}
		hdrBytes := (*buf)[:end]
		bodyStart := end + sepLen
		contentLen := parseSIPContentLength(hdrBytes)
		if contentLen < 0 || contentLen > maxSIPTCPBuf {
			contentLen = 0
		}
		totalLen := bodyStart + contentLen
		if len(*buf) < totalLen {
			if !force {
				return // wait for remaining body bytes in subsequent TCP segments
			}
			totalLen = len(*buf)
		}
		msgBytes := (*buf)[:totalLen]
		if rec, ok := parseSIPMessage(msgBytes); ok {
			a.recordTCPSIP(f, t, rec)
		}
		if totalLen >= len(*buf) {
			*buf = nil
		} else {
			*buf = append([]byte(nil), (*buf)[totalLen:]...)
		}
	}
}

func (a *analyzer) recordTCPSIP(f *flow, t time.Time, rec SIPRecord) {
	f.isSIP = true
	if f.conv != nil && f.conv.Application == "" {
		f.conv.Application = "sip"
	}
	rec.Time = t
	rec.Proto = ProtoTCP
	rec.Client, rec.ClientPort = f.client.ip, f.client.port
	rec.Server, rec.ServerPort = f.server.ip, f.server.port
	a.emitSIPRecord(rec)
}

func (a *analyzer) emitSIPRecord(rec SIPRecord) {
	maxSIP := a.lim.MaxSIP
	if maxSIP <= 0 {
		maxSIP = defaultMaxSIP
	}
	if len(a.an.SIP) < maxSIP {
		a.an.SIP = append(a.an.SIP, rec)
	} else {
		a.note("SIP record limit reached: further SIP messages are not recorded")
	}
}

func parseSIPContentLength(hdrBytes []byte) int {
	lines := strings.Split(strings.ReplaceAll(string(hdrBytes), "\r\n", "\n"), "\n")
	for _, line := range lines[1:] {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(k))
		if name == "content-length" || name == "l" {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err == nil && n >= 0 {
				return n
			}
		}
	}
	return 0
}

func parseSIPMessage(data []byte) (SIPRecord, bool) {
	data = bytes.TrimLeft(data, "\r\n")
	if len(data) < 12 {
		return SIPRecord{}, false
	}

	var hdrBytes, bodyBytes []byte
	if end, sepLen := headerEnd(data); end >= 0 {
		hdrBytes = data[:end]
		bodyBytes = data[end+sepLen:]
	} else {
		hdrBytes = data
	}
	if len(hdrBytes) > maxSIPHeaderScan {
		hdrBytes = hdrBytes[:maxSIPHeaderScan]
	}

	lines := strings.Split(strings.ReplaceAll(string(hdrBytes), "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return SIPRecord{}, false
	}
	startLine := strings.TrimSpace(lines[0])
	var rec SIPRecord

	if strings.HasPrefix(startLine, "SIP/2.") {
		parts := strings.SplitN(startLine, " ", 3)
		if len(parts) < 2 || len(parts[1]) != 3 {
			return SIPRecord{}, false
		}
		code, err := strconv.Atoi(parts[1])
		if err != nil || code < 100 || code > 699 {
			return SIPRecord{}, false
		}
		rec.IsResponse = true
		rec.StatusCode = code
		if len(parts) == 3 {
			rec.Reason = sanitizeSIPString(parts[2], maxSIPFieldLen)
		}
	} else {
		parts := strings.SplitN(startLine, " ", 3)
		if len(parts) != 3 {
			return SIPRecord{}, false
		}
		method := parts[0]
		uri := parts[1]
		ver := strings.TrimSpace(parts[2])
		if !sipMethods[method] || !strings.HasPrefix(ver, "SIP/2.") {
			return SIPRecord{}, false
		}
		rec.Method = method
		rec.RequestURI = sanitizeSIPString(uri, maxSIPFieldLen)
	}

	var contentType, serverHdr string
	for _, line := range lines[1:] {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch name {
		case "from", "f":
			if rec.From == "" {
				rec.From = sanitizeSIPString(val, maxSIPFieldLen)
			}
		case "to", "t":
			if rec.To == "" {
				rec.To = sanitizeSIPString(val, maxSIPFieldLen)
			}
		case "call-id", "i":
			if rec.CallID == "" {
				rec.CallID = sanitizeSIPString(val, maxSIPFieldLen)
			}
		case "user-agent":
			if rec.UserAgent == "" {
				rec.UserAgent = sanitizeSIPString(val, maxSIPFieldLen)
			}
		case "server":
			if serverHdr == "" {
				serverHdr = sanitizeSIPString(val, maxSIPFieldLen)
			}
		case "cseq":
			if rec.CSeq == "" {
				rec.CSeq = sanitizeSIPString(val, maxSIPFieldLen)
			}
		case "authorization", "proxy-authorization":
			if rec.AuthUser == "" {
				if u := extractSIPDigestUsername(val); u != "" {
					rec.AuthUser = sanitizeSIPString(u, maxSIPFieldLen)
				}
			}
		case "content-type", "c":
			if contentType == "" {
				contentType = strings.ToLower(val)
			}
		}
	}
	if rec.UserAgent == "" && serverHdr != "" {
		rec.UserAgent = serverHdr
	}

	if len(bodyBytes) > 0 && (strings.Contains(contentType, "application/sdp") || bytes.HasPrefix(bytes.TrimLeft(bodyBytes, "\r\n"), []byte("v=0"))) {
		rec.SDPMediaIP, rec.SDPMediaPort = parseSDPMedia(bodyBytes)
	}
	return rec, true
}

// extractSIPDigestUsername extracts ONLY the username parameter from a SIP
// Authorization or Proxy-Authorization Digest header. Digest response hashes,
// nonces, and passwords are never extracted or retained.
func extractSIPDigestUsername(val string) string {
	val = strings.TrimSpace(val)
	sep := strings.IndexAny(val, " \t")
	if sep <= 0 {
		return ""
	}
	if !strings.EqualFold(val[:sep], "Digest") {
		return ""
	}
	s := strings.TrimSpace(val[sep+1:])
	for len(s) > 0 {
		s = strings.TrimLeft(s, " \t,")
		if len(s) == 0 {
			break
		}
		eq := strings.IndexByte(s, '=')
		if eq <= 0 {
			break
		}
		key := strings.ToLower(strings.TrimSpace(s[:eq]))
		s = strings.TrimLeft(s[eq+1:], " \t")
		var v string
		if len(s) > 0 && s[0] == '"' {
			var b strings.Builder
			i := 1
			for i < len(s) {
				if s[i] == '\\' && i+1 < len(s) {
					b.WriteByte(s[i+1])
					i += 2
					continue
				}
				if s[i] == '"' {
					i++
					break
				}
				b.WriteByte(s[i])
				i++
			}
			v = b.String()
			s = s[i:]
			if comma := strings.IndexByte(s, ','); comma >= 0 {
				s = s[comma+1:]
			} else {
				s = ""
			}
		} else {
			if comma := strings.IndexByte(s, ','); comma >= 0 {
				v = strings.TrimSpace(s[:comma])
				s = s[comma+1:]
			} else {
				v = strings.TrimSpace(s)
				s = ""
			}
		}
		if key == "username" {
			return v
		}
	}
	return ""
}

// parseSDPMedia extracts the media connection IP (c=IN IP4/IP6 <ip>) and
// audio (or fallback video) media port (m=audio <port> ...) from an SDP body.
func parseSDPMedia(body []byte) (mediaIP string, mediaPort uint16) {
	if len(body) > maxSIPSDPScan {
		body = body[:maxSIPSDPScan]
	}
	var fallbackPort uint16
	lines := strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n")
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if len(line) < 4 || line[1] != '=' {
			continue
		}
		switch line[0] {
		case 'c':
			// c=IN IP4 <ip>[/<ttl>[/<count>]] or c=IN IP6 <ip>
			if mediaIP == "" {
				fields := strings.Fields(line[2:])
				if len(fields) >= 3 && strings.EqualFold(fields[0], "IN") &&
					(strings.EqualFold(fields[1], "IP4") || strings.EqualFold(fields[1], "IP6")) {
					addrStr := fields[2]
					if slash := strings.IndexByte(addrStr, '/'); slash >= 0 {
						addrStr = addrStr[:slash]
					}
					if addr, err := netip.ParseAddr(addrStr); err == nil {
						mediaIP = addr.String()
					}
				}
			}
		case 'm':
			// m=audio <port>[/<numports>] RTP/AVP ...
			fields := strings.Fields(line[2:])
			if len(fields) >= 2 {
				portStr := fields[1]
				if slash := strings.IndexByte(portStr, '/'); slash >= 0 {
					portStr = portStr[:slash]
				}
				p, err := strconv.Atoi(portStr)
				if err == nil && p > 0 && p <= 65535 {
					if strings.EqualFold(fields[0], "audio") && mediaPort == 0 {
						mediaPort = uint16(p)
					} else if fallbackPort == 0 {
						fallbackPort = uint16(p)
					}
				}
			}
		}
	}
	if mediaPort == 0 {
		mediaPort = fallbackPort
	}
	return mediaIP, mediaPort
}

func sanitizeSIPString(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(s), maxLen))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			if c == '\t' {
				b.WriteByte(' ')
			}
			continue
		}
		b.WriteByte(c)
		if b.Len() >= maxLen {
			break
		}
	}
	return strings.TrimSpace(clipBounded(b.String(), maxLen))
}
