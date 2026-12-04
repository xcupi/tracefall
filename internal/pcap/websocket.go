package pcap

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	defaultMaxWebSockets    = 512
	maxWSFramePayload       = 16 << 20 // 16 MiB per-frame hard cap
	maxWSFramesPerDir       = 10_000   // max frames parsed per direction
	maxWSEntropySampleBytes = 64 << 10 // 64 KiB unmasked payload histogram cap per direction
	maxWSFrameInspectBytes  = 4096     // bounded per-frame sample for text classification & preview
	maxWSPreviewBytes       = 256      // bounded sanitized preview of first non-empty data frame
)

const (
	wsOpCont   byte = 0x0
	wsOpText   byte = 0x1
	wsOpBinary byte = 0x2
	wsOpClose  byte = 0x8
	wsOpPing   byte = 0x9
	wsOpPong   byte = 0xA
)

// WebSocketSession summarizes one RFC 6455 WebSocket session upgraded from an
// HTTP/1.1 101 Switching Protocols handshake.
type WebSocketSession struct {
	SrcIP           netip.Addr
	SrcPort         uint16
	DstIP           netip.Addr
	DstPort         uint16
	FirstTS         time.Time
	LastTS          time.Time
	Host            string
	URI             string
	Origin          string
	UserAgent       string
	SecWebSocketKey string

	FramesC2S        uint64
	FramesS2C        uint64
	BytesC2S         uint64
	BytesS2C         uint64
	TextFrames       uint64
	BinaryFrames     uint64
	ControlFrames    uint64
	EntropyC2S       float64
	EntropyS2C       float64
	Base64FrameCount uint64
	JSONFrameCount   uint64
	FirstC2SPreview  string
	FirstS2CPreview  string
}

type wsParseState int

const (
	wsReadHeader wsParseState = iota
	wsReadPayload
)

type wsDirParser struct {
	state         wsParseState
	hdrBuf        []byte
	curOp         byte
	curFin        bool
	curMasked     bool
	maskKey       [4]byte
	payloadLen    uint64
	remaining     uint64
	payloadOffset uint64

	frameSample   []byte
	b64AllValid   bool // tracks whether bytes beyond frameSample remain base64-alphabet/whitespace

	frames       uint64
	bytes        uint64
	textFrames   uint64
	binaryFrames uint64
	ctrlFrames   uint64
	b64Frames    uint64
	jsonFrames   uint64
	firstPreview string

	hist         [256]uint64
	entropyBytes uint64
	aborted      bool
}

type wsSessionState struct {
	srcIP           netip.Addr
	srcPort         uint16
	dstIP           netip.Addr
	dstPort         uint16
	firstTS         time.Time
	lastTS          time.Time
	host            string
	uri             string
	origin          string
	userAgent       string
	secWebSocketKey string

	c2s wsDirParser
	s2c wsDirParser
}

func isWebSocketUpgrade(resp, req *msg) bool {
	if resp != nil && strings.Contains(strings.ToLower(resp.upgrade), "websocket") {
		return true
	}
	if req != nil && strings.Contains(strings.ToLower(req.upgrade), "websocket") {
		return true
	}
	return false
}

func (a *analyzer) startWebSocket(f *flow, resp, req *msg, ts time.Time) {
	s := &wsSessionState{
		srcIP:   f.client.ip,
		srcPort: f.client.port,
		dstIP:   f.server.ip,
		dstPort: f.server.port,
		firstTS: ts,
		lastTS:  ts,
	}
	if req != nil {
		s.host = req.host
		s.uri = req.uri
		s.origin = req.origin
		s.userAgent = req.ua
		s.secWebSocketKey = req.secWebSocketKey
	}
	if resp != nil {
		if s.origin == "" {
			s.origin = resp.origin
		}
	}
	f.ws = s
	if f.resp != nil {
		f.resp.state = stWebSocket
		f.resp.cur = nil
	}
	if f.req != nil {
		pending := f.req.hdr
		pendingTS := f.req.hdrStart
		f.req.hdr = nil
		f.req.cur = nil
		f.req.state = stWebSocket
		if len(pending) > 0 {
			if pendingTS.IsZero() {
				pendingTS = ts
			}
			if !s.feed(true, pendingTS, pending) {
				f.req.state = stDead
			}
		}
	}
}

func (a *analyzer) flushWebSocket(f *flow) {
	if f.ws == nil {
		return
	}
	s := f.ws
	f.ws = nil
	maxWS := a.lim.MaxWebSockets
	if maxWS <= 0 {
		maxWS = defaultMaxWebSockets
	}
	if len(a.an.WebSockets) >= maxWS {
		a.note("WebSocket session limit reached: further sessions are not recorded")
		return
	}
	a.an.WebSockets = append(a.an.WebSockets, s.finalize())
}

func (s *wsSessionState) finalize() WebSocketSession {
	return WebSocketSession{
		SrcIP:            s.srcIP,
		SrcPort:          s.srcPort,
		DstIP:            s.dstIP,
		DstPort:          s.dstPort,
		FirstTS:          s.firstTS,
		LastTS:           s.lastTS,
		Host:             s.host,
		URI:              s.uri,
		Origin:           s.origin,
		UserAgent:        s.userAgent,
		SecWebSocketKey:  s.secWebSocketKey,
		FramesC2S:        s.c2s.frames,
		FramesS2C:        s.s2c.frames,
		BytesC2S:         s.c2s.bytes,
		BytesS2C:         s.s2c.bytes,
		TextFrames:       s.c2s.textFrames + s.s2c.textFrames,
		BinaryFrames:     s.c2s.binaryFrames + s.s2c.binaryFrames,
		ControlFrames:    s.c2s.ctrlFrames + s.s2c.ctrlFrames,
		EntropyC2S:       ShannonEntropyHistogram(s.c2s.hist, s.c2s.entropyBytes),
		EntropyS2C:       ShannonEntropyHistogram(s.s2c.hist, s.s2c.entropyBytes),
		Base64FrameCount: s.c2s.b64Frames + s.s2c.b64Frames,
		JSONFrameCount:   s.c2s.jsonFrames + s.s2c.jsonFrames,
		FirstC2SPreview:  s.c2s.firstPreview,
		FirstS2CPreview:  s.s2c.firstPreview,
	}
}

func (s *wsSessionState) feed(toServer bool, t time.Time, chunk []byte) bool {
	if len(chunk) == 0 {
		return true
	}
	if !t.IsZero() {
		if s.firstTS.IsZero() || t.Before(s.firstTS) {
			s.firstTS = t
		}
		if t.After(s.lastTS) {
			s.lastTS = t
		}
	}
	if toServer {
		return s.c2s.feed(chunk)
	}
	return s.s2c.feed(chunk)
}

func wsHeaderLen(b1 byte) int {
	n := 2
	switch b1 & 0x7F {
	case 126:
		n += 2
	case 127:
		n += 8
	}
	if b1&0x80 != 0 {
		n += 4
	}
	return n
}

func isValidWSOpcode(op byte) bool {
	switch op {
	case wsOpCont, wsOpText, wsOpBinary, wsOpClose, wsOpPing, wsOpPong:
		return true
	}
	return false
}

func (d *wsDirParser) feed(chunk []byte) bool {
	if d.aborted {
		return false
	}
	for len(chunk) > 0 {
		switch d.state {
		case wsReadHeader:
			if d.frames >= maxWSFramesPerDir {
				d.aborted = true
				return false
			}
			if len(d.hdrBuf) < 2 {
				take := min(len(chunk), 2-len(d.hdrBuf))
				d.hdrBuf = append(d.hdrBuf, chunk[:take]...)
				chunk = chunk[take:]
				if len(d.hdrBuf) < 2 {
					return true
				}
			}
			need := wsHeaderLen(d.hdrBuf[1])
			if len(d.hdrBuf) < need {
				take := min(len(chunk), need-len(d.hdrBuf))
				d.hdrBuf = append(d.hdrBuf, chunk[:take]...)
				chunk = chunk[take:]
				if len(d.hdrBuf) < need {
					return true
				}
			}
			if !d.parseHeader() {
				d.aborted = true
				return false
			}
			d.hdrBuf = d.hdrBuf[:0]
			if d.payloadLen == 0 {
				d.finishFrame()
				continue
			}
			d.state = wsReadPayload
		case wsReadPayload:
			n := uint64(len(chunk))
			if n > d.remaining {
				n = d.remaining
			}
			d.consumePayload(chunk[:n])
			chunk = chunk[n:]
			d.remaining -= n
			if d.remaining == 0 {
				d.finishFrame()
				d.state = wsReadHeader
			}
		}
	}
	return true
}

func (d *wsDirParser) parseHeader() bool {
	b0, b1 := d.hdrBuf[0], d.hdrBuf[1]
	// Reject malformed reserved bits (RSV1..RSV3 must be 0 per RFC 6455 without extensions).
	if b0&0x70 != 0 {
		return false
	}
	fin := (b0 & 0x80) != 0
	op := b0 & 0x0F
	if !isValidWSOpcode(op) {
		return false
	}
	masked := (b1 & 0x80) != 0
	len7 := b1 & 0x7F
	pos := 2
	var plen uint64
	switch len7 {
	case 126:
		plen = uint64(binary.BigEndian.Uint16(d.hdrBuf[2:4]))
		pos = 4
	case 127:
		plen = binary.BigEndian.Uint64(d.hdrBuf[2:10])
		pos = 10
		if plen&(1<<63) != 0 {
			return false
		}
	default:
		plen = uint64(len7)
	}
	if plen > maxWSFramePayload {
		return false
	}
	// RFC 6455 Section 5.5: control frames MUST NOT be fragmented and MUST have length <= 125.
	if op >= 0x8 && (!fin || plen > 125) {
		return false
	}
	if masked {
		copy(d.maskKey[:], d.hdrBuf[pos:pos+4])
	} else {
		d.maskKey = [4]byte{}
	}
	d.curFin = fin
	d.curOp = op
	d.curMasked = masked
	d.payloadLen = plen
	d.remaining = plen
	d.payloadOffset = 0
	d.frameSample = d.frameSample[:0]
	d.b64AllValid = true
	return true
}

func (d *wsDirParser) consumePayload(p []byte) {
	var buf [1024]byte
	for len(p) > 0 {
		n := min(len(p), len(buf))
		if d.curMasked {
			base := d.payloadOffset
			for i := 0; i < n; i++ {
				buf[i] = p[i] ^ d.maskKey[(base+uint64(i))&3]
			}
		} else {
			copy(buf[:n], p[:n])
		}
		unmasked := buf[:n]
		d.bytes += uint64(n)
		d.payloadOffset += uint64(n)

		if d.entropyBytes < maxWSEntropySampleBytes {
			take := int(min(uint64(n), maxWSEntropySampleBytes-d.entropyBytes))
			for i := 0; i < take; i++ {
				d.hist[unmasked[i]]++
			}
			d.entropyBytes += uint64(take)
		}

		if len(d.frameSample) < maxWSFrameInspectBytes {
			take := min(n, maxWSFrameInspectBytes-len(d.frameSample))
			d.frameSample = append(d.frameSample, unmasked[:take]...)
			if d.curOp == wsOpText && take < n && d.b64AllValid {
				d.b64AllValid = allBase64OrSpace(unmasked[take:])
			}
		} else if d.curOp == wsOpText && d.b64AllValid {
			d.b64AllValid = allBase64OrSpace(unmasked)
		}

		p = p[n:]
	}
}

func (d *wsDirParser) finishFrame() {
	d.frames++
	switch d.curOp {
	case wsOpText:
		d.textFrames++
		if d.payloadLen > 0 {
			trimmed := bytes.TrimSpace(d.frameSample)
			if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
				d.jsonFrames++
			} else if d.b64AllValid && looksLikeBase64(d.frameSample) {
				d.b64Frames++
			}
		}
	case wsOpBinary:
		d.binaryFrames++
	case wsOpClose, wsOpPing, wsOpPong:
		d.ctrlFrames++
	}
	if d.firstPreview == "" && d.payloadLen > 0 && (d.curOp == wsOpText || d.curOp == wsOpBinary || d.curOp == wsOpCont) {
		d.firstPreview = sanitizeWSPreview(d.curOp, d.frameSample, maxWSPreviewBytes)
	}
	d.frameSample = d.frameSample[:0]
}

func isBase64Byte(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '+' || c == '/' || c == '-' || c == '_' || c == '='
}

func allBase64OrSpace(b []byte) bool {
	for _, c := range b {
		if isBase64Byte(c) || c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			continue
		}
		return false
	}
	return true
}

// looksLikeBase64 reports whether b (after trimming surrounding whitespace) looks
// like a Base64 or URL-safe Base64 token of at least 24 characters.
func looksLikeBase64(b []byte) bool {
	s := bytes.TrimSpace(b)
	if len(s) < 24 {
		return false
	}
	var hasUpper, hasLower, hasDigit, hasStdSym, hasURLSym bool
	padCount := 0
	for i, c := range s {
		switch {
		case c >= 'A' && c <= 'Z':
			if padCount > 0 {
				return false
			}
			hasUpper = true
		case c >= 'a' && c <= 'z':
			if padCount > 0 {
				return false
			}
			hasLower = true
		case c >= '0' && c <= '9':
			if padCount > 0 {
				return false
			}
			hasDigit = true
		case c == '+' || c == '/':
			if padCount > 0 {
				return false
			}
			hasStdSym = true
		case c == '-' || c == '_':
			if padCount > 0 {
				return false
			}
			hasURLSym = true
		case c == '=':
			padCount++
			if padCount > 2 || i < len(s)-2 {
				return false
			}
		default:
			return false
		}
	}
	// Do not mix standard (+,/) and URL-safe (-,_) alphabets in one token.
	if hasStdSym && hasURLSym {
		return false
	}
	// Valid Base64 length rules: padded must be multiple of 4; unpadded cannot have len%4 == 1.
	if padCount > 0 {
		if len(s)%4 != 0 {
			return false
		}
	} else if len(s)%4 == 1 {
		return false
	}
	classes := 0
	if hasUpper {
		classes++
	}
	if hasLower {
		classes++
	}
	if hasDigit {
		classes++
	}
	if classes < 2 {
		return false
	}
	// Reject lowercase-only URL paths (/a/b/c/123) or snake/kebab identifiers without uppercase/padding.
	if !hasUpper && padCount == 0 && (hasStdSym || hasURLSym) {
		return false
	}
	return true
}

// sanitizeWSPreview produces a bounded, printable/hex-safe preview of a
// WebSocket data frame payload (at most maxBytes bytes).
func sanitizeWSPreview(opcode byte, b []byte, maxBytes int) string {
	if len(b) == 0 || maxBytes <= 0 {
		return ""
	}
	sample := b
	if len(sample) > maxBytes {
		sample = sample[:maxBytes]
	}
	if opcode == wsOpBinary && !isMostlyPrintableUTF8(sample) {
		rawLen := (maxBytes - 4) / 2
		if rawLen <= 0 {
			return ""
		}
		if len(sample) > rawLen {
			sample = sample[:rawLen]
		}
		return "hex:" + hex.EncodeToString(sample)
	}
	if !isMostlyPrintableUTF8(sample) {
		rawLen := (maxBytes - 4) / 2
		if rawLen <= 0 {
			return ""
		}
		if len(sample) > rawLen {
			sample = sample[:rawLen]
		}
		return "hex:" + hex.EncodeToString(sample)
	}
	var out strings.Builder
	out.Grow(len(sample))
	rem := sample
	for len(rem) > 0 && out.Len() < maxBytes {
		r, sz := utf8.DecodeRune(rem)
		if r == utf8.RuneError && sz == 1 {
			if len(rem) < utf8.UTFMax && !utf8.FullRune(rem) {
				break
			}
			out.WriteByte('.')
			rem = rem[1:]
			continue
		}
		var w rune
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			w = ' '
		case r < 0x20 || r == 0x7f || !unicode.IsPrint(r):
			w = '.'
		default:
			w = r
		}
		rLen := utf8.RuneLen(w)
		if rLen < 0 || out.Len()+rLen > maxBytes {
			break
		}
		out.WriteRune(w)
		rem = rem[sz:]
	}
	return strings.TrimSpace(out.String())
}

func isMostlyPrintableUTF8(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	total, printable := 0, 0
	rem := b
	for len(rem) > 0 {
		r, sz := utf8.DecodeRune(rem)
		if r == utf8.RuneError && sz == 1 {
			if len(rem) < utf8.UTFMax && !utf8.FullRune(rem) {
				break
			}
			total++
			rem = rem[1:]
			continue
		}
		total++
		if r == '\t' || r == '\r' || r == '\n' || (r >= 0x20 && r != 0x7f && unicode.IsPrint(r)) {
			printable++
		}
		rem = rem[sz:]
	}
	if total == 0 {
		return false
	}
	return printable*10 >= total*7
}
