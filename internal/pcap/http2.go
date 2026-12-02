package pcap

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
	"time"
)

const (
	defaultMaxHTTP2 = 20_000
	maxHTTP2Buf     = 128 << 10
)

var http2ClientPreface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

// HTTP2Record summarizes one HTTP/2 request/response stream observed either in
// cleartext (h2c) or inside SSLKEYLOGFILE-decrypted TLS 1.3 traffic.
type HTTP2Record struct {
	Time       time.Time
	Client     netip.Addr
	Server     netip.Addr
	ClientPort uint16
	ServerPort uint16
	StreamID   uint32
	Method     string
	Scheme     string
	Authority  string
	Path       string
	UserAgent  string
	Status     string
	DataBytes  uint64
	Decrypted  bool
}

// hpackStatic maps RFC 7541 Appendix A static table indices we need for forensic
// HTTP/2 reconstruction (1-indexed).
var hpackStatic = map[int][2]string{
	1:  {":authority", ""},
	2:  {":method", "GET"},
	3:  {":method", "POST"},
	4:  {":path", "/"},
	5:  {":path", "/index.html"},
	6:  {":scheme", "http"},
	7:  {":scheme", "https"},
	8:  {":status", "200"},
	9:  {":status", "204"},
	10: {":status", "206"},
	11: {":status", "304"},
	12: {":status", "400"},
	13: {":status", "404"},
	14: {":status", "500"},
	31: {"content-type", ""},
	58: {"user-agent", ""},
}

// inspectHTTP2 checks cleartext TCP client payloads for the HTTP/2 connection
// preface ("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") and accumulates frames for
// dissection.
func (a *analyzer) inspectHTTP2(f *flow, toServer bool, t time.Time, payload []byte) {
	if !f.isHTTP2 {
		if toServer && bytes.HasPrefix(payload, http2ClientPreface) {
			f.isHTTP2 = true
			if f.conv != nil && f.conv.Application == "" {
				f.conv.Application = "http2"
			}
		} else {
			return
		}
	}
	if toServer && len(f.h2ClientBuf) < maxHTTP2Buf {
		rem := maxHTTP2Buf - len(f.h2ClientBuf)
		if len(payload) > rem {
			payload = payload[:rem]
		}
		f.h2ClientBuf = append(f.h2ClientBuf, payload...)
	} else if !toServer && len(f.h2ServerBuf) < maxHTTP2Buf {
		rem := maxHTTP2Buf - len(f.h2ServerBuf)
		if len(payload) > rem {
			payload = payload[:rem]
		}
		f.h2ServerBuf = append(f.h2ServerBuf, payload...)
	}
}

func (a *analyzer) flushHTTP2(f *flow) {
	if !f.isHTTP2 || len(f.h2ClientBuf) == 0 {
		return
	}
	a.parseHTTP2Buffers(f, f.h2ClientBuf, f.h2ServerBuf, false)
}

// parseHTTP2Buffers decodes HTTP/2 HEADERS and DATA frames from client/server
// plaintext buffers (either cleartext h2c or decrypted TLS 1.3).
func (a *analyzer) parseHTTP2Buffers(f *flow, cPlain, sPlain []byte, decrypted bool) {
	if !bytes.HasPrefix(cPlain, http2ClientPreface) {
		return
	}
	if f.conv != nil && (f.conv.Application == "" || f.conv.Application == "tls") {
		f.conv.Application = "http2"
	}

	streams := map[uint32]*HTTP2Record{}
	var order []uint32
	getStream := func(sid uint32) *HTTP2Record {
		r := streams[sid]
		if r == nil {
			r = &HTTP2Record{
				Time:       f.first,
				Client:     f.client.ip,
				Server:     f.server.ip,
				ClientPort: f.client.port,
				ServerPort: f.server.port,
				StreamID:   sid,
				Decrypted:  decrypted,
			}
			streams[sid] = r
			order = append(order, sid)
		}
		return r
	}

	parseFrames := func(buf []byte, isClient bool) {
		pos := 0
		if isClient && bytes.HasPrefix(buf, http2ClientPreface) {
			pos = len(http2ClientPreface)
		}
		for pos+9 <= len(buf) {
			length := int(buf[pos])<<16 | int(buf[pos+1])<<8 | int(buf[pos+2])
			ftype := buf[pos+3]
			flags := buf[pos+4]
			sid := binary.BigEndian.Uint32(buf[pos+5:pos+9]) & 0x7FFFFFFF
			pos += 9
			if length < 0 || pos+length > len(buf) {
				break
			}
			frame := buf[pos : pos+length]
			pos += length
			if sid == 0 {
				continue
			}

			switch ftype {
			case 0x0: // DATA
				rec := getStream(sid)
				rec.DataBytes += uint64(len(frame))
			case 0x1: // HEADERS
				rec := getStream(sid)
				hdrBlock := frame
				padLen := 0
				if flags&0x08 != 0 && len(hdrBlock) > 0 { // PADDED
					padLen = int(hdrBlock[0])
					hdrBlock = hdrBlock[1:]
				}
				if flags&0x20 != 0 && len(hdrBlock) >= 5 { // PRIORITY
					hdrBlock = hdrBlock[5:]
				}
				if padLen > 0 && padLen <= len(hdrBlock) {
					hdrBlock = hdrBlock[:len(hdrBlock)-padLen]
				}
				for _, kv := range decodeHPACKLite(hdrBlock) {
					switch strings.ToLower(kv[0]) {
					case ":method":
						if rec.Method == "" {
							rec.Method = kv[1]
						}
					case ":scheme":
						if rec.Scheme == "" {
							rec.Scheme = kv[1]
						}
					case ":authority":
						if rec.Authority == "" {
							rec.Authority = kv[1]
						}
					case ":path":
						if rec.Path == "" {
							rec.Path = kv[1]
						}
					case "user-agent":
						if rec.UserAgent == "" {
							rec.UserAgent = kv[1]
						}
					case ":status":
						if rec.Status == "" {
							rec.Status = kv[1]
						}
					}
				}
			}
		}
	}

	parseFrames(cPlain, true)
	if len(sPlain) > 0 {
		parseFrames(sPlain, false)
	}

	maxH2 := a.lim.MaxHTTP2
	if maxH2 <= 0 {
		maxH2 = defaultMaxHTTP2
	}
	for _, sid := range order {
		if len(a.an.HTTP2) >= maxH2 {
			a.note("HTTP/2 stream limit reached: further streams are not recorded")
			break
		}
		rec := streams[sid]
		if rec.Method == "" && rec.Path == "" && rec.Authority == "" && rec.DataBytes == 0 {
			continue
		}
		a.an.HTTP2 = append(a.an.HTTP2, *rec)
		// Also check for DNS-over-HTTPS over HTTP/2!
		if strings.Contains(strings.ToLower(rec.Path), "/dns-query") || isKnownDoHHost(rec.Authority) {
			a.recordTunnel(TunnelRecord{
				Time:       rec.Time,
				Proto:      ProtoTCP,
				Client:     rec.Client,
				Server:     rec.Server,
				ClientPort: rec.ClientPort,
				ServerPort: rec.ServerPort,
				Protocol:   "doh",
				Target:     rec.Authority + rec.Path,
				Detail:     "DNS-over-HTTPS observed on HTTP/2 stream",
			})
		}
	}
}

// decodeHPACKLite decodes RFC 7541 indexed headers and uncompressed literal
// header fields (without needing external dependencies).
func decodeHPACKLite(b []byte) [][2]string {
	var out [][2]string
	i := 0
	readInt := func(prefixBits uint) (int, bool) {
		if i >= len(b) {
			return 0, false
		}
		mask := byte((1 << prefixBits) - 1)
		val := int(b[i] & mask)
		i++
		if val < int(mask) {
			return val, true
		}
		var m uint
		for i < len(b) {
			c := b[i]
			i++
			val += int(c&0x7F) << m
			m += 7
			if c&0x80 == 0 {
				return val, true
			}
			if m > 28 {
				return 0, false
			}
		}
		return 0, false
	}
	readStr := func() (string, bool) {
		if i >= len(b) {
			return "", false
		}
		huff := b[i]&0x80 != 0
		slen, ok := readInt(7)
		if !ok || slen < 0 || i+slen > len(b) {
			return "", false
		}
		raw := b[i : i+slen]
		i += slen
		if huff {
			// Skip Huffman-encoded value cleanly rather than emitting garbled bytes.
			return "", true
		}
		return string(raw), true
	}

	for i < len(b) && len(out) < 64 {
		first := b[i]
		switch {
		case first&0x80 != 0: // Indexed Header Field (RFC 7541 §6.1)
			idx, ok := readInt(7)
			if !ok {
				return out
			}
			if kv, found := hpackStatic[idx]; found && kv[1] != "" {
				out = append(out, kv)
			}
		case first&0x40 != 0: // Literal Header with Incremental Indexing (§6.2.1)
			idx, ok := readInt(6)
			if !ok {
				return out
			}
			var name string
			if idx == 0 {
				name, ok = readStr()
				if !ok {
					return out
				}
			} else if kv, found := hpackStatic[idx]; found {
				name = kv[0]
			}
			val, ok := readStr()
			if !ok {
				return out
			}
			if name != "" && val != "" {
				out = append(out, [2]string{name, val})
			}
		case first&0x20 != 0: // Dynamic Table Size Update (§6.3)
			if _, ok := readInt(5); !ok {
				return out
			}
		default: // Literal Header without Indexing / Never Indexed (§6.2.2/6.2.3)
			idx, ok := readInt(4)
			if !ok {
				return out
			}
			var name string
			if idx == 0 {
				name, ok = readStr()
				if !ok {
					return out
				}
			} else if kv, found := hpackStatic[idx]; found {
				name = kv[0]
			}
			val, ok := readStr()
			if !ok {
				return out
			}
			if name != "" && val != "" {
				out = append(out, [2]string{name, val})
			}
		}
	}
	return out
}
