package pcap

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	defaultMaxHTTP2       = 20_000
	maxHTTP2Buf           = 512 << 10
	maxHTTP2StreamDataCap = 64 << 10
	maxHTTP2TotalDataCap  = 512 << 10
	maxHTTP2ReqPreview    = 1024
	maxHTTP2RespPreview   = 2048
)

var http2ClientPreface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

// HTTP2Record summarizes one HTTP/2 request/response stream observed either in
// cleartext (h2c) or inside SSLKEYLOGFILE-decrypted TLS 1.3 traffic.
type HTTP2Record struct {
	Time               time.Time
	Client             netip.Addr
	Server             netip.Addr
	ClientPort         uint16
	ServerPort         uint16
	StreamID           uint32
	Method             string
	Scheme             string
	Authority          string
	Path               string
	UserAgent          string
	ServerHeader       string
	Status             string
	ContentType        string
	ContentEncoding    string
	RangeHeader        string
	ContentRange       string
	DataBytes          uint64
	RequestBytes       uint64
	ResponseBytes      uint64
	RequestBodyPreview string
	ResponsePreview    string
	DisclosurePreview  string
	NullByteCount      int
	Decrypted          bool
	Reset              bool
	ResetErrorCode     uint32
	ResetErrorName     string
}

// http2ErrorName returns the RFC 7540 §7 error code name.
func http2ErrorName(code uint32) string {
	switch code {
	case 0x0:
		return "NO_ERROR"
	case 0x1:
		return "PROTOCOL_ERROR"
	case 0x2:
		return "INTERNAL_ERROR"
	case 0x3:
		return "FLOW_CONTROL_ERROR"
	case 0x4:
		return "SETTINGS_TIMEOUT"
	case 0x5:
		return "STREAM_CLOSED"
	case 0x6:
		return "FRAME_SIZE_ERROR"
	case 0x7:
		return "REFUSED_STREAM"
	case 0x8:
		return "CANCEL"
	case 0x9:
		return "COMPRESSION_ERROR"
	case 0xa:
		return "CONNECT_ERROR"
	case 0xb:
		return "ENHANCE_YOUR_CALM"
	case 0xc:
		return "INADEQUATE_SECURITY"
	case 0xd:
		return "HTTP_1_1_REQUIRED"
	default:
		return "UNKNOWN"
	}
}

// hpackStatic is the complete RFC 7541 Appendix A static table (1-indexed).
var hpackStatic = [62][2]string{
	0:  {"", ""},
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
	15: {"accept-charset", ""},
	16: {"accept-encoding", "gzip, deflate"},
	17: {"accept-language", ""},
	18: {"accept-ranges", ""},
	19: {"accept", ""},
	20: {"access-control-allow-origin", ""},
	21: {"age", ""},
	22: {"allow", ""},
	23: {"authorization", ""},
	24: {"cache-control", ""},
	25: {"content-disposition", ""},
	26: {"content-encoding", ""},
	27: {"content-language", ""},
	28: {"content-length", ""},
	29: {"content-location", ""},
	30: {"content-range", ""},
	31: {"content-type", ""},
	32: {"cookie", ""},
	33: {"date", ""},
	34: {"etag", ""},
	35: {"expect", ""},
	36: {"expires", ""},
	37: {"from", ""},
	38: {"host", ""},
	39: {"if-match", ""},
	40: {"if-modified-since", ""},
	41: {"if-none-match", ""},
	42: {"if-range", ""},
	43: {"if-unmodified-since", ""},
	44: {"last-modified", ""},
	45: {"link", ""},
	46: {"location", ""},
	47: {"max-forwards", ""},
	48: {"proxy-authenticate", ""},
	49: {"proxy-authorization", ""},
	50: {"range", ""},
	51: {"referer", ""},
	52: {"refresh", ""},
	53: {"retry-after", ""},
	54: {"server", ""},
	55: {"set-cookie", ""},
	56: {"strict-transport-security", ""},
	57: {"transfer-encoding", ""},
	58: {"user-agent", ""},
	59: {"vary", ""},
	60: {"via", ""},
	61: {"www-authenticate", ""},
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

// parseHTTP2Buffers decodes HTTP/2 HEADERS, DATA, and RST_STREAM frames from
// client/server plaintext buffers (either cleartext h2c or decrypted TLS 1.3).
func (a *analyzer) parseHTTP2Buffers(f *flow, cPlain, sPlain []byte, decrypted bool) {
	if !bytes.HasPrefix(cPlain, http2ClientPreface) {
		return
	}
	if f.conv != nil && (f.conv.Application == "" || f.conv.Application == "tls") {
		f.conv.Application = "http2"
	}

	streams := map[uint32]*HTTP2Record{}
	reqBufs := map[uint32][]byte{}
	respBufs := map[uint32][]byte{}
	totalBuffered := 0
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
		dec := newHPACKDecoder(4096)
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
				data := frame
				if flags&0x08 != 0 && len(data) > 0 { // PADDED
					padLen := int(data[0])
					data = data[1:]
					if padLen > 0 && padLen <= len(data) {
						data = data[:len(data)-padLen]
					} else if padLen > len(data) {
						data = nil
					}
				}
				rec.DataBytes += uint64(len(data))
				if isClient {
					rec.RequestBytes += uint64(len(data))
					if len(data) > 0 && totalBuffered < maxHTTP2TotalDataCap && len(reqBufs[sid]) < maxHTTP2StreamDataCap {
						rem := min(maxHTTP2StreamDataCap-len(reqBufs[sid]), maxHTTP2TotalDataCap-totalBuffered)
						chunk := data
						if len(chunk) > rem {
							chunk = chunk[:rem]
						}
						reqBufs[sid] = append(reqBufs[sid], chunk...)
						totalBuffered += len(chunk)
					}
				} else {
					rec.ResponseBytes += uint64(len(data))
					if len(data) > 0 && totalBuffered < maxHTTP2TotalDataCap && len(respBufs[sid]) < maxHTTP2StreamDataCap {
						rem := min(maxHTTP2StreamDataCap-len(respBufs[sid]), maxHTTP2TotalDataCap-totalBuffered)
						chunk := data
						if len(chunk) > rem {
							chunk = chunk[:rem]
						}
						respBufs[sid] = append(respBufs[sid], chunk...)
						totalBuffered += len(chunk)
					}
				}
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
				for _, kv := range dec.decode(hdrBlock) {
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
					case "server":
						if rec.ServerHeader == "" {
							rec.ServerHeader = kv[1]
						}
					case ":status":
						if rec.Status == "" {
							rec.Status = kv[1]
						}
					case "content-type":
						if !isClient && rec.ContentType == "" {
							rec.ContentType = kv[1]
						}
					case "content-encoding":
						if !isClient && rec.ContentEncoding == "" {
							rec.ContentEncoding = kv[1]
						}
					case "range":
						if isClient && rec.RangeHeader == "" {
							rec.RangeHeader = kv[1]
						}
					case "content-range":
						if !isClient && rec.ContentRange == "" {
							rec.ContentRange = kv[1]
						}
					}
				}
			case 0x3: // RST_STREAM (RFC 7540 §6.4)
				if len(frame) >= 4 {
					rec := getStream(sid)
					rec.Reset = true
					rec.ResetErrorCode = binary.BigEndian.Uint32(frame[:4])
					rec.ResetErrorName = http2ErrorName(rec.ResetErrorCode)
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
		if rec.Method == "" && rec.Path == "" && rec.Authority == "" && rec.DataBytes == 0 && !rec.Reset {
			continue
		}
		if rb := reqBufs[sid]; len(rb) > 0 {
			rec.RequestBodyPreview = sanitizeHTTPBodyPreview(rb, maxHTTP2ReqPreview)
		}
		if sb := respBufs[sid]; len(sb) > 0 {
			rec.NullByteCount = bytes.Count(sb, []byte{0})
			rec.ResponsePreview = extractHTTPRespTextPreview(rec.ContentType, rec.ContentEncoding, "", sb)
			if rec.ResponsePreview == "" && (rec.ContentEncoding == "" || strings.EqualFold(rec.ContentEncoding, "identity")) {
				rec.ResponsePreview = sanitizeHTTPBodyPreview(sb, maxHTTP2RespPreview)
			}
			if rec.ContentEncoding == "" || strings.EqualFold(rec.ContentEncoding, "identity") {
				rec.DisclosurePreview = extractHTTP2DisclosurePreview(sb, maxHTTP2RespPreview)
			}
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

// hpackDecoder implements RFC 7541 HPACK header block decoding with static
// table, dynamic table eviction, and Appendix B Huffman decoding.
type hpackDecoder struct {
	dyn     [][2]string // newest entry at index 0
	dynSize int
	maxSize int
}

func newHPACKDecoder(maxSize int) *hpackDecoder {
	if maxSize <= 0 {
		maxSize = 4096
	}
	return &hpackDecoder{maxSize: maxSize}
}

func (d *hpackDecoder) lookup(idx int) (string, string, bool) {
	if idx <= 0 {
		return "", "", false
	}
	if idx < len(hpackStatic) {
		kv := hpackStatic[idx]
		return kv[0], kv[1], kv[0] != ""
	}
	di := idx - len(hpackStatic)
	if di >= 0 && di < len(d.dyn) {
		kv := d.dyn[di]
		return kv[0], kv[1], true
	}
	return "", "", false
}

func (d *hpackDecoder) addDynamic(name, val string) {
	entrySize := len(name) + len(val) + 32
	if entrySize > d.maxSize {
		d.dyn = d.dyn[:0]
		d.dynSize = 0
		return
	}
	for d.dynSize+entrySize > d.maxSize && len(d.dyn) > 0 {
		last := d.dyn[len(d.dyn)-1]
		d.dynSize -= len(last[0]) + len(last[1]) + 32
		d.dyn = d.dyn[:len(d.dyn)-1]
	}
	d.dyn = append(d.dyn, [2]string{})
	copy(d.dyn[1:], d.dyn[:len(d.dyn)-1])
	d.dyn[0] = [2]string{name, val}
	d.dynSize += entrySize
}

func (d *hpackDecoder) setMaxSize(sz int) {
	if sz < 0 {
		sz = 0
	}
	if sz > 65536 {
		sz = 65536
	}
	d.maxSize = sz
	for d.dynSize > d.maxSize && len(d.dyn) > 0 {
		last := d.dyn[len(d.dyn)-1]
		d.dynSize -= len(last[0]) + len(last[1]) + 32
		d.dyn = d.dyn[:len(d.dyn)-1]
	}
}

func (d *hpackDecoder) decode(b []byte) [][2]string {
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
			dec, ok := decodeHPACKHuffman(raw)
			if !ok {
				return "", true
			}
			return dec, true
		}
		return string(raw), true
	}

	for i < len(b) && len(out) < 128 {
		first := b[i]
		switch {
		case first&0x80 != 0: // Indexed Header Field (RFC 7541 §6.1)
			idx, ok := readInt(7)
			if !ok {
				return out
			}
			if name, val, found := d.lookup(idx); found {
				out = append(out, [2]string{name, val})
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
			} else if n, _, found := d.lookup(idx); found {
				name = n
			}
			val, ok := readStr()
			if !ok {
				return out
			}
			if name != "" {
				d.addDynamic(name, val)
				if val != "" {
					out = append(out, [2]string{name, val})
				}
			}
		case first&0x20 != 0: // Dynamic Table Size Update (§6.3)
			sz, ok := readInt(5)
			if !ok {
				return out
			}
			d.setMaxSize(sz)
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
			} else if n, _, found := d.lookup(idx); found {
				name = n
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

// decodeHPACKLite preserves backward compatibility with unit tests calling it
// directly without cross-frame dynamic table state.
func decodeHPACKLite(b []byte) [][2]string {
	return newHPACKDecoder(4096).decode(b)
}

var http2DisclosureAnchors = [][]byte{
	[]byte("<configuration>"),
	[]byte("<appsettings>"),
	[]byte("<connectionstrings>"),
	[]byte("<machinekey"),
	[]byte("-----begin "),
	[]byte("authorization: bearer "),
	[]byte("authorization: basic "),
	[]byte("aws_secret_access_key"),
	[]byte("x-api-key:"),
	[]byte("db_password"),
	[]byte("private_key"),
}

// extractHTTP2DisclosurePreview scans a bounded server DATA payload for high-value
// configuration, credential, or memory-disclosure anchors (such as server XML
// configuration files or private keys leaked inside HTTP/2 206 Partial Content
// out-of-bounds reads) and returns a sanitized printable excerpt starting near
// the earliest anchor. Returns "" for ordinary web assets and binary containers.
func extractHTTP2DisclosurePreview(raw []byte, limit int) string {
	if len(raw) == 0 || limit <= 0 {
		return ""
	}
	binaryPrefixes := [][]byte{
		{0x4d, 0x5a, 0x90},                   // PE MZ
		{0x7f, 'E', 'L', 'F'},                // ELF
		{'P', 'K', 0x03, 0x04},               // ZIP
		{0x1f, 0x8b},                         // GZIP
		{'R', 'a', 'r', '!'},                 // RAR
		{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c},   // 7z
		{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1}, // OLE2
		{0x89, 'P', 'N', 'G'},                // PNG
		{0xff, 0xd8, 0xff},                   // JPEG
		{'G', 'I', 'F', '8'},                 // GIF
	}
	for _, pfx := range binaryPrefixes {
		if bytes.HasPrefix(raw, pfx) {
			return ""
		}
	}
	scan := raw
	if len(scan) > maxHTTP2StreamDataCap {
		scan = scan[:maxHTTP2StreamDataCap]
	}
	lower := bytes.ToLower(scan)
	hit := -1
	for _, anchor := range http2DisclosureAnchors {
		if idx := bytes.Index(lower, anchor); idx >= 0 && (hit < 0 || idx < hit) {
			hit = idx
		}
	}
	if hit < 0 {
		return ""
	}
	// Walk backward up to 64 bytes along contiguous printable text so an XML
	// declaration immediately preceding <configuration> stays intact.
	start := hit
	for step := 0; step < 64 && start > 0; step++ {
		c := scan[start-1]
		if (c >= 0x20 && c < 0x7f) || c == '\t' || c == '\r' || c == '\n' {
			start--
		} else {
			break
		}
	}
	b := scan[start:]
	var out bytes.Buffer
	out.Grow(min(len(b), limit))
	nonPrintRun := 0
	for len(b) > 0 && out.Len() < limit {
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size == 1 {
			nonPrintRun++
			if out.Len() >= 64 && nonPrintRun >= 32 {
				break
			}
			b = b[1:]
			continue
		}
		if r == '\t' || r == '\r' || r == '\n' || (r >= 0x20 && r != 0x7f && unicode.IsPrint(r)) {
			nonPrintRun = 0
			if out.Len()+size > limit {
				break
			}
			out.WriteRune(r)
		} else {
			nonPrintRun++
			if out.Len() >= 64 && nonPrintRun >= 32 {
				break
			}
		}
		b = b[size:]
	}
	return strings.TrimSpace(out.String())
}
