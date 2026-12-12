package pcap

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"mime"
	"mime/multipart"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"tracefall/internal/payload"
)

const (
	maxHeaderBytes            = 64 << 10
	maxPendingReqs            = 64
	maxReorderSegs            = 256
	maxReorderBytes           = 4 << 20
	maxHeaderValue            = 2048
	maxCookieHeaderBytes      = 8192
	maxAuthHeaderBytes        = 8192
	maxBasicAuthTokenBytes    = 512
	maxReqBodyPreview         = 1024
	maxReqBodyInspect         = 32 << 10
	largePOSTBodyThreshold    = 64 << 10
	maxRespBodyPreview        = 512
	maxRespTextPreview        = 2048
	maxRespScriptInspect      = 32768
	maxObjInspectBytes        = 8192
	maxFlaskDecompressed      = 16 << 10
	maxCookiePayloadPreview   = 512
	maxMultipartParts         = 32
	maxMultipartBodyBytes     = 16 << 20
	maxMultipartSniffBytes    = 512
	maxMultipartScriptInspect = 64 << 10
	httpDateLayout            = "Mon, 02 Jan 2006 15:04:05 GMT"
	chunkLineMaxSize          = 256
)

type httpState int

const (
	stHeaders httpState = iota
	stLength
	stChunkSize
	stChunkData
	stChunkCRLF
	stTrailers
	stUntilClose
	stWebSocket
	stDead
)

type msg struct {
	start time.Time // capture time of the first packet of the message

	// request
	method, uri, host, ua, ref            string
	cookie                                string
	ntlmUser, ntlmDomain, ntlmWorkstation string
	basicAuthUser                         string
	basicAuthPresent                      bool
	upgrade, origin                       string
	secWebSocketKey                       string
	capturePreview                        bool
	reqBodyBuf                            []byte
	multipartBoundary                     string
	multipartBodyBuf                      []byte
	multipartEmitted                      bool

	// response
	status               int
	ctype, cenc, disp    string
	date                 time.Time
	req                  *msg // the request this response answers, if known
	noBody, chunked      bool
	contentLen           int64
	captureRespScript    bool
	respBodyBuf          []byte
	captureRespText      bool
	respTextBuf          []byte
	captureObjInspect    bool
	objInspectBuf        []byte
	hasher               hash.Hash
	size                 uint64
	hist                 [256]uint64
	sniff                []byte
	complete             bool
	incomplete           string
	bodyHash, reqBodyHex string
}

func (m *msg) bodyWrite(p []byte) {
	if len(p) == 0 {
		return
	}
	if m.hasher == nil {
		m.hasher = sha256.New()
	}
	m.hasher.Write(p)
	if len(m.sniff) < 64 {
		m.sniff = append(m.sniff, p[:min(len(p), 64-len(m.sniff))]...)
	}
	if m.capturePreview && len(m.reqBodyBuf) < maxReqBodyInspect {
		m.reqBodyBuf = append(m.reqBodyBuf, p[:min(len(p), maxReqBodyInspect-len(m.reqBodyBuf))]...)
	}
	if m.multipartBoundary != "" && len(m.multipartBodyBuf) < maxMultipartBodyBytes {
		m.multipartBodyBuf = append(m.multipartBodyBuf, p[:min(len(p), maxMultipartBodyBytes-len(m.multipartBodyBuf))]...)
	}
	if m.captureRespScript && len(m.respBodyBuf) < maxRespScriptInspect {
		m.respBodyBuf = append(m.respBodyBuf, p[:min(len(p), maxRespScriptInspect-len(m.respBodyBuf))]...)
	}
	if m.captureRespText && len(m.respTextBuf) < maxRespTextPreview {
		take := p[:min(len(p), maxRespTextPreview-len(m.respTextBuf))]
		if bytes.IndexByte(take, 0) >= 0 {
			m.captureRespText = false
			m.respTextBuf = nil
		} else {
			m.respTextBuf = append(m.respTextBuf, take...)
		}
	}
	if m.captureObjInspect && len(m.objInspectBuf) < maxObjInspectBytes {
		m.objInspectBuf = append(m.objInspectBuf, p[:min(len(p), maxObjInspectBytes-len(m.objInspectBuf))]...)
	}
	for _, b := range p {
		m.hist[b]++
	}
	m.size += uint64(len(p))
}

func (m *msg) bodyHex() string {
	h := m.hasher
	if h == nil {
		h = sha256.New() // the hash of nothing: an empty body is a fact too
	}
	return hex.EncodeToString(h.Sum(nil))
}

type pendingRequest struct{ m *msg }

type httpDir struct {
	isReq bool

	// TCP reassembly
	init      bool
	next      uint32
	pending   map[uint32][]byte
	pendBytes int

	// message parsing
	state     httpState
	hdr       []byte
	hdrStart  time.Time
	cur       *msg
	remaining uint64
	line      []byte
}

func newHTTPDir(isReq bool) *httpDir {
	return &httpDir{isReq: isReq, pending: map[uint32][]byte{}}
}

func (a *analyzer) feedHTTP(f *flow, dir *httpDir, toServer bool, t time.Time, d Decoded) {
	if d.Flags&FlagSYN != 0 {
		dir.init, dir.next = true, d.Seq+1
		return
	}
	if len(d.Payload) == 0 || dir.state == stDead {
		return
	}
	dir.push(d.Seq, d.Payload,
		func(chunk []byte) { a.httpBytes(f, dir, t, chunk) },
		func() { a.httpGap(f, dir, t) })
}

// push delivers TCP payload in sequence order. Retransmitted bytes are
// dropped, a short run of out-of-order segments is held until the hole fills,
// and a hole that does not fill is declared a gap.
func (d *httpDir) push(seq uint32, p []byte, deliver func([]byte), gap func()) {
	if !d.init {
		d.init, d.next = true, seq
	}
	diff := int32(seq - d.next)
	switch {
	case diff == 0:
		deliver(p)
		d.next += uint32(len(p))
		d.drain(deliver)
	case diff < 0:
		skip := int(-diff)
		if skip >= len(p) {
			return // a retransmission of bytes already delivered
		}
		p = p[skip:]
		deliver(p)
		d.next += uint32(len(p))
		d.drain(deliver)
	default:
		if len(d.pending) >= maxReorderSegs || d.pendBytes+len(p) > maxReorderBytes {
			gap()
			return
		}
		if _, dup := d.pending[seq]; !dup {
			d.pending[seq] = append([]byte(nil), p...)
			d.pendBytes += len(p)
		}
	}
}

func (d *httpDir) drain(deliver func([]byte)) {
	for progress := true; progress && len(d.pending) > 0; {
		progress = false
		for seq, p := range d.pending {
			diff := int32(seq - d.next)
			if diff > 0 {
				continue
			}
			delete(d.pending, seq)
			d.pendBytes -= len(p)
			progress = true
			if skip := int(-diff); skip < len(p) {
				deliver(p[skip:])
				d.next += uint32(len(p) - skip)
			}
		}
	}
}

func (a *analyzer) httpGap(f *flow, dir *httpDir, t time.Time) {
	if dir.state == stDead {
		return
	}
	a.an.Stats.OutOfOrderLost++
	if dir.state == stWebSocket {
		dir.state = stDead
		return
	}
	if !dir.isReq && dir.cur != nil {
		dir.cur.incomplete = "bytes missing from the capture"
		a.emitResponse(f, dir.cur, t)
		dir.cur = nil
	} else if dir.isReq && dir.cur != nil {
		if dir.cur.multipartBoundary != "" && !dir.cur.multipartEmitted {
			a.emitMultipartUploads(f, dir.cur, 0, t)
		}
		dir.cur = nil
	}
	dir.state = stDead
	f.httpBroken = true
	a.an.Stats.HTTPBroken++
}

func (a *analyzer) httpBroke(f *flow, dir *httpDir, t time.Time, why string) {
	if !dir.isReq && dir.cur != nil {
		dir.cur.incomplete = why
		a.emitResponse(f, dir.cur, t)
		dir.cur = nil
	} else if dir.isReq && dir.cur != nil {
		if dir.cur.multipartBoundary != "" && !dir.cur.multipartEmitted {
			a.emitMultipartUploads(f, dir.cur, 0, t)
		}
		dir.cur = nil
	}
	dir.state = stDead
	f.httpBroken = true
	a.an.Stats.HTTPBroken++
}

func (a *analyzer) httpBytes(f *flow, dir *httpDir, t time.Time, chunk []byte) {
	for len(chunk) > 0 && dir.state != stDead {
		switch dir.state {
		case stHeaders:
			if len(dir.hdr) == 0 {
				dir.hdrStart = t
			}
			dir.hdr = append(dir.hdr, chunk...)
			chunk = nil
			if len(dir.hdr) > maxHeaderBytes && !bytes.Contains(dir.hdr, []byte("\r\n\r\n")) {
				a.httpBroke(f, dir, t, "HTTP header larger than the parser accepts")
				return
			}
			end, sep := headerEnd(dir.hdr)
			if end < 0 {
				continue
			}
			head, rest := dir.hdr[:end], append([]byte(nil), dir.hdr[end+sep:]...)
			dir.hdr = nil
			if !a.httpHeaders(f, dir, head) {
				a.httpBroke(f, dir, t, "not a well-formed HTTP message")
				return
			}
			chunk = rest
		case stLength, stChunkData:
			n := uint64(len(chunk))
			if n > dir.remaining {
				n = dir.remaining
			}
			dir.cur.bodyWrite(chunk[:n])
			dir.remaining -= n
			chunk = chunk[n:]
			if dir.remaining == 0 {
				if dir.state == stLength {
					a.httpDone(f, dir, t)
				} else {
					dir.state = stChunkCRLF
				}
			}
		case stChunkCRLF:
			i := bytes.IndexByte(chunk, '\n')
			if i < 0 {
				return
			}
			chunk = chunk[i+1:]
			dir.state = stChunkSize
		case stChunkSize, stTrailers:
			i := bytes.IndexByte(chunk, '\n')
			if i < 0 {
				dir.line = append(dir.line, chunk...)
				chunk = nil
				if len(dir.line) > chunkLineMaxSize {
					a.httpBroke(f, dir, t, "chunk framing is malformed")
				}
				continue
			}
			dir.line = append(dir.line, chunk[:i]...)
			chunk = chunk[i+1:]
			line := strings.TrimSpace(string(dir.line))
			dir.line = dir.line[:0]
			if dir.state == stTrailers {
				if line == "" {
					a.httpDone(f, dir, t)
				}
				continue
			}
			if j := strings.IndexByte(line, ';'); j >= 0 {
				line = line[:j]
			}
			size, err := strconv.ParseUint(strings.TrimSpace(line), 16, 40)
			if err != nil {
				a.httpBroke(f, dir, t, "chunk framing is malformed")
				return
			}
			if size == 0 {
				dir.state = stTrailers
			} else {
				dir.remaining, dir.state = size, stChunkData
			}
		case stUntilClose:
			dir.cur.bodyWrite(chunk)
			chunk = nil
		case stWebSocket:
			if f.ws == nil || !f.ws.feed(dir.isReq, t, chunk) {
				dir.state = stDead
			}
			chunk = nil
		}
	}
}

func headerEnd(b []byte) (end, sepLen int) {
	if i := bytes.Index(b, []byte("\r\n\r\n")); i >= 0 {
		return i, 4
	}
	if i := bytes.Index(b, []byte("\n\n")); i >= 0 {
		return i, 2
	}
	return -1, 0
}

// httpHeaders parses a complete header block and moves the parser to the
// state its framing calls for. It returns false for something that is not
// HTTP/1.x.
func (a *analyzer) httpHeaders(f *flow, dir *httpDir, head []byte) bool {
	lines := strings.Split(strings.ReplaceAll(string(head), "\r\n", "\n"), "\n")
	first := strings.TrimSpace(lines[0])
	m := &msg{start: dir.hdrStart, contentLen: -1}
	if dir.isReq {
		parts := strings.SplitN(first, " ", 3)
		if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/1.") {
			return false
		}
		m.method, m.uri = parts[0], clipHTTP(parts[1])
	} else {
		parts := strings.SplitN(first, " ", 3)
		if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/1.") {
			return false
		}
		code, err := strconv.Atoi(parts[1])
		if err != nil || code < 100 || code > 599 {
			return false
		}
		m.status = code
	}
	for _, l := range lines[1:] {
		i := strings.IndexByte(l, ':')
		if i <= 0 {
			continue
		}
		name, val := strings.ToLower(strings.TrimSpace(l[:i])), strings.TrimSpace(l[i+1:])
		switch name {
		case "host":
			m.host = clipHTTP(val)
		case "user-agent":
			m.ua = clipHTTP(val)
		case "referer":
			m.ref = clipHTTP(val)
		case "cookie":
			if dir.isReq {
				if m.cookie == "" {
					m.cookie = clipBounded(val, maxCookieHeaderBytes)
				} else if len(m.cookie)+2 < maxCookieHeaderBytes {
					m.cookie = clipBounded(m.cookie+"; "+val, maxCookieHeaderBytes)
				}
			}
		case "authorization":
			if dir.isReq {
				if dom, usr, wks, ok := parseHTTPAuthorizationNTLM(val); ok && (dom != "" || usr != "" || wks != "") {
					m.ntlmDomain, m.ntlmUser, m.ntlmWorkstation = dom, usr, wks
				} else if usr, present := parseHTTPAuthorizationBasic(val); present {
					m.basicAuthUser = usr
					m.basicAuthPresent = true
				}
			}
		case "content-type":
			m.ctype = clipHTTP(val)
		case "content-encoding":
			m.cenc = clipHTTP(val)
		case "content-disposition":
			m.disp = clipHTTP(val)
		case "date":
			if tm, err := time.Parse(httpDateLayout, val); err == nil {
				m.date = tm.UTC()
			}
		case "content-length":
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil || n < 0 {
				return false
			}
			m.contentLen = n
		case "transfer-encoding":
			if strings.Contains(strings.ToLower(val), "chunked") {
				m.chunked = true
			}
		case "upgrade":
			m.upgrade = clipHTTP(val)
		case "origin":
			m.origin = clipHTTP(val)
		case "sec-websocket-key":
			m.secWebSocketKey = clipHTTP(val)
		}
	}
	dir.cur = m

	if dir.isReq {
		methodUpper := strings.ToUpper(m.method)
		switch methodUpper {
		case "POST", "PUT", "PATCH":
			m.capturePreview = true
		}
		if methodUpper == "POST" || methodUpper == "PUT" {
			m.multipartBoundary = parseMultipartBoundary(m.ctype)
		}
		switch {
		case m.chunked:
			dir.state = stChunkSize
		case m.contentLen > 0:
			dir.state, dir.remaining = stLength, uint64(m.contentLen)
		default:
			a.httpDone(f, dir, dir.hdrStart)
		}
		return true
	}

	// A response. Informational responses precede the real one.
	if m.status >= 100 && m.status < 200 {
		if m.status == 101 {
			var matchedReq *msg
			if len(f.reqs) > 0 {
				matchedReq = f.reqs[0].m
			}
			if isWebSocketUpgrade(m, matchedReq) {
				if len(f.reqs) > 0 {
					m.req = f.reqs[0].m
					f.reqs = f.reqs[1:]
				}
				m.complete = true
				a.emitResponse(f, m, dir.hdrStart)
				a.startWebSocket(f, m, m.req, dir.hdrStart)
				dir.cur = nil
				return true
			}
			dir.state = stDead // the connection is no longer HTTP
		}
		dir.cur = nil
		return true
	}
	if len(f.reqs) > 0 {
		m.req = f.reqs[0].m
		f.reqs = f.reqs[1:]
	}
	m.noBody = m.status == 204 || m.status == 304 || (m.req != nil && m.req.method == "HEAD")
	if !m.noBody {
		m.captureRespScript = shouldCaptureResponseScriptPreview(m)
		m.captureRespText = shouldCaptureResponseTextPreview(m)
		m.captureObjInspect = shouldCaptureObjectInspect(m)
	}
	switch {
	case m.noBody:
		a.httpDone(f, dir, dir.hdrStart)
	case m.chunked:
		dir.state = stChunkSize
	case m.contentLen == 0:
		a.httpDone(f, dir, dir.hdrStart)
	case m.contentLen > 0:
		dir.state, dir.remaining = stLength, uint64(m.contentLen)
	default:
		dir.state = stUntilClose
	}
	return true
}

func clipHTTP(s string) string {
	if len(s) > maxHeaderValue {
		return s[:maxHeaderValue]
	}
	return s
}

// parseHTTPAuthorizationNTLM decodes HTTP Authorization: NTLM <b64> or
// Authorization: Negotiate <b64> headers (bounded to <= 8 KiB) and extracts
// NTLMSSP Type 3 domain, user, and workstation identities (including when
// wrapped inside SPNEGO/GSS-API ASN.1 tokens).
func parseHTTPAuthorizationNTLM(val string) (domain, user, workstation string, ok bool) {
	val = strings.TrimSpace(val)
	sep := strings.IndexAny(val, " \t")
	if sep <= 0 {
		return "", "", "", false
	}
	scheme := val[:sep]
	if !strings.EqualFold(scheme, "NTLM") && !strings.EqualFold(scheme, "Negotiate") {
		return "", "", "", false
	}
	tok := strings.TrimSpace(val[sep+1:])
	if tok == "" || len(tok) > maxAuthHeaderBytes {
		return "", "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(tok)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(tok, "="))
		if err != nil {
			return "", "", "", false
		}
	}
	if len(raw) == 0 || len(raw) > maxAuthHeaderBytes {
		return "", "", "", false
	}
	return parseNTLMSSPType3(raw)
}

// parseHTTPAuthorizationBasic inspects HTTP Authorization: Basic <b64>
// headers (token bounded to <= 512 bytes) and decodes ONLY the username
// portion before the first ':'. Plaintext passwords are never stored.
func parseHTTPAuthorizationBasic(val string) (user string, present bool) {
	val = strings.TrimSpace(val)
	sep := strings.IndexAny(val, " \t")
	if sep <= 0 {
		return "", false
	}
	if !strings.EqualFold(val[:sep], "Basic") {
		return "", false
	}
	tok := strings.TrimSpace(val[sep+1:])
	if tok == "" {
		return "", false
	}
	if len(tok) > maxBasicAuthTokenBytes {
		return "", true
	}
	raw, err := base64.StdEncoding.DecodeString(tok)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(tok, "="))
		if err != nil {
			return "", true
		}
	}
	if len(raw) == 0 || len(raw) > maxBasicAuthTokenBytes {
		return "", true
	}
	usr, _, ok := strings.Cut(string(raw), ":")
	if !ok {
		return "", true
	}
	return sanitizeHeader(usr), true
}

func sanitizeHeader(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	const maxLen = 256
	var b strings.Builder
	b.Grow(min(len(s), maxLen))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			continue
		}
		b.WriteByte(c)
		if b.Len() >= maxLen {
			break
		}
	}
	return strings.TrimSpace(clipBounded(b.String(), maxLen))
}

// httpDone finishes the message being parsed.
func (a *analyzer) httpDone(f *flow, dir *httpDir, t time.Time) {
	m := dir.cur
	dir.cur, dir.state = nil, stHeaders
	if m == nil {
		return
	}
	m.complete = true
	if dir.isReq {
		m.reqBodyHex = ""
		if m.size > 0 || m.hasher != nil {
			m.reqBodyHex = m.bodyHex()
		}
		if len(f.reqs) >= maxPendingReqs {
			if evicted := f.reqs[0].m; evicted != nil && evicted.multipartBoundary != "" && !evicted.multipartEmitted {
				a.emitMultipartUploads(f, evicted, 0, t)
			}
			f.reqs = f.reqs[1:]
		}
		f.reqs = append(f.reqs, &pendingRequest{m})
		return
	}
	a.emitResponse(f, m, t)
}

func (a *analyzer) emitResponse(f *flow, m *msg, t time.Time) {
	if len(a.an.HTTP) >= a.lim.MaxHTTP {
		a.note("HTTP transaction table full: further transactions are not reported")
		return
	}
	sig := payload.SniffType(m.sniff)
	tx := HTTPTransaction{
		ResponseAt: m.start, Client: f.client.ip, Server: f.server.ip, ClientPort: f.client.port, ServerPort: f.server.port,
		Status: m.status, ContentType: m.ctype, ContentEncoding: m.cenc, ServerDate: m.date,
		BodySize: m.size, Signature: sig, BodyIsText: m.size > 0 && sig == "" && isPrintableText(m.sniff),
		Complete: m.complete && m.incomplete == "", Incomplete: m.incomplete,
	}
	tx.Disposition = dispositionFilename(m.disp)
	if m.req != nil {
		r := m.req
		tx.RequestAt, tx.Method, tx.URI, tx.Host, tx.UserAgent, tx.Referrer = r.start, r.method, r.uri, r.host, r.ua, r.ref
		tx.NTLMUser, tx.NTLMDomain, tx.NTLMWorkstation = r.ntlmUser, r.ntlmDomain, r.ntlmWorkstation
		tx.BasicAuthUser, tx.BasicAuthPresent = r.basicAuthUser, r.basicAuthPresent
		tx.RequestBodySize = r.size
		tx.RequestBodySHA256 = r.reqBodyHex
		applyHTTPRequestDeepInspection(&tx, r.cookie, r.reqBodyBuf)
		applyLargePOSTMetadata(&tx, r)
		if r.multipartBoundary != "" && !r.multipartEmitted {
			a.emitMultipartUploads(f, r, m.status, t)
		}
	} else {
		tx.RequestAt, tx.RequestAbsent = m.start, true
	}
	// The hash names an object only when every byte of it was seen. A hash of
	// part of a body would match nothing and mislead anyone who searched for it.
	if tx.Complete {
		tx.BodySHA256 = m.bodyHex()
	}
	if m.captureRespScript && len(m.respBodyBuf) > 0 && m.cenc == "" && (sig == "" || isTextScriptSignature(sig)) && isPrintableText(m.sniff) {
		applyHTTPResponseScriptInspection(&tx, m.respBodyBuf)
	}
	if m.captureRespText && len(m.respTextBuf) > 0 {
		tx.RespBodyPreview = extractHTTPRespTextPreview(m.ctype, m.cenc, sig, m.respTextBuf)
		if tx.CVEHint != "" || len(tx.RequestBodyIndicators) > 0 || strings.Contains(strings.ToLower(tx.URI), ".php") {
			if dec := decodeCompressedBase64Response(m.respTextBuf); dec != "" {
				tx.DecodedRespPreview = dec
			}
		}
	}
	a.an.HTTP = append(a.an.HTTP, tx)
	objSample := m.objInspectBuf
	if len(objSample) == 0 {
		objSample = m.respBodyBuf
	}
	a.recordHTTPObject(tx, m.hist, m.sniff, objSample)
	if strings.Contains(strings.ToLower(tx.URI), "/dns-query") || strings.Contains(strings.ToLower(tx.ContentType), "application/dns-message") || isKnownDoHHost(tx.Host) {
		a.recordTunnel(TunnelRecord{
			Time: tx.RequestAt, Proto: ProtoTCP,
			Client: tx.Client, Server: tx.Server,
			ClientPort: tx.ClientPort, ServerPort: tx.ServerPort,
			Protocol: "doh", Target: tx.Host + tx.URI,
			Detail: "DNS-over-HTTPS (DoH) request observed over HTTP",
		})
	}
	if !m.date.IsZero() && len(a.an.Clock) < a.lim.MaxClock {
		a.an.Clock = append(a.an.Clock, ClockObservation{
			Source: "http_date", Role: "server", Subject: f.server.ip, Peer: f.client.ip,
			CaptureAt: m.start, Observed: m.date,
		})
	}
}

// endFlow flushes what a connection still holds: a close-delimited body that
// the server finished by closing, requests that never got a response.
func (a *analyzer) endFlow(f *flow, t time.Time, why string) {
	if !f.isHTTP || f.ended {
		return
	}
	f.ended = true
	if f.resp != nil && f.resp.cur != nil && f.resp.state != stDead {
		m := f.resp.cur
		if f.resp.state == stUntilClose && f.finS {
			m.complete = true // the server ended the body by closing the connection
		} else {
			m.incomplete = why
		}
		a.emitResponse(f, m, t)
		f.resp.cur = nil
	}
	for _, p := range f.reqs {
		if len(a.an.HTTP) >= a.lim.MaxHTTP {
			break
		}
		r := p.m
		tx := HTTPTransaction{
			RequestAt: r.start, Client: f.client.ip, Server: f.server.ip, ClientPort: f.client.port, ServerPort: f.server.port,
			Method: r.method, URI: r.uri, Host: r.host, UserAgent: r.ua, Referrer: r.ref,
			NTLMUser: r.ntlmUser, NTLMDomain: r.ntlmDomain, NTLMWorkstation: r.ntlmWorkstation,
			BasicAuthUser: r.basicAuthUser, BasicAuthPresent: r.basicAuthPresent,
			RequestBodySize: r.size, RequestBodySHA256: r.reqBodyHex, ResponseAbsent: true,
			Incomplete: "no response in the capture",
		}
		applyHTTPRequestDeepInspection(&tx, r.cookie, r.reqBodyBuf)
		applyLargePOSTMetadata(&tx, r)
		if r.multipartBoundary != "" && !r.multipartEmitted {
			a.emitMultipartUploads(f, r, 0, t)
		}
		a.an.HTTP = append(a.an.HTTP, tx)
	}
	f.reqs = nil
	if f.req != nil && f.req.cur != nil {
		if f.req.cur.multipartBoundary != "" && !f.req.cur.multipartEmitted {
			a.emitMultipartUploads(f, f.req.cur, 0, t)
		}
		f.req.cur = nil
	}
}

func dispositionFilename(v string) string {
	i := strings.Index(strings.ToLower(v), "filename=")
	if i < 0 {
		return ""
	}
	name := strings.TrimSpace(v[i+len("filename="):])
	if j := strings.IndexByte(name, ';'); j >= 0 {
		name = name[:j]
	}
	name = strings.Trim(name, `" `)
	if k := strings.LastIndexAny(name, `/\`); k >= 0 {
		name = name[k+1:]
	}
	if len(name) > 255 {
		name = name[:255]
	}
	return name
}

// isPrintableText reports whether a sniffed response body prefix is printable
// UTF-8/ASCII text (and not a binary image, executable, or archive).
func isPrintableText(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	// Strip optional UTF-8 BOM.
	b = bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
	if len(b) == 0 {
		return false
	}
	hasVisible := false
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size == 1 {
			// A valid multi-byte UTF-8 sequence may be truncated at the 64-byte sniff cap.
			if len(b) < utf8.UTFMax && !utf8.FullRune(b) {
				break
			}
			return false
		}
		switch {
		case r == '\t' || r == '\r' || r == '\n' || r == '\f' || r == '\v':
		case r >= 0x20 && r != 0x7f:
			hasVisible = true
		default:
			return false
		}
		b = b[size:]
	}
	return hasVisible
}

func clipBounded(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	// Trim on a valid UTF-8 rune boundary.
	b := []byte(s[:maxLen])
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b)
}

func applyHTTPRequestDeepInspection(tx *HTTPTransaction, cookieHeader string, reqBody []byte) {
	if tx == nil {
		return
	}
	switch strings.ToUpper(tx.Method) {
	case "POST", "PUT", "PATCH":
		if len(reqBody) > 0 {
			tx.RequestBodyPreview = sanitizeHTTPBodyPreview(reqBody, maxReqBodyPreview)
		}
		if inds := extractRequestBodyIndicators(tx.URI, reqBody); len(inds) > 0 {
			tx.RequestBodyIndicators = inds
		}
		if agentID, cmdID, ok := detectHavocDemonFrame(reqBody, tx.RequestBodySize); ok {
			tx.HavocAgentID = agentID
			tx.HavocCommandID = cmdID
			tx.RequestBodyIndicators = appendUniqueStr(tx.RequestBodyIndicators, "havoc_demon_beacon")
		}
	}
	if isCVE20244577URI(tx.URI) {
		if tx.CVEHint == "" {
			tx.CVEHint = "CVE-2024-4577 (PHP-CGI Argument Injection)"
		}
		tx.RequestBodyIndicators = appendUniqueStr(tx.RequestBodyIndicators, "cve_2024_4577_php_cgi")
	}
	if cookieHeader != "" {
		if info, ok := parseFlaskSessionCookies(cookieHeader, tx.URI); ok {
			tx.FlaskSession = true
			tx.FlaskCookieName = info.cookieName
			tx.FlaskCookieCompressed = info.compressed
			tx.CookieUserID = info.userID
			tx.CookiePayloadPreview = info.payloadPreview
			tx.CVEHint = info.cveHint
		}
	}
	if tx.CVEHint == "" {
		if isSupersetEndpoint(tx.URI) {
			tx.CVEHint = "CVE-2023-27524 (Apache Superset/Flask endpoint)"
		}
	}
}

func applyLargePOSTMetadata(tx *HTTPTransaction, r *msg) {
	if tx == nil || r == nil {
		return
	}
	switch strings.ToUpper(tx.Method) {
	case "POST", "PUT", "PATCH":
		if r.size >= largePOSTBodyThreshold {
			tx.RequestBodyEntropy = ShannonEntropyHistogram(r.hist, r.size)
			magic := payload.SniffType(r.sniff)
			if magic == "" {
				if isPrintableText(r.sniff) {
					magic = "text"
				} else {
					magic = "binary"
				}
			}
			tx.RequestBodyMagic = magic
		}
	}
}

type reqBodyIndicatorSpec struct {
	label  string
	needle string
	inURI  bool
}

var reqBodyIndicatorSpecs = []reqBodyIndicatorSpec{
	{label: "php://input", needle: "php://input", inURI: true},
	{label: "<?php", needle: "<?php"},
	{label: "system(", needle: "system("},
	{label: "shell_exec(", needle: "shell_exec("},
	{label: "eval(", needle: "eval("},
	{label: "ProcessBuilder", needle: "processbuilder"},
	{label: "class.module.classLoader", needle: "class.module.classloader"},
}

func extractRequestBodyIndicators(uri string, reqBody []byte) []string {
	if len(reqBody) == 0 && uri == "" {
		return nil
	}
	lowerBody := strings.ToLower(string(reqBody))
	lowerURI := strings.ToLower(uri)
	var found []string
	for _, spec := range reqBodyIndicatorSpecs {
		matched := strings.Contains(lowerBody, spec.needle)
		if !matched && spec.inURI && lowerURI != "" {
			matched = strings.Contains(lowerURI, spec.needle)
		}
		if matched {
			found = append(found, spec.label)
		}
	}
	return found
}

func shouldCaptureObjectInspect(m *msg) bool {
	if m == nil || m.cenc != "" {
		return false
	}
	var uri string
	if m.req != nil {
		uri = m.req.uri
	}
	fname := httpResponseFilename(m.disp, uri)
	return isTextClaim(m.ctype, fname) || isImageClaim(m.ctype, fname)
}

// sanitizeHTTPBodyPreview returns a bounded printable UTF-8/ASCII preview of an
// HTTP request body (JSON, form-urlencoded, SQL/command payloads, scripts),
// safely truncating before any binary region and rejecting pure binary payloads.
func sanitizeHTTPBodyPreview(b []byte, limit int) string {
	if len(b) == 0 || limit <= 0 {
		return ""
	}
	// Reject well-known binary container/executable/image magic prefixes immediately.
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
		if bytes.HasPrefix(b, pfx) {
			return ""
		}
	}
	if len(b) > limit {
		b = b[:limit]
	}
	b = bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
	var out bytes.Buffer
	out.Grow(len(b))
	hasVisible := false
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size == 1 {
			// Truncated multi-byte UTF-8 sequence at the cap boundary: stop cleanly.
			break
		}
		if r == 0 || r == 0x7f || (r < 0x20 && r != '\t' && r != '\r' && r != '\n') {
			// Stop cleanly before binary/control bytes.
			break
		}
		if r != '\t' && r != '\r' && r != '\n' && !unicode.IsPrint(r) {
			break
		}
		if r > 0x20 {
			hasVisible = true
		}
		out.WriteRune(r)
		b = b[size:]
	}
	if !hasVisible {
		return ""
	}
	return strings.TrimSpace(out.String())
}

type flaskSessionInfo struct {
	cookieName     string
	compressed     bool
	userID         string
	payloadPreview string
	cveHint        string
}

// parseFlaskSessionCookies inspects an HTTP Cookie header for Flask / Werkzeug /
// itsdangerous signed session cookies (uncompressed `eyJ...` or leading-dot
// zlib-compressed `.eJw...`, 3 dot-separated base64url segments).
func parseFlaskSessionCookies(cookieHeader, uri string) (flaskSessionInfo, bool) {
	if cookieHeader == "" {
		return flaskSessionInfo{}, false
	}
	type pair struct{ name, val string }
	var prioritized, others []pair
	for _, part := range strings.Split(cookieHeader, ";") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		name := strings.TrimSpace(k)
		val := strings.Trim(strings.TrimSpace(v), `"`)
		if name == "" || val == "" {
			continue
		}
		if strings.EqualFold(name, "session") {
			prioritized = append(prioritized, pair{name, val})
		} else {
			others = append(others, pair{name, val})
		}
	}
	for _, c := range append(prioritized, others...) {
		if info, ok := decodeFlaskItsDangerousToken(c.name, c.val, uri); ok {
			return info, true
		}
	}
	return flaskSessionInfo{}, false
}

func decodeBase64URL(seg string) ([]byte, bool) {
	if seg == "" {
		return nil, false
	}
	if strings.ContainsRune(seg, '=') {
		b, err := base64.URLEncoding.DecodeString(seg)
		return b, err == nil
	}
	b, err := base64.RawURLEncoding.DecodeString(seg)
	return b, err == nil
}

func decodeFlaskItsDangerousToken(name, val, uri string) (flaskSessionInfo, bool) {
	if len(val) < 16 || len(val) > maxCookieHeaderBytes {
		return flaskSessionInfo{}, false
	}
	compressed := strings.HasPrefix(val, ".")
	token := val
	if compressed {
		token = val[1:]
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return flaskSessionInfo{}, false
	}
	payloadSeg, tsSeg, sigSeg := parts[0], parts[1], parts[2]
	// itsdangerous timestamps are compact big-endian integers (typically 4..8 bytes -> 4..12 b64url chars);
	// signatures are HMAC digests (typically 27..86 b64url chars). This cleanly excludes JWTs.
	if len(payloadSeg) < 2 || len(tsSeg) < 4 || len(tsSeg) > 16 || len(sigSeg) < 16 || len(sigSeg) > 128 {
		return flaskSessionInfo{}, false
	}
	tsBytes, ok := decodeBase64URL(tsSeg)
	if !ok || len(tsBytes) < 3 || len(tsBytes) > 12 || tsBytes[0] == '{' {
		return flaskSessionInfo{}, false
	}
	if _, ok := decodeBase64URL(sigSeg); !ok {
		return flaskSessionInfo{}, false
	}
	rawPayload, ok := decodeBase64URL(payloadSeg)
	if !ok || len(rawPayload) == 0 {
		return flaskSessionInfo{}, false
	}

	var jsonBytes []byte
	if compressed {
		zr, err := zlib.NewReader(bytes.NewReader(rawPayload))
		if err != nil {
			return flaskSessionInfo{}, false
		}
		decompressed, err := io.ReadAll(io.LimitReader(zr, maxFlaskDecompressed+1))
		_ = zr.Close()
		if err != nil || len(decompressed) == 0 || len(decompressed) > maxFlaskDecompressed {
			return flaskSessionInfo{}, false
		}
		jsonBytes = decompressed
	} else {
		jsonBytes = rawPayload
	}

	trimmed := bytes.TrimSpace(jsonBytes)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return flaskSessionInfo{}, false
	}
	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return flaskSessionInfo{}, false
	}

	userID := extractFlaskUserID(obj)

	var compact bytes.Buffer
	previewSrc := trimmed
	if err := json.Compact(&compact, trimmed); err == nil && compact.Len() > 0 {
		previewSrc = compact.Bytes()
	}
	preview := sanitizeHTTPBodyPreview(previewSrc, maxCookiePayloadPreview)

	cveHint := detectFlaskCVEHint(obj, uri)

	return flaskSessionInfo{
		cookieName:     name,
		compressed:     compressed,
		userID:         userID,
		payloadPreview: preview,
		cveHint:        cveHint,
	}, true
}

func extractFlaskUserID(obj map[string]any) string {
	for _, key := range []string{"_user_id", "user_id", "username", "user", "uid", "sub"} {
		v, ok := obj[key]
		if !ok || v == nil {
			continue
		}
		switch tv := v.(type) {
		case string:
			if s := strings.TrimSpace(tv); s != "" {
				return clipBounded(s, 128)
			}
		case json.Number:
			if s := strings.TrimSpace(tv.String()); s != "" {
				return clipBounded(s, 128)
			}
		case float64:
			if tv == float64(int64(tv)) {
				return strconv.FormatInt(int64(tv), 10)
			}
			return strconv.FormatFloat(tv, 'f', -1, 64)
		}
	}
	return ""
}

func isSupersetEndpoint(uri string) bool {
	lu := strings.ToLower(uri)
	for _, p := range []string{
		"/api/v1/security/login",
		"/superset/",
		"/sqllab/",
		"/api/v1/sqllab",
		"/api/v1/database",
		"/api/v1/security/",
	} {
		if strings.Contains(lu, p) {
			return true
		}
	}
	return false
}

func detectFlaskCVEHint(obj map[string]any, uri string) string {
	if isSupersetEndpoint(uri) {
		return "CVE-2023-27524 (Apache Superset/Flask signed session cookie)"
	}
	_, hasUnderUID := obj["_user_id"]
	_, hasUID := obj["user_id"]
	_, hasCSRF := obj["csrf_token"]
	_, hasFlaskID := obj["_id"]
	// Minimal forged Flask/Superset session cookies typically carry _user_id/user_id without csrf_token or _id.
	if (hasUnderUID || hasUID) && !hasCSRF && !hasFlaskID && len(obj) <= 3 {
		return "CVE-2023-27524 (Flask/Apache Superset forged session cookie indicator)"
	}
	return ""
}

func httpResponseFilename(disp, uri string) string {
	if fn := dispositionFilename(disp); fn != "" {
		return fn
	}
	if uri == "" {
		return ""
	}
	u := uri
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	if strings.HasSuffix(u, "/") {
		return ""
	}
	base := path.Base(u)
	if base == "" || base == "." || base == "/" || len(base) > 255 {
		return ""
	}
	return base
}

func isScriptFilename(name string) bool {
	ext := strings.ToLower(path.Ext(strings.TrimSpace(name)))
	switch ext {
	case ".bat", ".cmd", ".ps1", ".psm1", ".psd1",
		".vbs", ".vbe", ".hta",
		".sh", ".bash", ".zsh",
		".py", ".js", ".jse", ".wsf", ".wsh", ".sct", ".reg":
		return true
	}
	return false
}

func normalizedMediaType(ct string) string {
	s := strings.ToLower(strings.TrimSpace(ct))
	if i := strings.IndexByte(s, ';'); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	return s
}

func isScriptContentType(ct string) bool {
	switch normalizedMediaType(ct) {
	case "application/x-msdos-program",
		"application/x-bat",
		"application/x-cmd",
		"application/x-sh",
		"application/x-shellscript",
		"application/x-powershell",
		"application/x-vbs",
		"application/hta",
		"application/javascript",
		"application/x-javascript",
		"application/x-python-code",
		"text/x-sh",
		"text/x-shellscript",
		"text/x-python",
		"text/x-msdos-batch",
		"text/vbscript",
		"text/javascript":
		return true
	}
	return false
}

func shouldCaptureResponseScriptPreview(m *msg) bool {
	if m == nil || m.cenc != "" {
		return false
	}
	if m.status < 200 || m.status >= 300 {
		return false
	}
	var uri string
	if m.req != nil {
		uri = m.req.uri
	}
	fname := httpResponseFilename(m.disp, uri)
	if isScriptFilename(fname) || isScriptContentType(m.ctype) {
		return true
	}
	mt := normalizedMediaType(m.ctype)
	if mt == "text/plain" || mt == "" {
		return true
	}
	return false
}

func isTextScriptSignature(sig string) bool {
	ls := strings.ToLower(sig)
	return strings.Contains(ls, "script") || strings.Contains(ls, "server page")
}

func hasScriptHeader(s string) bool {
	ls := strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(ls, "#!/") || strings.HasPrefix(ls, "@echo ") || strings.HasPrefix(ls, "@echo\r") || strings.HasPrefix(ls, "@echo\n") {
		return true
	}
	return false
}

func applyHTTPResponseScriptInspection(tx *HTTPTransaction, respBody []byte) {
	if tx == nil || len(respBody) == 0 {
		return
	}
	inspectText := sanitizeHTTPBodyPreview(respBody, maxRespScriptInspect)
	if inspectText == "" {
		return
	}
	fname := tx.Disposition
	if fname == "" {
		fname = httpResponseFilename("", tx.URI)
	}
	indicators := extractScriptIndicators(inspectText)
	isScript := isScriptFilename(fname) || isScriptContentType(tx.ContentType) || len(indicators) > 0 || hasScriptHeader(inspectText)
	if !isScript {
		return
	}
	tx.ResponseBodyPreview = sanitizeHTTPBodyPreview(respBody, maxRespBodyPreview)
	if len(indicators) > 0 {
		tx.ScriptIndicators = indicators
	}
}

func shouldCaptureResponseTextPreview(m *msg) bool {
	if m == nil || m.noBody {
		return false
	}
	cenc := strings.ToLower(strings.TrimSpace(m.cenc))
	if cenc != "" && cenc != "identity" {
		return false
	}
	return true
}

func isTextResponseContentType(ct string) bool {
	mt := normalizedMediaType(ct)
	if mt == "" {
		return false
	}
	if strings.HasPrefix(mt, "text/") {
		return true
	}
	switch mt {
	case "application/json",
		"application/xml",
		"application/xhtml+xml",
		"application/javascript",
		"application/x-javascript",
		"application/ecmascript",
		"application/x-www-form-urlencoded",
		"application/graphql":
		return true
	}
	return strings.HasSuffix(mt, "+json") || strings.HasSuffix(mt, "+xml")
}

var (
	reRespAuthSecret   = regexp.MustCompile(`(?i)(\bauthorization\s*[:=]\s*["']?(?:bearer|basic)\s+)([^\s"',;}\]]+)`)
	reRespCookieHeader = regexp.MustCompile(`(?im)(^\s*(?:set-cookie|cookie)\s*:\s*)([^\r\n]+)`)
	reRespBearerToken  = regexp.MustCompile(`(?i)(\bbearer\s+)([A-Za-z0-9._~+/=-]{16,})`)
)

func redactHTTPRespPreviewSecrets(s string) string {
	if s == "" {
		return ""
	}
	s = reRespAuthSecret.ReplaceAllString(s, "${1}[REDACTED]")
	s = reRespCookieHeader.ReplaceAllString(s, "${1}[REDACTED]")
	s = reRespBearerToken.ReplaceAllString(s, "${1}[REDACTED]")
	return s
}

// extractHTTPRespTextPreview returns a bounded (<= maxRespTextPreview bytes),
// sanitized, printable UTF-8 preview for plaintext/JSON/XML/API HTTP responses.
// Binary, compressed, NUL-containing, or low-printability payloads always
// return "".
func extractHTTPRespTextPreview(contentType, contentEncoding, sig string, body []byte) string {
	if len(body) == 0 {
		return ""
	}
	cenc := strings.ToLower(strings.TrimSpace(contentEncoding))
	if cenc != "" && cenc != "identity" {
		return ""
	}
	if sig == "" {
		sig = payload.SniffType(body)
	}
	if sig != "" && !isTextScriptSignature(sig) {
		return ""
	}
	if len(body) > maxRespTextPreview {
		body = body[:maxRespTextPreview]
	}
	if bytes.Contains(body, []byte{0}) {
		return ""
	}
	// Strip optional UTF-8 BOM.
	b := bytes.TrimPrefix(body, []byte{0xef, 0xbb, 0xbf})
	if len(b) == 0 {
		return ""
	}

	isTextCT := isTextResponseContentType(contentType)
	var out bytes.Buffer
	out.Grow(len(b))

	totalRunes := 0
	printableRunes := 0
	invalidBytes := 0
	hasVisible := false

	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size == 1 {
			// Ignore a multi-byte UTF-8 rune truncated at the 2048-byte cap.
			if len(b) < utf8.UTFMax && !utf8.FullRune(b) {
				break
			}
			invalidBytes++
			totalRunes++
			b = b[1:]
			continue
		}
		totalRunes++
		if r == '\t' || r == '\r' || r == '\n' {
			printableRunes++
			out.WriteRune(r)
		} else if r >= 0x20 && r != 0x7f && unicode.IsPrint(r) {
			printableRunes++
			if !unicode.IsSpace(r) {
				hasVisible = true
			}
			out.WriteRune(r)
		}
		// Other control characters are silently stripped from the preview.
		b = b[size:]
	}

	if !hasVisible || totalRunes == 0 {
		return ""
	}
	// Strictly require >= 85% printable ratio and valid UTF-8 for sniffed non-text
	// content types (and reject binary/corrupt streams even with a text Content-Type).
	if printableRunes*100 < totalRunes*85 {
		return ""
	}
	if !isTextCT && invalidBytes > 0 {
		return ""
	}
	if isTextCT && invalidBytes*100 > totalRunes*10 {
		return ""
	}

	clean := strings.TrimSpace(out.String())
	if clean == "" {
		return ""
	}
	clean = redactHTTPRespPreviewSecrets(clean)
	return clipBounded(clean, maxRespTextPreview)
}

type scriptIndicatorSpec struct {
	label  string
	tokens []string
}

var scriptIndicatorSpecs = []scriptIndicatorSpec{
	{label: "powershell", tokens: []string{"powershell", "pwsh"}},
	{label: "cmd.exe", tokens: []string{"cmd.exe", "cmd /c", "cmd /k"}},
	{label: "python", tokens: []string{"python", "python3", "pythonw"}},
	{label: "curl", tokens: []string{"curl"}},
	{label: "wget", tokens: []string{"wget"}},
	{label: "iwr", tokens: []string{"iwr", "invoke-webrequest"}},
	{label: "invoke-expression", tokens: []string{"invoke-expression", "iex"}},
	{label: "certutil", tokens: []string{"certutil"}},
	{label: "mshta", tokens: []string{"mshta"}},
	{label: "base64", tokens: []string{"base64", "frombase64string", "-encodedcommand"}},
	{label: "bitsadmin", tokens: []string{"bitsadmin"}},
	{label: "wscript", tokens: []string{"wscript", "cscript"}},
	{label: "regsvr32", tokens: []string{"regsvr32"}},
	{label: "rundll32", tokens: []string{"rundll32"}},
	{label: "schtasks", tokens: []string{"schtasks"}},
	{label: "downloadstring", tokens: []string{"downloadstring", "downloadfile", "net.webclient"}},
}

func extractScriptIndicators(text string) []string {
	if text == "" {
		return nil
	}
	lower := strings.ToLower(text)
	var found []string
	for _, spec := range scriptIndicatorSpecs {
		for _, tok := range spec.tokens {
			if containsScriptToken(lower, tok) {
				found = append(found, spec.label)
				break
			}
		}
	}
	return found
}

func isScriptIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'
}

func containsScriptToken(lower, tok string) bool {
	if tok == "" || len(lower) < len(tok) {
		return false
	}
	off := 0
	for {
		idx := strings.Index(lower[off:], tok)
		if idx < 0 {
			return false
		}
		start := off + idx
		end := start + len(tok)
		leftOK := start == 0 || !isScriptIdentChar(lower[start-1])
		if tok[0] == '-' && start > 0 && lower[start-1] != ' ' && lower[start-1] != '\t' && lower[start-1] != '\n' && lower[start-1] != '\r' {
			leftOK = false
		}
		rightOK := end == len(lower) || !isScriptIdentChar(lower[end])
		if leftOK && rightOK {
			return true
		}
		off = start + 1
		if off >= len(lower) {
			return false
		}
	}
}

// parseMultipartBoundary extracts the boundary parameter from an HTTP
// Content-Type header when the media type is multipart/form-data
// (case-insensitive, quoted or unquoted). Returns "" otherwise.
func parseMultipartBoundary(contentType string) string {
	ct := strings.TrimSpace(contentType)
	if ct == "" {
		return ""
	}
	if mediaType, params, err := mime.ParseMediaType(ct); err == nil {
		if strings.EqualFold(mediaType, "multipart/form-data") {
			b := strings.TrimSpace(params["boundary"])
			if b != "" && len(b) <= 256 {
				return b
			}
		}
		return ""
	}
	// Resilient fallback for non-RFC-strict headers (e.g. unquoted boundary with '=' or '/').
	parts := strings.Split(ct, ";")
	if len(parts) < 2 || !strings.EqualFold(strings.TrimSpace(parts[0]), "multipart/form-data") {
		return ""
	}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), "boundary") {
			v = strings.TrimSpace(v)
			if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
				v = v[1 : len(v)-1]
			}
			v = strings.TrimSpace(v)
			if v != "" && len(v) <= 256 {
				return v
			}
		}
	}
	return ""
}

func extractMultipartFilename(part *multipart.Part) string {
	if part == nil {
		return ""
	}
	if name := sanitizeUploadFilename(part.FileName()); name != "" {
		return name
	}
	disp := part.Header.Get("Content-Disposition")
	if disp == "" {
		return ""
	}
	return parseContentDispositionFilename(disp)
}

func parseContentDispositionFilename(disp string) string {
	var rawName, extName string
	for _, seg := range strings.Split(disp, ";") {
		k, v, ok := strings.Cut(seg, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "filename*":
			// RFC 5987 / RFC 2231: charset'lang'percent-encoded-value
			if p1 := strings.IndexByte(val, '\''); p1 >= 0 {
				rest := val[p1+1:]
				if p2 := strings.IndexByte(rest, '\''); p2 >= 0 {
					enc := strings.Trim(rest[p2+1:], `"`)
					if dec, err := url.PathUnescape(enc); err == nil {
						extName = dec
					} else {
						extName = enc
					}
				}
			}
		case "filename":
			rawName = strings.Trim(val, `" `)
		}
	}
	if extName != "" {
		if s := sanitizeUploadFilename(extName); s != "" {
			return s
		}
	}
	return sanitizeUploadFilename(rawName)
}

func sanitizeUploadFilename(name string) string {
	name = strings.TrimSpace(strings.Trim(name, `"`))
	if name == "" {
		return ""
	}
	if k := strings.LastIndexAny(name, `/\`); k >= 0 {
		name = name[k+1:]
	}
	var clean strings.Builder
	clean.Grow(len(name))
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			continue
		}
		clean.WriteRune(r)
	}
	out := strings.TrimSpace(clean.String())
	if out == "" || out == "." || out == ".." {
		return ""
	}
	return clipBounded(out, 255)
}

func isServerSideScriptExt(filename string) bool {
	switch strings.ToLower(path.Ext(strings.TrimSpace(filename))) {
	case ".asp", ".aspx", ".ashx", ".asmx", ".ascx", ".asax", ".cshtml", ".vbhtml",
		".php", ".phtml", ".php3", ".php4", ".php5", ".php7", ".phar",
		".jsp", ".jspx", ".jspf",
		".cfm", ".cfc", ".cgi", ".pl", ".py", ".rb", ".sh":
		return true
	}
	return false
}

func shouldScanMultipartScriptMarkers(filename, contentType, magic string, sniff []byte) bool {
	if isServerSideScriptExt(filename) || strings.HasPrefix(magic, "script_") {
		return true
	}
	if magic != "" {
		return false
	}
	mt := normalizedMediaType(contentType)
	if strings.HasPrefix(mt, "text/") || strings.Contains(mt, "script") || mt == "application/xml" || mt == "application/xhtml+xml" {
		return true
	}
	return isValidUTF8TextSample(sniff, sniff)
}

type multipartScriptMarkerSpec struct {
	label        string
	tokens       []string
	requireIdent bool
}

var multipartScriptMarkerSpecs = []multipartScriptMarkerSpec{
	// ASP.NET / ASP
	{label: "asp_code_block", tokens: []string{"<%"}},
	{label: "asp_runat_server", tokens: []string{`runat="server"`, `runat='server'`, `runat=server`}},
	{label: "dotnet_process_exec", tokens: []string{"system.diagnostics.process", "processstartinfo"}},
	{label: "dotnet_assembly_load", tokens: []string{"assembly.load"}},
	{label: "asp_request_input", tokens: []string{"request.form", "request.querystring", "request["}},
	// PHP
	{label: "php_open_tag", tokens: []string{"<?php", "<?="}},
	{label: "php_exec_sink", tokens: []string{"system(", "shell_exec(", "passthru(", "popen(", "proc_open(", "exec("}, requireIdent: true},
	{label: "php_eval_sink", tokens: []string{"eval(", "assert("}, requireIdent: true},
	{label: "php_superglobal_input", tokens: []string{"$_get", "$_post", "$_request", "$_cookie"}},
	// JSP
	{label: "jsp_directive", tokens: []string{"<%@"}},
	{label: "java_runtime_exec", tokens: []string{"runtime.getruntime()", "processbuilder"}},
}

func containsCallToken(lower, tok string) bool {
	off := 0
	for {
		idx := strings.Index(lower[off:], tok)
		if idx < 0 {
			return false
		}
		start := off + idx
		leftOK := start == 0 || !isScriptIdentChar(lower[start-1])
		// Avoid matching Java/JS member calls like Runtime.getRuntime().exec( or regex.exec( as PHP exec(.
		if leftOK && tok == "exec(" && start > 0 && lower[start-1] == '.' {
			leftOK = false
		}
		if leftOK {
			return true
		}
		off = start + 1
		if off >= len(lower) {
			return false
		}
	}
}

func extractMultipartScriptMarkers(body []byte) []string {
	if len(body) == 0 {
		return nil
	}
	lower := strings.ToLower(string(body))
	var out []string
	for _, spec := range multipartScriptMarkerSpecs {
		matched := false
		for _, tok := range spec.tokens {
			if spec.requireIdent {
				if containsCallToken(lower, tok) {
					matched = true
					break
				}
			} else if strings.Contains(lower, tok) {
				matched = true
				break
			}
		}
		if matched {
			out = append(out, spec.label)
		}
	}
	return out
}

// emitMultipartUploads dissects bounded multipart/form-data file parts from an
// HTTP POST/PUT request and records an ExtractedObject for each part carrying a
// filename. Truncated streams missing a closing boundary still recover the part
// headers and available payload bytes.
func (a *analyzer) emitMultipartUploads(f *flow, r *msg, status int, fallbackTime time.Time) {
	if r == nil || r.multipartEmitted || r.multipartBoundary == "" {
		return
	}
	r.multipartEmitted = true
	body := r.multipartBodyBuf
	r.multipartBodyBuf = nil
	if len(body) == 0 {
		return
	}
	maxObj := a.lim.MaxObjects
	if maxObj <= 0 {
		maxObj = defaultMaxObjects
	}
	ts := r.start
	if ts.IsZero() {
		ts = fallbackTime
	}
	method := strings.ToUpper(strings.TrimSpace(r.method))

	mr := multipart.NewReader(io.LimitReader(bytes.NewReader(body), maxMultipartBodyBytes), r.multipartBoundary)
	scratch := make([]byte, 32<<10)
	remainingBody := int64(maxMultipartBodyBytes)

	for partIdx := 0; partIdx < maxMultipartParts && remainingBody > 0; partIdx++ {
		part, err := mr.NextRawPart()
		if err != nil {
			break
		}
		fname := extractMultipartFilename(part)
		partCT := clipHTTP(strings.TrimSpace(part.Header.Get("Content-Type")))

		if fname == "" {
			n, rerr := io.CopyBuffer(io.Discard, io.LimitReader(part, remainingBody), scratch)
			remainingBody -= n
			_ = part.Close()
			if rerr != nil {
				break
			}
			continue
		}

		hasher := sha256.New()
		var hist [256]uint64
		var sniff []byte
		var inspectBuf []byte
		var partSize int64
		truncated := false

		for remainingBody > 0 {
			readBuf := scratch
			if int64(len(readBuf)) > remainingBody {
				readBuf = readBuf[:remainingBody]
			}
			n, rerr := part.Read(readBuf)
			if n > 0 {
				chunk := readBuf[:n]
				partSize += int64(n)
				remainingBody -= int64(n)
				hasher.Write(chunk)
				for _, b := range chunk {
					hist[b]++
				}
				if len(sniff) < maxMultipartSniffBytes {
					sniff = append(sniff, chunk[:min(len(chunk), maxMultipartSniffBytes-len(sniff))]...)
				}
				if len(inspectBuf) < maxMultipartScriptInspect {
					inspectBuf = append(inspectBuf, chunk[:min(len(chunk), maxMultipartScriptInspect-len(inspectBuf))]...)
				}
			}
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) {
					truncated = true
				}
				break
			}
		}
		_ = part.Close()

		if len(a.an.Objects) >= maxObj {
			break
		}
		magic := classifyMagicType(sniff, fname)
		var markers []string
		if shouldScanMultipartScriptMarkers(fname, partCT, magic, sniff) {
			markers = extractMultipartScriptMarkers(inspectBuf)
		}
		ent := ShannonEntropyHistogram(hist, uint64(partSize))
		mismatch := detectMagicMismatch(magic, partCT, fname)
		a.an.Objects = append(a.an.Objects, ExtractedObject{
			Time:          ts,
			Client:        f.client.ip,
			Server:        f.server.ip,
			ClientPort:    f.client.port,
			ServerPort:    f.server.port,
			Protocol:      "http",
			Host:          r.host,
			Filename:      fname,
			URI:           r.uri,
			ContentType:   partCT,
			MagicType:     magic,
			Size:          uint64(partSize),
			SHA256:        hex.EncodeToString(hasher.Sum(nil)),
			Entropy:       ent,
			MagicMismatch: mismatch,
			Direction:     "upload",
			Mechanism:     "http_multipart",
			HTTPMethod:    method,
			HTTPURI:       r.uri,
			HTTPHost:      r.host,
			HTTPUserAgent: r.ua,
			HTTPStatus:    status,
			ScriptMarkers: markers,
		})
		if truncated {
			break
		}
	}
}

func appendUniqueStr(list []string, s string) []string {
	for _, existing := range list {
		if existing == s {
			return list
		}
	}
	return append(list, s)
}

// detectHavocDemonFrame identifies Havoc C2 Demon HTTP/HTTPS request framing:
// big-endian [size:4][magic=0xDEADBEEF:4][agent_id:4][command_id:4][payload...].
// Both the total-length (size == bodySize) and payload-length (size == bodySize-4)
// conventions are accepted when bounded and non-zero.
func detectHavocDemonFrame(body []byte, bodySize uint64) (agentID, cmdID string, ok bool) {
	if len(body) < 16 {
		return "", "", false
	}
	magic := binary.BigEndian.Uint32(body[4:8])
	if magic != 0xdeadbeef {
		return "", "", false
	}
	pktSize := uint64(binary.BigEndian.Uint32(body[0:4]))
	if pktSize < 12 || pktSize > 64<<20 {
		return "", "", false
	}
	if bodySize > 0 && pktSize != bodySize && pktSize+4 != bodySize {
		return "", "", false
	}
	ag := binary.BigEndian.Uint32(body[8:12])
	cm := binary.BigEndian.Uint32(body[12:16])
	return fmt.Sprintf("%08x", ag), fmt.Sprintf("%04x", cm), true
}

// isCVE20244577URI detects PHP-CGI Windows best-fit soft-hyphen argument
// injection (CVE-2024-4577): %ADd / 0xAD + d paired with PHP-CGI RCE flags
// such as allow_url_include or auto_prepend_file.
func isCVE20244577URI(uri string) bool {
	if uri == "" {
		return false
	}
	low := strings.ToLower(uri)
	hasSoftHyphenArg := strings.Contains(low, "%add") || strings.Contains(low, "%ad+d") || strings.Contains(low, "%ad%20d") || strings.Contains(uri, "\xadd")
	if !hasSoftHyphenArg {
		return false
	}
	return strings.Contains(low, "allow_url_include") ||
		strings.Contains(low, "auto_prepend_file") ||
		strings.Contains(low, "php://input") ||
		strings.Contains(low, "cgi-bin/php") ||
		strings.Contains(low, "php-cgi")
}

var reRespBase64Blob = regexp.MustCompile(`[A-Za-z0-9+/]{16,}={0,2}`)

// decodeCompressedBase64Response checks whether an HTTP response body contains
// a base64-encoded raw-deflate (PHP gzdeflate) or zlib (PHP gzcompress)
// payload that decompresses to printable UTF-8 text.
func decodeCompressedBase64Response(body []byte) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) < 16 || len(trimmed) > maxRespTextPreview {
		return ""
	}
	matches := reRespBase64Blob.FindAll(trimmed, 8)
	for _, m := range matches {
		b64 := string(m)
		if rem := len(b64) % 4; rem != 0 {
			b64 += strings.Repeat("=", 4-rem)
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(raw) < 4 {
			continue
		}
		// Try raw deflate (PHP gzdeflate) first, then zlib (PHP gzcompress).
		if dec := tryInflatePrintable(raw, false); dec != "" {
			return dec
		}
		if dec := tryInflatePrintable(raw, true); dec != "" {
			return dec
		}
	}
	return ""
}

func tryInflatePrintable(raw []byte, useZlib bool) string {
	var r io.ReadCloser
	if useZlib {
		zr, err := zlib.NewReader(bytes.NewReader(raw))
		if err != nil {
			return ""
		}
		r = zr
	} else {
		r = flate.NewReader(bytes.NewReader(raw))
	}
	defer r.Close()
	buf, err := io.ReadAll(io.LimitReader(r, maxFlaskDecompressed))
	if err != nil && len(buf) == 0 {
		return ""
	}
	if len(buf) < 4 || !isPrintableText(buf) {
		return ""
	}
	return sanitizeHTTPBodyPreview(buf, maxRespTextPreview)
}
