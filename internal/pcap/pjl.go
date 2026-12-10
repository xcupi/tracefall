package pcap

import (
	"bytes"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	defaultMaxPJL  = 25_000
	maxPJLLineBuf  = 8192
	maxPJLFieldLen = 256
)

// pjlUEL is the HP PJL Universal Exit Language escape sequence (ESC %-12345X).
var pjlUEL = []byte("\x1b%-12345X")

// PJLRecord captures one JetDirect / Printer Job Language (PJL) command or
// printer model response observed on a TCP stream.
type PJLRecord struct {
	Time       time.Time
	Client     netip.Addr
	Server     netip.Addr
	ClientPort uint16
	ServerPort uint16
	Command    string // e.g. INFO ID, INFO STATUS, FSDIRLIST, FSUPLOAD, FSDOWNLOAD, FSDELETE, FSQUERY, FSMKDIR, RDYMSG, OPMSG, SET, JOB, ENTER
	Path       string // unquoted NAME="..." value when present
	Size       int64  // parsed SIZE=<n> when present
	Offset     int64  // parsed OFFSET=<n> when present
	Detail     string // bounded printer model/ID (response) or display/safe argument
	Direction  string // "request" or "response"
}

type pjlState struct {
	c2sBuf        []byte
	s2cBuf        []byte
	lastTimeC2S   time.Time
	lastTimeS2C   time.Time
	expectInfoID  bool
	pendingStatus bool
}

func looksLikePJLPayload(p []byte) bool {
	if bytes.Contains(p, pjlUEL) {
		return true
	}
	return containsPJLPrefix(p)
}

// containsPJLPrefix reports whether p contains a case-insensitive "@PJL" token
// at the start of the payload or immediately after a line break or form feed.
func containsPJLPrefix(p []byte) bool {
	if len(p) < 4 {
		return false
	}
	for i := 0; i+4 <= len(p); i++ {
		if i > 0 && p[i-1] != '\n' && p[i-1] != '\r' && p[i-1] != '\x0c' {
			continue
		}
		// Allow leading spaces/tabs before @PJL on a line.
		j := i
		for j < len(p) && (p[j] == ' ' || p[j] == '\t') {
			j++
		}
		if j+4 <= len(p) &&
			p[j] == '@' &&
			(p[j+1] == 'P' || p[j+1] == 'p') &&
			(p[j+2] == 'J' || p[j+2] == 'j') &&
			(p[j+3] == 'L' || p[j+3] == 'l') {
			if j+4 == len(p) || p[j+4] == ' ' || p[j+4] == '\t' || p[j+4] == '\r' || p[j+4] == '\n' {
				return true
			}
		}
	}
	return false
}

func (a *analyzer) inspectPJL(f *flow, toServer bool, t time.Time, p []byte) {
	if len(p) == 0 {
		return
	}
	if !f.isPJL {
		if f.server.port != 9100 && !looksLikePJLPayload(p) {
			return
		}
		if looksLikePJLPayload(p) {
			f.isPJL = true
			if f.conv != nil && f.conv.Application == "" {
				f.conv.Application = "pjl"
			}
		}
	}
	if f.pjl == nil {
		f.pjl = &pjlState{}
	}
	st := f.pjl
	var buf *[]byte
	if toServer {
		buf = &st.c2sBuf
		st.lastTimeC2S = t
	} else {
		buf = &st.s2cBuf
		st.lastTimeS2C = t
	}

	data := p
	if len(*buf) > 0 {
		if len(*buf)+len(p) > maxPJLLineBuf {
			// Guard against unbounded binary payloads (e.g. PostScript/PCL print job data).
			*buf = nil
			if len(p) > maxPJLLineBuf {
				data = p[len(p)-maxPJLLineBuf:]
			}
		} else {
			*buf = append(*buf, p...)
			data = *buf
		}
	} else if len(p) > maxPJLLineBuf {
		// Still scan for any PJL commands in bounded chunks if a large segment arrives.
		data = p
	}

	for len(data) > 0 {
		idx := bytes.IndexAny(data, "\n\x0c")
		if idx < 0 {
			if len(data) <= maxPJLLineBuf {
				*buf = append([]byte(nil), data...)
			} else {
				// Keep tail up to maxPJLLineBuf so a UEL/@PJL marker after binary data is not missed.
				*buf = append([]byte(nil), data[len(data)-maxPJLLineBuf:]...)
			}
			return
		}
		rawLine := data[:idx]
		delim := data[idx]
		data = data[idx+1:]
		a.processPJLChunkLine(f, toServer, t, rawLine)
		if delim == '\x0c' && !toServer {
			st.expectInfoID = false
			st.pendingStatus = false
		}
	}
	*buf = nil
}

// flushPJL processes any trailing unterminated PJL line buffered when a TCP
// flow ends or the capture finishes.
func (a *analyzer) flushPJL(f *flow) {
	if f.pjl == nil {
		return
	}
	st := f.pjl
	if len(st.c2sBuf) > 0 {
		rem := st.c2sBuf
		st.c2sBuf = nil
		ts := st.lastTimeC2S
		if ts.IsZero() {
			ts = f.last
		}
		a.processPJLChunkLine(f, true, ts, rem)
	}
	if len(st.s2cBuf) > 0 {
		rem := st.s2cBuf
		st.s2cBuf = nil
		ts := st.lastTimeS2C
		if ts.IsZero() {
			ts = f.last
		}
		a.processPJLChunkLine(f, false, ts, rem)
	}
}

func (a *analyzer) processPJLChunkLine(f *flow, toServer bool, t time.Time, raw []byte) {
	if len(raw) == 0 {
		return
	}
	// UEL (\x1b%-12345X) frequently precedes @PJL with no intervening newline,
	// or follows binary print data immediately before the next @PJL command.
	if bytes.Contains(raw, pjlUEL) {
		f.isPJL = true
		if f.conv != nil && f.conv.Application == "" {
			f.conv.Application = "pjl"
		}
		parts := bytes.Split(raw, pjlUEL)
		for _, part := range parts {
			if len(part) > 0 {
				a.processPJLLine(f, toServer, t, part)
			}
		}
		return
	}
	a.processPJLLine(f, toServer, t, raw)
}

func (a *analyzer) processPJLLine(f *flow, toServer bool, t time.Time, raw []byte) {
	line := strings.TrimSpace(strings.TrimRight(string(raw), "\r"))
	if line == "" {
		return
	}
	if toServer {
		a.processPJLRequestLine(f, t, line)
	} else {
		a.processPJLResponseLine(f, t, line)
	}
}

func stripPJLHeader(line string) (rest string, ok bool) {
	if len(line) < 4 {
		return "", false
	}
	if !strings.EqualFold(line[:4], "@PJL") {
		return "", false
	}
	if len(line) == 4 {
		return "", true
	}
	if line[4] != ' ' && line[4] != '\t' {
		return "", false
	}
	return strings.TrimSpace(line[4:]), true
}

func (a *analyzer) processPJLRequestLine(f *flow, t time.Time, line string) {
	rest, ok := stripPJLHeader(line)
	if !ok {
		return
	}
	f.isPJL = true
	if f.conv != nil && f.conv.Application == "" {
		f.conv.Application = "pjl"
	}
	if rest == "" {
		// Bare "@PJL" introducer line with no command.
		return
	}

	cmd, args := splitPJLCommand(rest)
	if cmd == "" {
		return
	}

	rec := PJLRecord{
		Time:       t,
		Client:     f.client.ip,
		Server:     f.server.ip,
		ClientPort: f.client.port,
		ServerPort: f.server.port,
		Command:    cmd,
		Direction:  "request",
	}

	params := parsePJLParams(args)
	if v, found := params["NAME"]; found {
		rec.Path = sanitizePJLString(v, maxPJLFieldLen)
	}
	if v, found := params["SIZE"]; found {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
			rec.Size = n
		}
	}
	if v, found := params["OFFSET"]; found {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
			rec.Offset = n
		}
	}
	if v, found := params["DISPLAY"]; found {
		rec.Detail = sanitizePJLString(v, maxPJLFieldLen)
	} else if v, found := params["LANGUAGE"]; found && cmd == "ENTER" {
		rec.Detail = sanitizePJLString("LANGUAGE="+v, maxPJLFieldLen)
	} else if args != "" && rec.Path == "" && rec.Size == 0 && rec.Offset == 0 {
		rec.Detail = sanitizePJLDetailArgs(args, maxPJLFieldLen)
	}

	a.emitPJLRecord(rec)
}

func (a *analyzer) processPJLResponseLine(f *flow, t time.Time, line string) {
	st := f.pjl
	if rest, ok := stripPJLHeader(line); ok {
		f.isPJL = true
		if f.conv != nil && f.conv.Application == "" {
			f.conv.Application = "pjl"
		}
		st.expectInfoID = false
		st.pendingStatus = false
		if rest == "" {
			return
		}
		cmd, _ := splitPJLCommand(rest)
		switch cmd {
		case "INFO ID":
			st.expectInfoID = true
		case "INFO STATUS":
			st.pendingStatus = true
		}
		return
	}

	if st.expectInfoID {
		st.expectInfoID = false
		modelStr := strings.TrimSpace(line)
		if len(modelStr) >= 2 && modelStr[0] == '"' && modelStr[len(modelStr)-1] == '"' {
			modelStr = modelStr[1 : len(modelStr)-1]
		}
		modelStr = sanitizePJLString(modelStr, maxPJLFieldLen)
		if modelStr != "" {
			a.emitPJLRecord(PJLRecord{
				Time:       t,
				Client:     f.client.ip,
				Server:     f.server.ip,
				ClientPort: f.client.port,
				ServerPort: f.server.port,
				Command:    "INFO ID",
				Detail:     modelStr,
				Direction:  "response",
			})
		}
		return
	}

	if st.pendingStatus {
		params := parsePJLParams(line)
		if disp, ok := params["DISPLAY"]; ok {
			st.pendingStatus = false
			disp = sanitizePJLString(disp, maxPJLFieldLen)
			if disp != "" {
				a.emitPJLRecord(PJLRecord{
					Time:       t,
					Client:     f.client.ip,
					Server:     f.server.ip,
					ClientPort: f.client.port,
					ServerPort: f.server.port,
					Command:    "INFO STATUS",
					Detail:     disp,
					Direction:  "response",
				})
			}
		}
	}
}

func (a *analyzer) emitPJLRecord(rec PJLRecord) {
	maxPJL := a.lim.MaxPJL
	if maxPJL <= 0 {
		maxPJL = defaultMaxPJL
	}
	if len(a.an.PJL) < maxPJL {
		a.an.PJL = append(a.an.PJL, rec)
	} else {
		a.note("PJL record limit reached: further PJL records are not recorded")
	}
}

// splitPJLCommand extracts the normalized uppercase command verb (plus
// subcommand for INFO, e.g. "INFO ID", "INFO STATUS") and the remaining
// argument text.
func splitPJLCommand(s string) (cmd, args string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	verb, rest := cutPJLToken(s)
	verb = strings.ToUpper(verb)
	if !isValidPJLVerb(verb) {
		return "", ""
	}
	if verb == "INFO" && rest != "" {
		sub, tail := cutPJLToken(rest)
		sub = strings.ToUpper(sub)
		if isValidPJLVerb(sub) {
			return "INFO " + sub, tail
		}
	}
	return verb, rest
}

func cutPJLToken(s string) (tok, rest string) {
	s = strings.TrimSpace(s)
	i := strings.IndexAny(s, " \t")
	if i < 0 {
		return s, ""
	}
	return s[:i], strings.TrimSpace(s[i+1:])
}

func isValidPJLVerb(v string) bool {
	if len(v) == 0 || len(v) > 32 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// parsePJLParams extracts KEY="VALUE" and KEY=VALUE pairs from a PJL command's
// argument string. PJL quoted strings do not use backslash escaping (so
// NAME="0:\" terminates cleanly at the closing quote).
func parsePJLParams(s string) map[string]string {
	if s == "" {
		return nil
	}
	out := map[string]string{}
	i := 0
	n := len(s)
	for i < n && len(out) < 32 {
		for i < n && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		// Read key up to space, tab, or '='.
		kStart := i
		for i < n && s[i] != ' ' && s[i] != '\t' && s[i] != '=' {
			i++
		}
		key := strings.ToUpper(strings.TrimSpace(s[kStart:i]))
		// Skip whitespace before '='.
		j := i
		for j < n && (s[j] == ' ' || s[j] == '\t') {
			j++
		}
		if j >= n || s[j] != '=' {
			// Standalone modifier token (e.g. FORMAT:BINARY) without '='.
			i = j
			continue
		}
		i = j + 1
		// Skip whitespace after '='.
		for i < n && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		var val string
		if s[i] == '"' {
			i++ // consume opening quote
			vStart := i
			for i < n && s[i] != '"' {
				i++
			}
			val = s[vStart:i]
			if i < n && s[i] == '"' {
				i++ // consume closing quote
			}
		} else {
			vStart := i
			for i < n && s[i] != ' ' && s[i] != '\t' {
				i++
			}
			val = s[vStart:i]
		}
		if key != "" {
			if _, exists := out[key]; !exists {
				out[key] = val
			}
		}
	}
	return out
}

// sanitizePJLDetailArgs bounds and sanitizes raw PJL arguments for Detail,
// redacting PASSWORD values so secrets are never stored.
func sanitizePJLDetailArgs(args string, maxLen int) string {
	upper := strings.ToUpper(args)
	if idx := strings.Index(upper, "PASSWORD"); idx >= 0 {
		// Redact any PASSWORD=<val> token while preserving command context.
		rest := args[idx+len("PASSWORD"):]
		j := 0
		for j < len(rest) && (rest[j] == ' ' || rest[j] == '\t') {
			j++
		}
		if j < len(rest) && rest[j] == '=' {
			j++
			for j < len(rest) && (rest[j] == ' ' || rest[j] == '\t') {
				j++
			}
			if j < len(rest) && rest[j] == '"' {
				j++
				for j < len(rest) && rest[j] != '"' {
					j++
				}
				if j < len(rest) {
					j++
				}
			} else {
				for j < len(rest) && rest[j] != ' ' && rest[j] != '\t' {
					j++
				}
			}
			args = strings.TrimSpace(args[:idx]) + " PASSWORD=[REDACTED]" + rest[j:]
			args = strings.TrimSpace(args)
		}
	}
	return sanitizePJLString(args, maxLen)
}

func sanitizePJLString(s string, maxLen int) string {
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
