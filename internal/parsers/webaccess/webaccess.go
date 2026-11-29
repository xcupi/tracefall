// Package webaccess parses web server access logs in Common Log Format and
// Combined Log Format (Apache httpd, and every server that writes the same
// layout).
//
//	203.0.113.7 - alice [19/Apr/2010:06:36:15 -0700] "GET /feed/ HTTP/1.1" 200 16605 "-" "agent"
//
// # What is emitted
//
// One web_request event per line that has this layout: the client address,
// the authenticated user if the server logged one, the method, the URL
// exactly as logged, the status, the response size, and for the Combined
// format the referrer and the user agent. Anything the server appended
// after the user agent (a request id, the time taken) is kept as text in
// Extra["trailing_fields"] rather than guessed at.
//
// # Time
//
// The timestamp carries a UTC offset, so the event has a real UTC time. The
// offset is the one the server wrote and is kept in Extra["log_utc_offset"].
//
// # What a line does not prove
//
// A line says the server received a request and answered it with a status.
// It does not show what the request did, and a request that looks like an
// attack is only an attempt: a 200 is not proof the attack worked, and a 404
// is not proof it failed on a server that answers every path. The URL is
// kept raw. Decoding and classifying it is a detection step, not a parsing
// one, so the evidence is never altered.
//
// A line that does not have the layout is skipped and counted in
// Extra["unparsed_lines"] of the first event, so a log of another format
// yields nothing rather than wrong events. The error log is a different
// format and is not parsed here.
package webaccess

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const parserName = "webaccess@1"

const maxFileBytes = 256 << 20

const maxFieldLen = 4096

// line is the Common Log Format with the Combined extension optional and a
// free-form tail. The quoted fields allow backslash escapes, which is how
// Apache writes a quote inside a value.
var line = regexp.MustCompile(`^(\S+) (\S+) (\S+) \[([0-9]{2}/[A-Za-z]{3}/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4})\] "((?:[^"\\]|\\.)*)" ([0-9]{3}|-) ([0-9]+|-)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?(.*)$`)

// isoLine matches ISO-8601-first reverse-proxy / Node / Express access logs:
//
//	2025-03-01T03:43:36.169Z ::ffff:172.18.10.1 302 "GET /common/signin" - "Mozilla/5.0 ..."
//	2025-03-01T03:43:36.169Z 172.18.10.1 200 "GET /api HTTP/1.1" 512 "https://ref.test/" "curl/8.0"
var isoLine = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})) (\S+) ([0-9]{3}|-) "((?:[^"\\]|\\.)*)"(.*)$`)

// tomcatLine matches Tomcat / Atlassian Confluence bracket-timestamp-first access logs:
//
//	[25/Jan/2024:11:41:26 +0000] - http-nio-8090-exec-8 3.110.176.89 POST /template/aui/text-inline.vm HTTP/1.1 200 260ms 6909 - python-requests/2.28.2
var tomcatLine = regexp.MustCompile(`^\[([0-9]{2}/[A-Za-z]{3}/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4})\] (\S+) (\S+) (\S+) ([A-Z]{3,10}) (\S+) (HTTP/[0-9.]+) ([0-9]{3}|-) (?:([0-9]+ms) )?([0-9]+|-)(?: (?:"((?:[^"\\]|\\.)*)"|(\S+)))?(?: (.+))?$`)

// access names. Apache's own are access.log / access_log; virtual hosts and
// Tomcat/Atlassian add a prefix or date suffix (www-access.log,
// conf_access_log.2024-01-25.log, localhost_access_log.2024-01-25.txt).
var nameRe = regexp.MustCompile(`(?i)^(?:.*[-_.])?access[-_.]?log(?:\.[0-9]+|(?:[-_.][0-9A-Za-z._-]+)?\.(?:log|txt))?$`)

// Parser implements parsers.ArtifactParser.
type Parser struct{}

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactWebAccessLog }

// Detect matches the usual access log names, plain, numbered-rotated, or
// date-rotated (.log / .txt). Compressed rotations are not claimed.
func (Parser) Detect(relPath string) bool {
	base := filepath.Base(strings.ReplaceAll(relPath, `\`, "/"))
	lower := strings.ToLower(base)
	if strings.HasSuffix(lower, ".gz") || strings.HasSuffix(lower, ".bz2") || strings.HasSuffix(lower, ".xz") {
		return false
	}
	return nameRe.MatchString(base)
}

func matchesAccessLine(candidate string) bool {
	return line.MatchString(candidate) || isoLine.MatchString(candidate) || tomcatLine.MatchString(candidate)
}

// DetectContent recognises a log by its leading lines when the name does not
// decide. It skips a leading UTF-8 BOM and leading blank lines and inspects up
// to the first 10 complete non-empty lines. The layout is specific enough
// (address, bracketed date with an offset, a quoted request, a status; or
// ISO-8601/Tomcat access format) that no other text file matches it.
func (Parser) DetectContent(header []byte) bool {
	if len(header) == 0 || bytes.IndexByte(header, 0) >= 0 {
		return false
	}
	rest := strings.TrimPrefix(string(header), "\uFEFF")
	checked := 0
	for checked < 10 {
		idx := strings.IndexByte(rest, '\n')
		if idx < 0 {
			// A header cut off mid-line cannot be judged.
			return false
		}
		candidate := strings.TrimRight(rest[:idx], "\r")
		rest = rest[idx+1:]
		if strings.TrimSpace(candidate) == "" {
			continue
		}
		checked++
		if matchesAccessLine(candidate) {
			return true
		}
	}
	return false
}

func (p Parser) ConfirmContent(header []byte) bool { return p.DetectContent(header) }

// Parse reads an access log with no evidence path.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext reads the file in file order.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	info, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if info.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("webaccess: file exceeds %d bytes", maxFileBytes)
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	text := strings.TrimPrefix(strings.ToValidUTF8(string(raw), "\uFFFD"), "\uFEFF")

	sourceName := filepath.Base(absPath)
	var out parsers.ParseResult
	unparsed := 0
	for i, l := range strings.Split(text, "\n") {
		l = strings.TrimRight(l, "\r")
		if strings.TrimSpace(l) == "" {
			continue
		}
		ev, ok := parseAccessLine(l, i+1, sourceName)
		if !ok {
			unparsed++
			continue
		}
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ev.SourceReference, Raw: l})
	}
	if unparsed > 0 && len(out.Events) > 0 {
		out.Events[0].Extra["unparsed_lines"] = strconv.Itoa(unparsed)
	}
	return out, nil
}

func parseAccessLine(l string, lineNo int, sourceName string) (model.Event, bool) {
	ref := "line:" + strconv.Itoa(lineNo)
	if m := line.FindStringSubmatch(l); m != nil {
		ts, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[4])
		if err != nil {
			return model.Event{}, false
		}
		req := unescape(m[5])
		method, uri, proto := splitRequest(req)
		extra := map[string]string{
			"method":          method,
			"uri":             clip(uri, maxFieldLen),
			"protocol":        proto,
			"request_line":    clip(req, maxFieldLen),
			"status":          dash(m[6]),
			"bytes":           dash(m[7]),
			"log_utc_offset":  m[4][strings.LastIndexByte(m[4], ' ')+1:],
			"line_number":     strconv.Itoa(lineNo),
			"history_file":    sourceName,
			"records_outcome": "false: the line records the status the server returned, not what the request did",
		}
		if m[8] != "" || m[9] != "" {
			extra["referrer"] = clip(dash(unescape(m[8])), maxFieldLen)
			extra["user_agent"] = clip(dash(unescape(m[9])), maxFieldLen)
		}
		if tail := strings.TrimSpace(m[10]); tail != "" {
			extra["trailing_fields"] = clip(tail, 256)
		}
		return model.Event{
			Timestamp:       ts.UTC(),
			EventType:       model.EventWebRequest,
			User:            dash(m[3]),
			NetworkSource:   cleanClientIP(m[1]),
			ArtifactType:    model.ArtifactWebAccessLog,
			Parser:          parserName,
			FilePath:        sourceName,
			SourceReference: ref,
			Confidence:      0.95,
			Extra:           extra,
		}, true
	}

	if m := isoLine.FindStringSubmatch(l); m != nil {
		ts, ok := parseISOTime(m[1])
		if !ok {
			return model.Event{}, false
		}
		req := unescape(m[4])
		method, uri, proto := splitRequest(req)
		extra := map[string]string{
			"method":          method,
			"uri":             clip(uri, maxFieldLen),
			"protocol":        proto,
			"request_line":    clip(req, maxFieldLen),
			"status":          dash(m[3]),
			"bytes":           "",
			"line_number":     strconv.Itoa(lineNo),
			"history_file":    sourceName,
			"records_outcome": "false: the line records the status the server returned, not what the request did",
		}
		parseISOTail(strings.TrimSpace(m[5]), extra)
		return model.Event{
			Timestamp:       ts,
			EventType:       model.EventWebRequest,
			NetworkSource:   cleanClientIP(m[2]),
			ArtifactType:    model.ArtifactWebAccessLog,
			Parser:          parserName,
			FilePath:        sourceName,
			SourceReference: ref,
			Confidence:      0.95,
			Extra:           extra,
		}, true
	}

	if m := tomcatLine.FindStringSubmatch(l); m != nil {
		ts, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[1])
		if err != nil {
			return model.Event{}, false
		}
		method, uri, proto := m[5], m[6], m[7]
		extra := map[string]string{
			"method":          method,
			"uri":             clip(uri, maxFieldLen),
			"protocol":        proto,
			"request_line":    clip(method+" "+uri+" "+proto, maxFieldLen),
			"status":          dash(m[8]),
			"bytes":           dash(m[10]),
			"log_utc_offset":  m[1][strings.LastIndexByte(m[1], ' ')+1:],
			"thread":          m[3],
			"line_number":     strconv.Itoa(lineNo),
			"history_file":    sourceName,
			"records_outcome": "false: the line records the status the server returned, not what the request did",
		}
		if m[9] != "" {
			extra["duration"] = m[9]
		}
		refField := m[11]
		if refField == "" {
			refField = m[12]
		}
		if refField != "" {
			extra["referrer"] = clip(dash(unescape(refField)), maxFieldLen)
		}
		if ua := strings.TrimSpace(m[13]); ua != "" {
			if len(ua) >= 2 && ua[0] == '"' && ua[len(ua)-1] == '"' {
				ua = unescape(ua[1 : len(ua)-1])
			}
			extra["user_agent"] = clip(dash(ua), maxFieldLen)
		}
		return model.Event{
			Timestamp:       ts.UTC(),
			EventType:       model.EventWebRequest,
			User:            dash(m[2]),
			NetworkSource:   cleanClientIP(m[4]),
			ArtifactType:    model.ArtifactWebAccessLog,
			Parser:          parserName,
			FilePath:        sourceName,
			SourceReference: ref,
			Confidence:      0.95,
			Extra:           extra,
		}, true
	}

	return model.Event{}, false
}

func parseISOTime(s string) (time.Time, bool) {
	if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return ts.UTC(), true
	}
	if ts, err := time.Parse("2006-01-02T15:04:05.999999999-0700", s); err == nil {
		return ts.UTC(), true
	}
	return time.Time{}, false
}

func cleanClientIP(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) > 7 && strings.EqualFold(s[:7], "::ffff:") {
		return s[7:]
	}
	return s
}

// parseISOTail tokenizes the optional fields after the quoted request in
// ISO-8601-first logs (bytes / referrer / user-agent / trailing fields).
func parseISOTail(tail string, extra map[string]string) {
	if tail == "" {
		return
	}
	toks := scanShellTokens(tail)
	if len(toks) == 0 {
		return
	}
	idx := 0
	// Optional numeric response size first (e.g. `512 "https://ref" "UA"`).
	if !toks[idx].quoted && isAllDigits(toks[idx].val) {
		extra["bytes"] = toks[idx].val
		idx++
	}
	if idx < len(toks) {
		extra["referrer"] = clip(dash(toks[idx].val), maxFieldLen)
		idx++
	}
	if idx < len(toks) {
		extra["user_agent"] = clip(dash(toks[idx].val), maxFieldLen)
		idx++
	}
	if idx < len(toks) {
		var rem []string
		for ; idx < len(toks); idx++ {
			rem = append(rem, toks[idx].val)
		}
		extra["trailing_fields"] = clip(strings.Join(rem, " "), 256)
	}
}

type tailToken struct {
	val    string
	quoted bool
}

func scanShellTokens(s string) []tailToken {
	var out []tailToken
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] == '"' {
			i++
			start := i
			for i < len(s) {
				if s[i] == '\\' && i+1 < len(s) {
					i += 2
					continue
				}
				if s[i] == '"' {
					break
				}
				i++
			}
			val := unescape(s[start:i])
			if i < len(s) && s[i] == '"' {
				i++
			}
			out = append(out, tailToken{val: val, quoted: true})
		} else {
			start := i
			for i < len(s) && s[i] != ' ' && s[i] != '\t' {
				i++
			}
			out = append(out, tailToken{val: s[start:i], quoted: false})
		}
	}
	return out
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// splitRequest splits `METHOD URI PROTO`. A request line that does not have
// that shape (a probe sending garbage, a bare "-") keeps the whole text as
// the URI so nothing is dropped.
func splitRequest(r string) (method, uri, proto string) {
	f := strings.Fields(r)
	if len(f) >= 3 && strings.HasPrefix(strings.ToUpper(f[len(f)-1]), "HTTP/") {
		return strings.ToUpper(f[0]), strings.Join(f[1:len(f)-1], " "), strings.ToUpper(f[len(f)-1])
	}
	if len(f) == 2 {
		return strings.ToUpper(f[0]), f[1], ""
	}
	return "", r, ""
}

// unescape reverses the backslash escapes Apache writes inside a quoted
// field (\" and \\). Other sequences, \xHH among them, are kept as text.
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func dash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
