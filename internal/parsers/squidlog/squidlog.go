// Package squidlog parses Squid Web Proxy native access.log files.
//
// Native Squid access.log format (10 whitespace-separated fields):
//
//	timestamp elapsed client_ip action/http_status bytes method url user hierarchy/peer mime_type
//
// Example:
//
//	1776247200.123 245 10.0.0.5 TCP_TUNNEL/200 18432 CONNECT 198.51.100.44:443 alice HIER_DIRECT/198.51.100.44 -
package squidlog

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName   = "squidlog@1"
	maxFileBytes = 512 << 20 // 512 MiB
	maxEvents    = 100_000
)

// ErrNotSquidLog indicates the file does not contain Squid native access.log lines.
var ErrNotSquidLog = errors.New("squidlog: unrecognized Squid native access.log format")

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentDetector, and parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentDetector  = Parser{}
	_ parsers.ContentConfirmer = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactSquidLog }

// Detect matches Squid and generic proxy access logs without colliding with
// generic Apache/Nginx access.log. Every match is strictly verified by
// ConfirmContent against Squid native log syntax.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	base := filepath.Base(norm)
	if !strings.HasSuffix(base, ".log") && !strings.HasSuffix(base, ".txt") {
		return false
	}
	if strings.Contains(base, "squid") {
		return true
	}
	if strings.Contains(base, "proxy") && strings.Contains(base, "access") {
		return true
	}
	return (strings.Contains(norm, "/squid/") || strings.Contains(norm, "/proxy/")) && strings.Contains(base, "access")
}

// DetectContent recognizes Squid native access.log lines regardless of filename
// by strictly validating epoch timestamp + client IP + Squid action/status code.
func (Parser) DetectContent(header []byte) bool {
	return looksLikeSquidNative(header)
}

// ConfirmContent validates Squid native log syntax before parsing.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeSquidNative(header)
}

func looksLikeSquidNative(header []byte) bool {
	if len(header) < 32 || bytes.IndexByte(header, 0x00) >= 0 {
		return false
	}
	for _, raw := range strings.Split(string(header), "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		_, ok := parseSquidLine(line)
		return ok
	}
	return false
}

// Parse reads a Squid access.log without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext streams a Squid native access.log into normalized EventWebRequest records.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("squidlog: file exceeds %d bytes", maxFileBytes)
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	evPath := ctx.EvidencePath
	if evPath == "" {
		evPath = filepath.Base(absPath)
	}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 2*1024*1024)

	var res parsers.ParseResult
	lineNo := 0
	for sc.Scan() && len(res.Events) < maxEvents {
		lineNo++
		line := strings.TrimSpace(strings.TrimRight(sc.Text(), "\r"))
		if line == "" {
			continue
		}
		rec, ok := parseSquidLine(line)
		if !ok {
			continue
		}
		ref := fmt.Sprintf("line:%d", lineNo)
		extra := map[string]string{
			"proxy":           "squid",
			"proxy_action":    rec.Action,
			"status":          strconv.Itoa(rec.Status),
			"bytes":           strconv.FormatInt(rec.Bytes, 10),
			"response_size":   strconv.FormatInt(rec.Bytes, 10),
			"elapsed_ms":      strconv.FormatInt(rec.ElapsedMS, 10),
			"method":          rec.Method,
			"url":             rec.RawURL,
			"uri":             rec.URI,
			"http_host":       rec.Host,
			"proxy_hierarchy": rec.Hierarchy,
		}
		if rec.Peer != "" && rec.Peer != "-" {
			extra["proxy_peer"] = rec.Peer
		}
		if rec.MIME != "" && rec.MIME != "-" {
			extra["content_type"] = rec.MIME
		}

		dst := rec.Host
		if dst == "" && rec.Peer != "" && rec.Peer != "-" {
			dst = rec.Peer
		}

		ev := model.Event{
			Timestamp:       rec.Timestamp,
			User:            rec.User,
			EventType:       model.EventWebRequest,
			Provider:        "Squid-Proxy",
			FilePath:        evPath,
			NetworkSource:   rec.ClientIP,
			NetworkDest:     dst,
			NetworkDestPort: rec.DestPort,
			ArtifactType:    model.ArtifactSquidLog,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra:           extra,
		}
		res.Events = append(res.Events, ev)
		res.Raw = append(res.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             line,
		})
	}
	if err := sc.Err(); err != nil {
		return parsers.ParseResult{}, err
	}
	return res, nil
}

type squidRecord struct {
	Timestamp time.Time
	ElapsedMS int64
	ClientIP  string
	Action    string
	Status    int
	Bytes     int64
	Method    string
	RawURL    string
	Host      string
	DestPort  int
	URI       string
	User      string
	Hierarchy string
	Peer      string
	MIME      string
}

func isSquidActionPrefix(act string) bool {
	return strings.HasPrefix(act, "TCP_") ||
		strings.HasPrefix(act, "UDP_") ||
		strings.HasPrefix(act, "NONE") ||
		strings.HasPrefix(act, "TAG_NONE") ||
		strings.HasPrefix(act, "ICP_")
}

func parseSquidLine(line string) (squidRecord, bool) {
	fields := strings.Fields(line)
	if len(fields) < 10 {
		return squidRecord{}, false
	}

	// Field 0: Unix epoch seconds (with optional fractional ms)
	epoch, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || epoch < 946684800 || epoch > 4102444800 {
		return squidRecord{}, false
	}
	sec := int64(epoch)
	nsec := int64(math.Round((epoch - float64(sec)) * 1e9))
	ts := time.Unix(sec, nsec).UTC()

	// Field 1: elapsed ms
	elapsed, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || elapsed < 0 {
		return squidRecord{}, false
	}

	// Field 2: client IP
	ip := net.ParseIP(fields[2])
	if ip == nil {
		return squidRecord{}, false
	}

	// Field 3: ACTION/STATUS (e.g., TCP_MISS/200, TCP_TUNNEL/200)
	act, stStr, ok := strings.Cut(fields[3], "/")
	if !ok || !isSquidActionPrefix(act) {
		return squidRecord{}, false
	}
	status, err := strconv.Atoi(stStr)
	if err != nil || status < 0 || status > 999 {
		return squidRecord{}, false
	}

	// Field 4: bytes
	nBytes, err := strconv.ParseInt(fields[4], 10, 64)
	if err != nil || nBytes < 0 {
		return squidRecord{}, false
	}

	// Field 5: HTTP method
	method := strings.ToUpper(fields[5])
	// Field 6: URL (or host:port for CONNECT)
	rawURL := fields[6]
	// Field 7: RFC 931 / authenticated user
	user := fields[7]
	if user == "-" {
		user = ""
	}
	// Field 8: hierarchy/peer
	hier, peer, _ := strings.Cut(fields[8], "/")
	// Field 9: MIME type
	mime := fields[9]

	host, port, uri := parseProxyTarget(method, rawURL)
	return squidRecord{
		Timestamp: ts,
		ElapsedMS: elapsed,
		ClientIP:  ip.String(),
		Action:    act,
		Status:    status,
		Bytes:     nBytes,
		Method:    method,
		RawURL:    rawURL,
		Host:      host,
		DestPort:  port,
		URI:       uri,
		User:      user,
		Hierarchy: hier,
		Peer:      peer,
		MIME:      mime,
	}, true
}

func parseProxyTarget(method, rawURL string) (host string, port int, uri string) {
	if method == "CONNECT" {
		if h, pStr, err := net.SplitHostPort(rawURL); err == nil {
			p, _ := strconv.Atoi(pStr)
			return h, p, rawURL
		}
		return rawURL, 443, rawURL
	}
	if u, err := url.Parse(rawURL); err == nil && u.Host != "" {
		h := u.Hostname()
		p := 80
		if strings.EqualFold(u.Scheme, "https") {
			p = 443
		}
		if ps := u.Port(); ps != "" {
			if parsed, err := strconv.Atoi(ps); err == nil {
				p = parsed
			}
		}
		pathStr := u.RequestURI()
		if pathStr == "" {
			pathStr = "/"
		}
		return h, p, pathStr
	}
	return "", 0, rawURL
}
