// Package eximlog parses Exim4 mail server logs (mainlog, rejectlog, paniclog,
// and uncompressed rotations such as mainlog.1 or mainlog-YYYYMMDD).
//
// Standard Exim4 log lines begin with a timestamp:
//
//	2019-06-15 10:22:01 1hc3ab-000123-45 <= <> H=client.example [203.0.113.45] P=esmtp S=612
//	2019-06-15 10:22:01 1hc3ab-000123-45 => ${run{\x2fbin\x2fsh\t-c\tid}}@localhost R=localuser T=local_delivery
//	2019-06-15 10:22:02 H=(scanner) [203.0.113.45] F=<a@example.com> rejected RCPT <b@localhost>: Unrouteable address
//
// Lines are streamed in bounded batches with constant memory.
package eximlog

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const parserName = "eximlog@1"

const (
	maxLineBytes       = 1 << 20 // 1 MiB
	maxRawBytes        = 16 << 10
	maxFieldLen        = 4096
	batchEvents        = 256
	batchByteLimit     = 1 << 20
	maxEventsNonStream = 2_000_000
)

var (
	nameRe = regexp.MustCompile(`(?i)^(?:main|reject|panic)\.?log(?:\.[0-9]+|-[0-9]{8})?$`)

	// eximLineRe captures the Exim timestamp prefix and body:
	//   YYYY-MM-DD HH:MM:SS(.mmm)? (+0000)? <body>
	eximLineRe = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?)(?:\s+([+-][0-9]{4}))?\s+(.*)$`)

	// eximQueueRe matches Exim4 16-character base62 queue IDs (xxxxxx-xxxxxx-xx).
	eximQueueRe = regexp.MustCompile(`^([A-Za-z0-9]{6}-[A-Za-z0-9]{6}-[A-Za-z0-9]{2})\s+(.*)$`)

	// eximConfirmTokenRe checks distinctive Exim4 tokens after the timestamp.
	eximConfirmTokenRe = regexp.MustCompile(`(?:^[A-Za-z0-9]{6}-[A-Za-z0-9]{6}-[A-Za-z0-9]{2}\s+(?:<=|=>|->|\*>|\*\*|==|Completed|Frozen|Spool)|(?:^|\s)(?:<=|=>|\*\*|==)\s|(?:^|\s)H=[^\s]*\s*(?:\([^\)]*\)\s*)?\[[0-9a-fA-F:.]+\]|(?:^|\s)F=<|^exim\s+[0-9]+\.[0-9]+|(?:^|\s)SMTP\s+(?:connection|protocol|command|call|syntax|data)|temporarily rejected|rejected\s+(?:RCPT|MAIL|EHLO|HELO|DATA|CONNECT))`)

	eximHostIPRe      = regexp.MustCompile(`(?:^|\s)H=([^\s]+(?:\s+\([^\)]*\))?)\s+\[([0-9a-fA-F:.]+)\]`)
	eximBracketIP     = regexp.MustCompile(`\[([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+)\]`)
	eximFromRe        = regexp.MustCompile(`(?:^|\s)F=<([^>]*)>`)
	eximProtoRe       = regexp.MustCompile(`(?:^|\s)P=([^\s]+)`)
	eximRcptRe        = regexp.MustCompile(`rejected\s+RCPT\s+<([^>]*)>`)
	eximExpandStartRe = regexp.MustCompile(`(?i)\$\{\s*(?:run|dlfunc|readsocket|perl)\s*\{`)
	eximHexEscRe      = regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentDetector, parsers.ContentConfirmer, and parsers.StreamingParser.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentDetector  = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.StreamingParser  = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactEximLog }

// Detect matches uncompressed Exim4 mainlog, rejectlog, and paniclog files
// including rotated variants (mainlog.1, rejectlog.1, mainlog-YYYYMMDD).
func (Parser) Detect(relPath string) bool {
	base := filepath.Base(strings.ReplaceAll(relPath, `\`, "/"))
	lower := strings.ToLower(base)
	for _, ext := range []string{".gz", ".bz2", ".xz", ".zst", ".zip"} {
		if strings.HasSuffix(lower, ext) {
			return false
		}
	}
	return nameRe.MatchString(base)
}

// DetectContent recognizes Exim4 logs by their timestamp + Exim token layout.
func (Parser) DetectContent(header []byte) bool {
	return looksLikeEximLog(header)
}

// ConfirmContent verifies that a name-matched Exim4 log holds genuine Exim4
// log records.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeEximLog(header)
}

func looksLikeEximLog(header []byte) bool {
	if len(header) == 0 || bytes.IndexByte(header, 0) >= 0 {
		return false
	}
	text := strings.TrimPrefix(string(header), "\xef\xbb\xbf")
	checked := 0
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if m := eximLineRe.FindStringSubmatch(line); m != nil {
			if eximConfirmTokenRe.MatchString(m[3]) {
				return true
			}
		}
		checked++
		if checked >= 12 {
			break
		}
	}
	return false
}

func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

func (p Parser) ParseWithContext(absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	var out parsers.ParseResult
	cov, err := p.ParseStream(context.Background(), absPath, pc, func(batch parsers.ParseResult) error {
		if len(out.Events)+len(batch.Events) > maxEventsNonStream {
			return fmt.Errorf("eximlog: exceeded non-streaming cap of %d events", maxEventsNonStream)
		}
		out.Events = append(out.Events, batch.Events...)
		out.Raw = append(out.Raw, batch.Raw...)
		return nil
	})
	out.Coverage = cov
	if err != nil {
		return parsers.ParseResult{Coverage: cov}, err
	}
	return out, nil
}

// ParseStream streams Exim4 log records in bounded batches.
func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, emit parsers.RecordSink) (*model.ParseCoverage, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	logKind := inferLogKind(absPath, pc.EvidencePath)
	r := bufio.NewReaderSize(f, 128*1024)
	cov := &model.ParseCoverage{}

	var batch parsers.ParseResult
	batchBytes := 0
	flush := func() error {
		if len(batch.Events) == 0 {
			return nil
		}
		if err := emit(batch); err != nil {
			return err
		}
		batch = parsers.ParseResult{}
		batchBytes = 0
		return nil
	}

	lineNo := 0
	for {
		if err := ctx.Err(); err != nil {
			return cov, err
		}
		line, readErr := readLineBounded(r, maxLineBytes)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return cov, fmt.Errorf("eximlog: reading line %d: %w", lineNo+1, readErr)
		}
		if line == "" && errors.Is(readErr, io.EOF) {
			break
		}
		lineNo++
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.TrimSpace(line) == "" {
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}

		cov.RecordsRead++
		ev, rawStr, ok := parseEximLine(line, lineNo, logKind)
		if !ok {
			cov.Unmapped++
		} else {
			batch.Events = append(batch.Events, ev)
			batch.Raw = append(batch.Raw, model.RawEvidence{
				SourceReference: ev.SourceReference,
				Raw:             rawStr,
			})
			cov.Mapped++
			batchBytes += len(rawStr) + len(ev.CommandLine) + 256
			if len(batch.Events) >= batchEvents || batchBytes >= batchByteLimit {
				if err := flush(); err != nil {
					return cov, err
				}
			}
		}

		if errors.Is(readErr, io.EOF) {
			break
		}
	}

	if err := flush(); err != nil {
		return cov, err
	}
	return cov, nil
}

func parseEximLine(line string, lineNo int, logKind string) (model.Event, string, bool) {
	clean := strings.ToValidUTF8(line, "\uFFFD")
	m := eximLineRe.FindStringSubmatch(clean)
	if m == nil {
		return model.Event{}, "", false
	}
	ts, ok := parseEximTimestamp(m[1], m[2])
	if !ok {
		return model.Event{}, "", false
	}
	body := strings.TrimSpace(m[3])
	if body == "" {
		return model.Event{}, "", false
	}

	queueID := ""
	rest := body
	if qm := eximQueueRe.FindStringSubmatch(rest); qm != nil {
		queueID = qm[1]
		rest = strings.TrimSpace(qm[2])
	}

	direction, sender, recipient := parseDirectionAndAddrs(rest)
	remoteHost, srcIP := extractHostAndIP(rest)
	if sender == "" {
		if fm := eximFromRe.FindStringSubmatch(rest); fm != nil {
			sender = fm[1]
		}
	}
	if recipient == "" {
		if rm := eximRcptRe.FindStringSubmatch(rest); rm != nil {
			recipient = rm[1]
		}
	}
	proto := ""
	if pm := eximProtoRe.FindStringSubmatch(rest); pm != nil {
		proto = pm[1]
	}

	category := "exim_mail_log"
	if logKind == "rejectlog" || direction == "rejected" {
		category = "exim_reject"
	} else if logKind == "paniclog" {
		category = "exim_panic"
	}

	extra := map[string]string{
		"category": category,
		"service":  "exim4",
		"log_kind": logKind,
		"message":  clip(body, maxFieldLen),
	}
	if queueID != "" {
		extra["queue_id"] = queueID
	}
	if direction != "" {
		extra["direction"] = direction
	}
	if sender != "" {
		extra["sender"] = clip(sender, maxFieldLen)
	}
	if recipient != "" {
		extra["recipient"] = clip(recipient, maxFieldLen)
	}
	if remoteHost != "" {
		extra["remote_host"] = clip(remoteHost, 512)
	}
	if proto != "" {
		extra["protocol"] = proto
	}

	cmdLine := ""
	if expMatch := extractEximExpansion(body); expMatch != "" {
		decoded := decodeEximEscapes(expMatch)
		extra["exim_payload"] = clip(decoded, maxFieldLen)
		cmdLine = clip(decoded, maxFieldLen)
	}

	ev := model.Event{
		Timestamp:       ts,
		EventType:       model.EventServiceMessage,
		ProcessName:     "exim4",
		CommandLine:     cmdLine,
		NetworkSource:   srcIP,
		ArtifactType:    model.ArtifactEximLog,
		Parser:          parserName,
		Confidence:      1.0,
		SourceReference: "line:" + strconv.Itoa(lineNo),
		Extra:           extra,
	}

	return ev, clip(clean, maxRawBytes), true
}

func parseEximTimestamp(tsPart, offsetPart string) (time.Time, bool) {
	if offsetPart != "" {
		combined := tsPart + " " + offsetPart
		for _, layout := range []string{
			"2006-01-02 15:04:05.999999999 -0700",
			"2006-01-02 15:04:05 -0700",
		} {
			if t, err := time.Parse(layout, combined); err == nil {
				return t.UTC(), true
			}
		}
	}
	for _, layout := range []string{
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
	} {
		if t, err := time.Parse(layout, tsPart); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func parseDirectionAndAddrs(rest string) (direction, sender, recipient string) {
	switch {
	case strings.HasPrefix(rest, "<= "):
		direction = "arrival"
		sender = firstField(strings.TrimSpace(rest[3:]))
	case strings.HasPrefix(rest, "=> "):
		direction = "delivery"
		recipient = firstField(strings.TrimSpace(rest[3:]))
	case strings.HasPrefix(rest, "-> "):
		direction = "additional_delivery"
		recipient = firstField(strings.TrimSpace(rest[3:]))
	case strings.HasPrefix(rest, "*> "):
		direction = "suppressed_delivery"
		recipient = firstField(strings.TrimSpace(rest[3:]))
	case strings.HasPrefix(rest, "** "):
		direction = "bounce"
		recipient = strings.TrimSuffix(firstField(strings.TrimSpace(rest[3:])), ":")
	case strings.HasPrefix(rest, "== "):
		direction = "deferral"
		recipient = firstField(strings.TrimSpace(rest[3:]))
	case rest == "Completed" || strings.HasPrefix(rest, "Completed "):
		direction = "completed"
	case strings.Contains(rest, "rejected") || strings.Contains(rest, "temporarily rejected"):
		direction = "rejected"
	case strings.HasPrefix(strings.ToLower(rest), "exim "):
		direction = "daemon"
	}
	return direction, sender, recipient
}

func firstField(s string) string {
	if s == "" {
		return ""
	}
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return s[:i]
	}
	return s
}

func extractHostAndIP(s string) (host, ip string) {
	if m := eximHostIPRe.FindStringSubmatch(s); m != nil {
		if parsed := net.ParseIP(strings.TrimSpace(m[2])); parsed != nil {
			return strings.TrimSpace(m[1]), parsed.String()
		}
	}
	if m := eximBracketIP.FindStringSubmatch(s); m != nil {
		if parsed := net.ParseIP(strings.TrimSpace(m[1])); parsed != nil {
			return "", parsed.String()
		}
	}
	return "", ""
}

// extractEximExpansion returns the balanced `${run{...}}` (or dlfunc/readsocket/perl)
// substring from an Exim log line, or "" if none is present.
func extractEximExpansion(body string) string {
	loc := eximExpandStartRe.FindStringIndex(body)
	if loc == nil {
		return ""
	}
	start := loc[0]
	depth := 0
	for i := start; i < len(body); i++ {
		switch body[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return body[start : i+1]
			}
		}
	}
	return body[start:]
}

// decodeEximEscapes decodes common Exim log escapes (\xNN, \t, \n) so payloads
// like `${run{\x2fbin\x2fsh\t-c\tid}}` are legible for analysts and detectors.
func decodeEximEscapes(s string) string {
	out := eximHexEscRe.ReplaceAllStringFunc(s, func(tok string) string {
		v, err := strconv.ParseUint(tok[2:], 16, 8)
		if err != nil {
			return tok
		}
		b := byte(v)
		if b >= 0x20 && b <= 0x7e {
			return string(b)
		}
		if b == '\t' {
			return " "
		}
		return tok
	})
	out = strings.ReplaceAll(out, `\t`, " ")
	return out
}

func inferLogKind(absPath, evidencePath string) string {
	for _, p := range []string{evidencePath, absPath} {
		base := strings.ToLower(filepath.Base(strings.ReplaceAll(p, `\`, "/")))
		switch {
		case strings.HasPrefix(base, "reject"):
			return "rejectlog"
		case strings.HasPrefix(base, "panic"):
			return "paniclog"
		case strings.HasPrefix(base, "main"):
			return "mainlog"
		}
	}
	return "mainlog"
}

func readLineBounded(r *bufio.Reader, limit int) (string, error) {
	var buf bytes.Buffer
	for {
		frag, isPrefix, err := r.ReadLine()
		if len(frag) > 0 && buf.Len() < limit {
			remain := limit - buf.Len()
			if len(frag) > remain {
				buf.Write(frag[:remain])
			} else {
				buf.Write(frag)
			}
		}
		if err != nil {
			return buf.String(), err
		}
		if !isPrefix {
			return buf.String(), nil
		}
	}
}

func clip(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	b := s[:maxLen]
	for len(b) > 0 && !utf8.ValidString(b) {
		b = b[:len(b)-1]
	}
	return b + "..."
}
